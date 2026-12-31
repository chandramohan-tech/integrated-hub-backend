from datetime import timedelta
from types import SimpleNamespace
from unittest.mock import Mock, patch

from cryptography.fernet import Fernet
from django.contrib.auth import get_user_model
from django.core.management import call_command
from django.core.management.base import CommandError
from django.test import TestCase, override_settings
from django.utils import timezone
from rest_framework.test import APIClient

from authentication.models import AdministrativeAuditLog
from integrations.models import ApiOperation, Application, ProviderDefinition
from integrations.services.http_client import ApplicationHTTPClient
from authentication.test_helpers import assign_test_role

from .adapters import (
    DeliveryConfirmation,
    DestinationAdapterRegistry,
    DestinationDeliveryError,
    DestinationNotConfigured,
    adapter_for,
)
from .configuration_snapshot import build_event_configuration_snapshot
from .models import EntityMapping, EventDefinition, IntegrationEvent, SynchronizationRun
from .processor import (
    EventProcessingDisabled,
    _claim_next_event,
    _finish_success,
    _validate_route,
    process_pending_events,
    recover_stale_processing,
)
from .serializers import EntityMappingSerializer
from .services import RetryLimitReached, apply_mapping, ingest_event, reconcile_event, retry_event
from .synchronization import (
    SynchronizationDisabled,
    process_queued_synchronizations,
    queue_synchronization_run,
)


class EventWorkflowTests(TestCase):
    def setUp(self):
        self.source = Application.objects.create(name='CRM')
        self.destination = Application.objects.create(name='PROJECT')
        self.definition = EventDefinition.objects.create(
            source_application=self.source,
            destination_application=self.destination,
            event_type='crm.deal.updated',
            required_fields=['deal.id'],
        )
        self.staff = get_user_model().objects.create_user(
            username='event-admin',
            password='test-password',
            is_staff=True,
        )
        assign_test_role(self.staff, 'application_admin')

    def test_ingest_is_idempotent_and_rejects_reused_key_with_different_payload(self):
        event, created = ingest_event(
            source_application=self.source,
            event_type=self.definition.event_type,
            idempotency_key='event-1',
            payload={'deal': {'id': 42}},
        )
        duplicate, duplicate_created = ingest_event(
            source_application=self.source,
            event_type=self.definition.event_type,
            idempotency_key='event-1',
            payload={'deal': {'id': 42}},
        )
        self.assertTrue(created)
        self.assertFalse(duplicate_created)
        self.assertEqual(event.pk, duplicate.pk)
        self.assertEqual(IntegrationEvent.objects.count(), 1)

        with self.assertRaisesMessage(Exception, 'This key was already used'):
            ingest_event(
                source_application=self.source,
                event_type=self.definition.event_type,
                idempotency_key='event-1',
                payload={'deal': {'id': 43}},
            )

    def test_ingest_requires_an_active_route_and_required_fields(self):
        with self.assertRaisesMessage(Exception, 'Missing required event fields'):
            ingest_event(
                source_application=self.source,
                event_type=self.definition.event_type,
                idempotency_key='missing',
                payload={'deal': {}},
            )
        self.definition.status = EventDefinition.Status.PAUSED
        self.definition.save(update_fields=('status',))
        with self.assertRaisesMessage(Exception, 'No active route'):
            ingest_event(
                source_application=self.source,
                event_type=self.definition.event_type,
                idempotency_key='paused',
                payload={'deal': {'id': 42}},
            )

    def test_retry_queues_failed_events_and_enforces_max_attempts(self):
        event = IntegrationEvent.objects.create(
            definition=self.definition,
            source_application=self.source,
            destination_application=self.destination,
            event_type=self.definition.event_type,
            idempotency_key='retry-1',
            payload={'deal': {'id': 42}},
            status=IntegrationEvent.Status.FAILED,
        )
        retried = retry_event(event.pk)
        self.assertEqual(retried.status, IntegrationEvent.Status.PENDING)
        self.assertEqual(retried.retry_count, 1)

        retried.status = IntegrationEvent.Status.FAILED
        retried.retry_count = retried.max_attempts
        retried.save(update_fields=('status', 'retry_count'))
        with self.assertRaises(RetryLimitReached):
            retry_event(retried.pk)

    def test_field_mapping_transforms_nested_values(self):
        mapping = EntityMapping.objects.create(
            source_application=self.source,
            destination_application=self.destination,
            name='Deal to project',
            field_mappings=[
                {'src': 'deal.name', 'dst': 'project.title', 'transform': 'Trim'},
                {'src': 'deal.amount', 'dst': 'project.budget', 'transform': 'Number'},
            ],
        )
        result = apply_mapping(mapping, {'deal': {'name': '  Sale  ', 'amount': '12'}})
        self.assertEqual(result, {'project': {'title': 'Sale', 'budget': 12}})

    @override_settings(EVENT_DELIVERY_ENABLED=True, EXTERNAL_APPLICATION_APIS_ENABLED=True)
    def test_event_definition_uses_its_explicit_mapping(self):
        explicit_mapping = EntityMapping.objects.create(
            source_application=self.source,
            destination_application=self.destination,
            name='Explicit mapping',
            field_mappings=[{'src': 'deal.id', 'dst': 'selected.id'}],
        )
        EntityMapping.objects.create(
            source_application=self.source,
            destination_application=self.destination,
            name='Other mapping',
            field_mappings=[{'src': 'deal.id', 'dst': 'other.id'}],
        )
        self.definition.entity_mapping = explicit_mapping
        self.definition.save(update_fields=('entity_mapping', 'updated_at'))
        event, created = ingest_event(
            source_application=self.source,
            event_type=self.definition.event_type,
            idempotency_key='explicit-mapping',
            payload={'deal': {'id': 42}},
        )
        self.assertTrue(created)
        adapter = Mock()
        adapter.deliver.return_value = DeliveryConfirmation(confirmed=True, status_code=201)

        process_pending_events(adapter_factory=lambda application: adapter)

        adapter.deliver.assert_called_once()
        self.assertEqual(adapter.deliver.call_args.kwargs['payload'], {'selected': {'id': 42}})

    def test_event_routes_require_staff_access(self):
        client = APIClient()
        response = client.get('/api/events/definitions/')
        self.assertIn(response.status_code, (401, 403))
        client.force_authenticate(self.staff)
        response = client.get('/api/events/definitions/')
        self.assertEqual(response.status_code, 200)

    def test_event_payload_is_hidden_from_admin_and_visible_to_super_admin(self):
        event = IntegrationEvent.objects.create(
            definition=self.definition,
            source_application=self.source,
            destination_application=self.destination,
            event_type=self.definition.event_type,
            idempotency_key='payload-permission-test',
            payload={'deal': {'id': 42, 'email': 'private@example.test'}},
        )
        super_admin = get_user_model().objects.create_user(
            username='event-super-admin',
            password='test-password',
            is_staff=True,
        )
        assign_test_role(super_admin, 'application_super_admin')
        client = APIClient()

        client.force_authenticate(self.staff)
        admin_response = client.get(f'/api/events/events/{event.pk}/')
        self.assertEqual(admin_response.status_code, 200)
        self.assertIsNone(admin_response.data['payload'])

        client.force_authenticate(super_admin)
        super_admin_response = client.get(f'/api/events/events/{event.pk}/')
        self.assertEqual(super_admin_response.status_code, 200)
        self.assertEqual(
            super_admin_response.data['payload'],
            {'deal': {'id': 42, 'email': 'private@example.test'}},
        )

    def test_uncertain_event_reconciliation_is_audited_and_permission_gated(self):
        event = IntegrationEvent.objects.create(
            definition=self.definition,
            source_application=self.source,
            destination_application=self.destination,
            event_type=self.definition.event_type,
            idempotency_key='reconcile-test',
            payload={'deal': {'id': 42}},
            status=IntegrationEvent.Status.UNCERTAIN,
        )
        client = APIClient()
        client.force_authenticate(self.staff)
        response = client.post(
            f'/api/events/events/{event.pk}/reconcile/',
            {'outcome': 'DELIVERED'},
            format='json',
        )
        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.data['status'], IntegrationEvent.Status.PROCESSED)
        self.assertTrue(AdministrativeAuditLog.objects.filter(
            actor=self.staff,
            action='event.reconciled',
            object_id=str(event.pk),
        ).exists())

        member = get_user_model().objects.create_user(username='event-reader', password='test-password')
        assign_test_role(member, 'member')
        client.force_authenticate(member)
        denied = client.post(
            f'/api/events/events/{event.pk}/reconcile/',
            {'outcome': 'NOT_DELIVERED'},
            format='json',
        )
        self.assertEqual(denied.status_code, 403)

    def test_event_route_and_mapping_changes_are_audited(self):
        client = APIClient()
        client.force_authenticate(self.staff)
        route_response = client.post('/api/events/definitions/', {
            'event_type': 'crm.account.created',
            'source': self.source.name,
            'destination': self.destination.name,
            'required_fields': ['account.id'],
        }, format='json')
        mapping_response = client.post('/api/events/mappings/', {
            'name': 'Account mapping',
            'source': self.source.name,
            'destination': self.destination.name,
            'field_mappings': [
                {'src': 'account.id', 'dst': 'project.account_id'},
            ],
        }, format='json')

        self.assertEqual(route_response.status_code, 201)
        self.assertEqual(mapping_response.status_code, 201)
        self.assertTrue(AdministrativeAuditLog.objects.filter(
            actor=self.staff,
            action='event_route.created',
            object_id=str(route_response.data['id']),
        ).exists())
        self.assertTrue(AdministrativeAuditLog.objects.filter(
            actor=self.staff,
            action='entity_mapping.created',
            object_id=str(mapping_response.data['id']),
        ).exists())


class EventProcessorTests(TestCase):
    def setUp(self):
        self.source = Application.objects.create(name='CRM')
        self.destination = Application.objects.create(name='DIALER')
        self.definition = EventDefinition.objects.create(
            source_application=self.source,
            destination_application=self.destination,
            event_type='contact.created',
            required_fields=['contact.id'],
        )

    def test_provider_names_do_not_select_destination_adapters(self):
        from integrations.models import ProviderDefinition

        hrm = Application.objects.create(name='HRM')
        project = Application.objects.create(name='PROJECT')
        custom = Application.objects.create(name='Custom Accounting', application_type='CUSTOM')
        for application in (self.source, hrm, self.destination, project, custom):
            with self.subTest(application=application.name):
                with self.assertRaises(DestinationNotConfigured):
                    adapter_for(application)

        provider = ProviderDefinition.objects.create(
            connector_id='documented-rest',
            display_name='Configured REST connector',
            is_active=True,
        )
        custom.provider_definition = provider
        custom.save(update_fields=('provider_definition', 'updated_at'))
        adapter = Mock()
        registry = DestinationAdapterRegistry()
        registry.register(
            provider.connector_id,
            lambda application: adapter,
            documentation_verified=True,
        )

        self.assertIs(adapter_for(custom, registry=registry), adapter)

    def test_generic_rest_registration_is_not_an_event_delivery_adapter(self):
        from integrations.models import ProviderDefinition
        from .adapters import configured_connector_ids

        provider = ProviderDefinition.objects.create(
            connector_id='generic-rest',
            display_name='Generic REST',
            is_active=True,
        )
        application = Application.objects.create(
            name='Generic REST destination',
            provider_definition=provider,
        )
        self.assertNotIn('generic-rest', configured_connector_ids())
        with self.assertRaises(DestinationNotConfigured):
            adapter_for(application)

    @override_settings(EVENT_DELIVERY_ENABLED=True, EXTERNAL_APPLICATION_APIS_ENABLED=True)
    def test_queued_event_snapshot_blocks_changed_operation_configuration(self):
        operation = ApiOperation.objects.create(
            application=self.source,
            operation_key='source-event',
            name='Source event',
            method=ApiOperation.Method.GET,
            endpoint_path='events/{id}',
            is_active=True,
        )
        self.definition.source_operation = operation
        self.definition.save(update_fields=('source_operation', 'updated_at'))
        event, created = ingest_event(
            source_application=self.source,
            event_type=self.definition.event_type,
            idempotency_key='snapshot-changed-operation',
            payload={'contact': {'id': 7}},
        )
        self.assertTrue(created)
        operation.endpoint_path = 'events/changed/{id}'
        operation.save(update_fields=('endpoint_path', 'updated_at'))
        adapter = Mock()

        process_pending_events(adapter_factory=lambda application: adapter)

        event.refresh_from_db()
        self.assertEqual(event.status, IntegrationEvent.Status.FAILED)
        self.assertIn('configuration changed', event.error_message)
        adapter.deliver.assert_not_called()

    @override_settings(EVENT_DELIVERY_ENABLED=True, EXTERNAL_APPLICATION_APIS_ENABLED=True)
    def test_legacy_event_without_snapshot_cannot_use_newly_assigned_operation(self):
        event = self.create_event(idempotency_key='legacy-with-new-operation')
        operation = ApiOperation.objects.create(
            application=self.source,
            operation_key='new-source-event',
            name='New source event',
            method=ApiOperation.Method.GET,
            endpoint_path='events',
            is_active=True,
        )
        self.definition.source_operation = operation
        self.definition.save(update_fields=('source_operation', 'updated_at'))
        adapter = Mock()

        process_pending_events(adapter_factory=lambda application: adapter)

        event.refresh_from_db()
        self.assertEqual(event.status, IntegrationEvent.Status.FAILED)
        self.assertIn('predates its current operation', event.error_message)
        adapter.deliver.assert_not_called()

    def test_custom_application_has_no_destination_adapter_until_documented(self):
        application = Application.objects.create(
            name='Custom Accounting',
            application_type='CUSTOM',
        )

        with self.assertRaises(DestinationNotConfigured):
            adapter_for(application)

    def create_event(self, **overrides):
        values = {
            'definition': self.definition,
            'source_application': self.source,
            'destination_application': self.destination,
            'event_type': self.definition.event_type,
            'idempotency_key': 'contact-created-1',
            'payload': {'contact': {'id': 42, 'name': '  Ada  '}},
        }
        values.update(overrides)
        return IntegrationEvent.objects.create(**values)

    @override_settings(EVENT_DELIVERY_ENABLED=True, EXTERNAL_APPLICATION_APIS_ENABLED=True)
    def test_confirmed_adapter_delivery_applies_mapping_and_marks_processed(self):
        EntityMapping.objects.create(
            source_application=self.source,
            destination_application=self.destination,
            name='Contact to Dialer',
            field_mappings=[
                {'src': 'contact.id', 'dst': 'person.id', 'required': True},
                {'src': 'contact.name', 'dst': 'person.name', 'transform': 'Trim'},
            ],
        )
        event, created = ingest_event(
            source_application=self.source,
            event_type=self.definition.event_type,
            idempotency_key='contact-created-with-mapping',
            payload={'contact': {'id': 42, 'name': '  Ada  '}},
        )
        self.assertTrue(created)
        adapter = Mock()
        adapter.deliver.return_value = DeliveryConfirmation(confirmed=True, status_code=201)

        results = process_pending_events(adapter_factory=lambda application: adapter)

        event.refresh_from_db()
        self.assertEqual(len(results), 1)
        self.assertEqual(event.status, IntegrationEvent.Status.PROCESSED)
        self.assertIsNotNone(event.processed_at)
        self.assertIsNone(event.processing_started_at)
        self.assertEqual(event.delivery_attempts, 1)
        adapter.deliver.assert_called_once()
        self.assertEqual(adapter.deliver.call_args.kwargs['payload'], {
            'person': {'id': 42, 'name': 'Ada'},
        })
        self.assertEqual(adapter.deliver.call_args.kwargs['idempotency_key'], event.idempotency_key)

    @override_settings(EVENT_DELIVERY_ENABLED=True, EXTERNAL_APPLICATION_APIS_ENABLED=True)
    def test_mismatched_route_is_failed_without_destination_call(self):
        event = self.create_event(event_type='contact.updated')
        adapter = Mock()

        process_pending_events(adapter_factory=lambda application: adapter)

        event.refresh_from_db()
        self.assertEqual(event.status, IntegrationEvent.Status.FAILED)
        self.assertIn('no longer matches', event.error_message)
        adapter.deliver.assert_not_called()

    @override_settings(EVENT_DELIVERY_ENABLED=True, EXTERNAL_APPLICATION_APIS_ENABLED=True)
    def test_missing_route_required_field_fails_before_destination_call(self):
        event = self.create_event(payload={'contact': {'name': 'Ada'}})
        adapter = Mock()

        process_pending_events(adapter_factory=lambda application: adapter)

        event.refresh_from_db()
        self.assertEqual(event.status, IntegrationEvent.Status.FAILED)
        self.assertIn('Missing required event fields', event.error_message)
        adapter.deliver.assert_not_called()

    @override_settings(EVENT_DELIVERY_ENABLED=True, EXTERNAL_APPLICATION_APIS_ENABLED=True)
    def test_required_mapping_field_error_is_failed_without_destination_call(self):
        EntityMapping.objects.create(
            source_application=self.source,
            destination_application=self.destination,
            name='Invalid contact mapping',
            field_mappings=[
                {'src': 'contact.email', 'dst': 'person.email', 'required': True},
            ],
        )
        event, created = ingest_event(
            source_application=self.source,
            event_type=self.definition.event_type,
            idempotency_key='missing-required-mapping-field',
            payload={'contact': {'id': 42, 'name': 'Ada'}},
        )
        self.assertTrue(created)
        adapter = Mock()

        process_pending_events(adapter_factory=lambda application: adapter)

        event.refresh_from_db()
        self.assertEqual(event.status, IntegrationEvent.Status.FAILED)
        self.assertIn('Missing required source field', event.error_message)
        adapter.deliver.assert_not_called()

    @override_settings(EVENT_DELIVERY_ENABLED=True, EXTERNAL_APPLICATION_APIS_ENABLED=True)
    def test_retryable_failure_uses_bounded_backoff_and_stops_at_attempt_limit(self):
        event = self.create_event(max_attempts=2)
        adapter = Mock()
        adapter.deliver.side_effect = DestinationDeliveryError('Temporary destination failure.', retryable=True)

        first_result = process_pending_events(adapter_factory=lambda application: adapter)
        event.refresh_from_db()
        self.assertEqual(first_result[0].status, IntegrationEvent.Status.PENDING)
        self.assertEqual(event.delivery_attempts, 1)
        self.assertEqual(event.retry_count, 1)
        self.assertIsNotNone(event.next_retry_at)

        event.next_retry_at = timezone.now() - timedelta(seconds=1)
        event.save(update_fields=('next_retry_at',))
        second_result = process_pending_events(adapter_factory=lambda application: adapter)
        event.refresh_from_db()
        self.assertEqual(second_result[0].status, IntegrationEvent.Status.FAILED)
        self.assertEqual(event.delivery_attempts, 2)
        self.assertIsNone(event.next_retry_at)
        self.assertEqual(adapter.deliver.call_count, 2)

    @override_settings(EVENT_DELIVERY_ENABLED=True, EXTERNAL_APPLICATION_APIS_ENABLED=True)
    def test_claimed_event_cannot_be_claimed_or_delivered_twice(self):
        event = self.create_event()
        claim = _claim_next_event()
        self.assertEqual(claim[0], event.pk)
        adapter = Mock()

        results = process_pending_events(adapter_factory=lambda application: adapter)

        self.assertEqual(results, [])
        adapter.deliver.assert_not_called()
        event.refresh_from_db()
        self.assertEqual(event.status, IntegrationEvent.Status.PROCESSING)
        self.assertEqual(event.delivery_attempts, 1)

    def test_expired_worker_cannot_finalize_an_uncertain_event(self):
        event = self.create_event()
        first_event_id, first_token = _claim_next_event()
        event.refresh_from_db()
        event.processing_started_at = timezone.now() - timedelta(minutes=10)
        event.save(update_fields=('processing_started_at',))
        self.assertEqual(recover_stale_processing(lease_seconds=60), 1)
        with self.assertRaisesMessage(Exception, 'must be reconciled'):
            retry_event(event.pk)

        result = _finish_success(
            event.pk,
            first_token,
            DeliveryConfirmation(confirmed=True, status_code=201),
            1,
        )

        event.refresh_from_db()
        self.assertEqual(result.status, IntegrationEvent.Status.UNCERTAIN)
        self.assertEqual(event.status, IntegrationEvent.Status.UNCERTAIN)

    @override_settings(EVENT_DELIVERY_ENABLED=False, EXTERNAL_APPLICATION_APIS_ENABLED=False)
    def test_disabled_delivery_leaves_pending_event_untouched(self):
        event = self.create_event()
        adapter_factory = Mock()

        with self.assertRaisesMessage(EventProcessingDisabled, 'disabled'):
            process_pending_events(adapter_factory=adapter_factory)

        event.refresh_from_db()
        self.assertEqual(event.status, IntegrationEvent.Status.PENDING)
        self.assertEqual(event.delivery_attempts, 0)
        adapter_factory.assert_not_called()

    @override_settings(EVENT_DELIVERY_ENABLED=False, EXTERNAL_APPLICATION_APIS_ENABLED=False)
    def test_background_command_refuses_to_run_while_delivery_is_disabled(self):
        with self.assertRaisesMessage(CommandError, 'Event delivery is disabled'):
            call_command('process_events', once=True)

    @override_settings(EVENT_DELIVERY_ENABLED=True, EXTERNAL_APPLICATION_APIS_ENABLED=True)
    def test_background_command_refuses_to_run_without_verified_adapters(self):
        with self.assertRaisesMessage(CommandError, 'No verified destination adapters'):
            call_command('process_events', once=True)

    @override_settings(
        SYNCHRONIZATION_ENABLED=True,
        EXTERNAL_APPLICATION_APIS_ENABLED=True,
        EVENT_DELIVERY_ENABLED=False,
    )
    def test_background_command_can_process_manual_sync_without_event_delivery(self):
        call_command('process_events', once=True)

    @override_settings(EVENT_DELIVERY_ENABLED=True, EXTERNAL_APPLICATION_APIS_ENABLED=True)
    def test_unconfigured_destination_event_remains_pending(self):
        event = self.create_event()

        with self.assertRaisesMessage(EventProcessingDisabled, 'No verified destination adapters'):
            process_pending_events()

        event.refresh_from_db()
        self.assertEqual(event.status, IntegrationEvent.Status.PENDING)
        self.assertEqual(event.delivery_attempts, 0)
        with self.assertRaises(DestinationNotConfigured):
            adapter_for(self.destination)

    def test_expired_processing_lease_fails_for_manual_reconciliation(self):
        event = self.create_event(
            status=IntegrationEvent.Status.PROCESSING,
            processing_started_at=timezone.now() - timedelta(minutes=10),
        )

        recovered = recover_stale_processing(lease_seconds=60)

        event.refresh_from_db()
        self.assertEqual(recovered, 1)
        self.assertEqual(event.status, IntegrationEvent.Status.UNCERTAIN)
        self.assertIn('outcome is unknown', event.error_message)

    def test_uncertain_event_requires_explicit_reconciliation_before_retry(self):
        event = self.create_event(status=IntegrationEvent.Status.UNCERTAIN)

        with self.assertRaisesMessage(Exception, 'must be reconciled'):
            retry_event(event.pk)

        reconciled = reconcile_event(event.pk, outcome='NOT_DELIVERED')
        self.assertEqual(reconciled.status, IntegrationEvent.Status.FAILED)
        self.assertEqual(retry_event(event.pk).status, IntegrationEvent.Status.PENDING)

    @override_settings(DEBUG=True)
    def test_token_refresh_preserves_v2_and_legacy_event_configuration_snapshots(self):
        with override_settings(APPLICATION_CREDENTIALS_ENCRYPTION_KEY=Fernet.generate_key().decode()):
            self.source.auth_type = 'OAUTH2'
            self.source.auth_config = {
                'grant_type': 'client_credentials',
                'token_url': 'https://auth.example.test/token',
            }
            self.source.client_id = 'snapshot-client'
            self.source.client_secret = 'snapshot-secret'
            self.source.access_token = 'initial-access'
            self.source.refresh_token = 'initial-refresh'
            self.source.access_token_type = 'Bearer'
            self.source.access_token_expires_at = timezone.now() + timedelta(minutes=5)
            self.source.save(update_fields=(
                'auth_type',
                'auth_config',
                'client_id',
                'client_secret',
                'access_token',
                'refresh_token',
                'access_token_type',
                'access_token_expires_at',
            ))
            event, _ = ingest_event(
                source_application=self.source,
                event_type=self.definition.event_type,
                idempotency_key='oauth-token-snapshot-v2',
                payload={'contact': {'id': 1}},
            )
            self.assertEqual(event.configuration_snapshot['version'], 2)

            self.source.access_token = 'rotated-access'
            self.source.refresh_token = 'rotated-refresh'
            self.source.access_token_expires_at = timezone.now() + timedelta(hours=1)
            self.source.save(update_fields=(
                'access_token',
                'refresh_token',
                'access_token_expires_at',
            ))
            event.refresh_from_db()
            _validate_route(event)

            event.configuration_snapshot = build_event_configuration_snapshot(
                event.definition,
                version=1,
            )
            event.save(update_fields=('configuration_snapshot',))
            event.refresh_from_db()
            _validate_route(event)



class EventMappingValidationTests(TestCase):
    def test_malformed_mapping_entries_return_validation_errors(self):
        source = Application.objects.create(name='CRM')
        destination = Application.objects.create(name='DIALER')
        mapping = EntityMapping.objects.create(
            source_application=source,
            destination_application=destination,
            name='Malformed mapping',
            field_mappings=['not-an-object'],
        )

        with self.assertRaisesMessage(Exception, 'must be an object'):
            apply_mapping(mapping, {'contact': {'id': 1}})

    def test_mapping_serializer_rejects_non_string_transform_and_non_boolean_required(self):
        source = Application.objects.create(name='CRM')
        destination = Application.objects.create(name='DIALER')
        for field_mapping in (
            {'src': 'contact.id', 'dst': 'person.id', 'transform': []},
            {'src': 'contact.id', 'dst': 'person.id', 'required': 'yes'},
        ):
            with self.subTest(field_mapping=field_mapping):
                serializer = EntityMappingSerializer(data={
                    'name': 'Contact mapping',
                    'source': source.name,
                    'destination': destination.name,
                    'field_mappings': [field_mapping],
                    'is_active': True,
                })
                self.assertFalse(serializer.is_valid())

    def test_mapping_defaults_null_policies_and_deterministic_types(self):
        source = Application.objects.create(name='CRM')
        destination = Application.objects.create(name='DIALER')
        mapping = EntityMapping.objects.create(
            source_application=source,
            destination_application=destination,
            name='Typed mapping',
            field_mappings=[
                {'src': 'flags.active', 'dst': 'account.active', 'transform': 'Boolean'},
                {'src': 'values.count', 'dst': 'account.count', 'transform': 'Integer'},
                {'src': 'values.amount', 'dst': 'account.amount', 'transform': 'Decimal'},
                {'src': 'dates.started', 'dst': 'account.started', 'transform': 'Date'},
                {'src': 'dates.changed', 'dst': 'account.changed', 'transform': 'DateTime'},
                {'src': 'missing.value', 'dst': 'account.label', 'default': 'Unknown'},
                {'src': 'nullable.value', 'dst': 'account.omitted', 'null_policy': 'skip'},
            ],
        )

        result = apply_mapping(mapping, {
            'flags': {'active': 'false'},
            'values': {'count': '4', 'amount': '12.50'},
            'dates': {'started': '2025-03-10', 'changed': '2025-03-10T12:30:00Z'},
            'nullable': {'value': None},
        })

        self.assertEqual(result, {
            'account': {
                'active': False,
                'count': 4,
                'amount': 12.5,
                'started': '2025-03-10',
                'changed': '2025-03-10T12:30:00Z',
                'label': 'Unknown',
            },
        })

    def test_mapping_serializer_rejects_nested_destination_conflicts(self):
        source = Application.objects.create(name='CRM')
        destination = Application.objects.create(name='DIALER')
        serializer = EntityMappingSerializer(data={
            'name': 'Conflicting mapping',
            'source_application_id': source.pk,
            'destination_application_id': destination.pk,
            'field_mappings': [
                {'src': 'account.id', 'dst': 'account'},
                {'src': 'account.name', 'dst': 'account.name'},
            ],
        })
        self.assertFalse(serializer.is_valid())
        self.assertIn('nested paths', str(serializer.errors))

    def test_mapping_preview_is_non_networking(self):
        source = Application.objects.create(name='CRM')
        destination = Application.objects.create(name='DIALER')
        mapping = EntityMapping.objects.create(
            source_application=source,
            destination_application=destination,
            name='Preview mapping',
            field_mappings=[{'src': 'contact.id', 'dst': 'person.id'}],
        )
        staff = get_user_model().objects.create_user(username='mapping-preview-admin', password='test-password')
        assign_test_role(staff, 'application_admin')
        client = APIClient()
        client.force_authenticate(staff)

        with patch.object(ApplicationHTTPClient, 'request') as external_request:
            response = client.post(
                f'/api/events/mappings/{mapping.pk}/preview/',
                {'payload': {'contact': {'id': 12}}},
                format='json',
            )

        self.assertEqual(response.status_code, 200)
        self.assertTrue(response.data['preview'])
        self.assertEqual(response.data['mapped_payload'], {'person': {'id': 12}})
        external_request.assert_not_called()


class SynchronizationWorkflowTests(TestCase):
    def setUp(self):
        self.provider = ProviderDefinition.objects.create(
            connector_id='generic-rest',
            display_name='Generic REST',
            is_active=True,
        )
        self.source = Application.objects.create(
            name='Sync Source',
            provider_definition=self.provider,
            is_active=True,
        )
        self.destination = Application.objects.create(
            name='Sync Destination',
            provider_definition=self.provider,
            is_active=True,
        )
        self.source_operation = ApiOperation.objects.create(
            application=self.source,
            operation_key='source-records',
            name='Read records',
            method=ApiOperation.Method.GET,
            endpoint_path='records',
            is_active=True,
        )
        self.destination_operation = ApiOperation.objects.create(
            application=self.destination,
            operation_key='create-record',
            name='Create record',
            method=ApiOperation.Method.POST,
            endpoint_path='records',
            is_active=True,
        )
        self.mapping = EntityMapping.objects.create(
            source_application=self.source,
            destination_application=self.destination,
            source_operation=self.source_operation,
            destination_operation=self.destination_operation,
            name='Source to destination',
            field_mappings=[
                {'src': 'name', 'dst': 'contact.name'},
                {'src': 'target_id', 'dst': 'contact.id'},
            ],
        )
        self.definition = EventDefinition.objects.create(
            source_application=self.source,
            destination_application=self.destination,
            source_operation=self.source_operation,
            destination_operation=self.destination_operation,
            entity_mapping=self.mapping,
            event_type='sync.contact',
            synchronization_enabled=True,
            source_identity_path='id',
        )
        self.staff = get_user_model().objects.create_user(
            username='sync-admin',
            password='test-password',
            is_staff=True,
        )
        assign_test_role(self.staff, 'application_admin')

    def execute_result(self, records):
        service = Mock()
        service.execute.return_value = SimpleNamespace(
            execution_status='SUCCEEDED',
            response_data=records,
            error_category=None,
        )
        return service

    @override_settings(SYNCHRONIZATION_ENABLED=False, EXTERNAL_APPLICATION_APIS_ENABLED=True)
    def test_manual_sync_is_disabled_by_default_and_requires_permission(self):
        client = APIClient()
        client.force_authenticate(self.staff)
        response = client.post(f'/api/events/definitions/{self.definition.pk}/sync/', {}, format='json')
        self.assertEqual(response.status_code, 409)
        self.assertEqual(SynchronizationRun.objects.count(), 0)

        member = get_user_model().objects.create_user(username='sync-member', password='test-password')
        assign_test_role(member, 'member')
        client.force_authenticate(member)
        with override_settings(SYNCHRONIZATION_ENABLED=True):
            response = client.post(f'/api/events/definitions/{self.definition.pk}/sync/', {}, format='json')
        self.assertEqual(response.status_code, 403)
        self.assertEqual(SynchronizationRun.objects.count(), 0)

    @override_settings(SYNCHRONIZATION_ENABLED=True, EXTERNAL_APPLICATION_APIS_ENABLED=True)
    def test_sync_api_queues_audited_run_without_executing_external_request(self):
        client = APIClient()
        client.force_authenticate(self.staff)
        with patch('event_manager.synchronization.OperationExecutionService.execute') as execute:
            response = client.post(f'/api/events/definitions/{self.definition.pk}/sync/', {}, format='json')

        self.assertEqual(response.status_code, 202)
        self.assertEqual(response.data['status'], SynchronizationRun.Status.QUEUED)
        self.assertEqual(SynchronizationRun.objects.count(), 1)
        self.assertTrue(AdministrativeAuditLog.objects.filter(
            actor=self.staff,
            action='synchronization_run.queued',
        ).exists())
        execute.assert_not_called()

    @override_settings(SYNCHRONIZATION_ENABLED=True, EXTERNAL_APPLICATION_APIS_ENABLED=True)
    def test_sync_worker_reuses_get_operation_mapping_and_event_queue(self):
        run = queue_synchronization_run(self.definition)
        service = self.execute_result([
            {'id': 'source-1', 'name': 'Ada', 'target_id': 27},
        ])

        processed = process_queued_synchronizations(execution_service=service)

        run.refresh_from_db()
        event = IntegrationEvent.objects.get()
        self.assertEqual(len(processed), 1)
        self.assertEqual(run.status, SynchronizationRun.Status.PENDING_DELIVERY)
        self.assertEqual(run.retrieved_records, 1)
        self.assertEqual(run.mapped_records, 1)
        self.assertEqual(run.queued_events, 1)
        self.assertEqual(event.status, IntegrationEvent.Status.PENDING)
        self.assertEqual(event.configuration_snapshot['version'], 3)
        self.assertEqual(event.synchronization_run_id, run.pk)
        self.assertEqual(event.payload, {'id': 'source-1', 'name': 'Ada', 'target_id': 27})
        self.assertEqual(len(event.idempotency_key), 64)
        service.execute.assert_called_once_with(
            self.source_operation,
            input_data={},
            path_params={},
            query_params={},
        )

    @override_settings(SYNCHRONIZATION_ENABLED=True, EXTERNAL_APPLICATION_APIS_ENABLED=True)
    def test_sync_source_failure_queues_no_partial_events(self):
        run = queue_synchronization_run(self.definition)
        service = Mock()
        service.execute.return_value = SimpleNamespace(
            execution_status='FAILED',
            response_data=None,
            error_category='network_error',
        )

        process_queued_synchronizations(execution_service=service)

        run.refresh_from_db()
        self.assertEqual(run.status, SynchronizationRun.Status.FAILED)
        self.assertEqual(run.queued_events, 0)
        self.assertFalse(IntegrationEvent.objects.exists())
        self.assertEqual(run.error_details, [{'record': 0, 'category': 'network_error'}])

    @override_settings(
        SYNCHRONIZATION_ENABLED=True,
        EXTERNAL_APPLICATION_APIS_ENABLED=True,
        SYNCHRONIZATION_MAX_RECORDS=1,
    )
    def test_sync_record_limit_rejects_complete_response_without_queuing_partial_events(self):
        run = queue_synchronization_run(self.definition)
        service = self.execute_result([
            {'id': 'source-1', 'name': 'Ada', 'target_id': 27},
            {'id': 'source-2', 'name': 'Grace', 'target_id': 28},
        ])

        process_queued_synchronizations(execution_service=service)

        run.refresh_from_db()
        self.assertEqual(run.status, SynchronizationRun.Status.FAILED)
        self.assertEqual(run.retrieved_records, 2)
        self.assertEqual(run.queued_events, 0)
        self.assertFalse(IntegrationEvent.objects.exists())
        self.assertEqual(run.error_details, [{'record': 0, 'category': 'record_limit'}])

    @override_settings(SYNCHRONIZATION_ENABLED=True, EXTERNAL_APPLICATION_APIS_ENABLED=True)
    def test_changed_configuration_blocks_a_queued_run_before_source_execution(self):
        run = queue_synchronization_run(self.definition)
        self.source_operation.endpoint_path = 'records/changed'
        self.source_operation.save(update_fields=('endpoint_path', 'updated_at'))
        service = self.execute_result([])

        process_queued_synchronizations(execution_service=service)

        run.refresh_from_db()
        self.assertEqual(run.status, SynchronizationRun.Status.BLOCKED)
        service.execute.assert_not_called()
        self.assertFalse(IntegrationEvent.objects.exists())

    @override_settings(SYNCHRONIZATION_ENABLED=True, EXTERNAL_APPLICATION_APIS_ENABLED=True)
    def test_idempotency_skips_unchanged_source_versions(self):
        service = self.execute_result([{'id': 'source-1', 'name': 'Ada', 'target_id': 27}])
        first = queue_synchronization_run(self.definition)
        process_queued_synchronizations(execution_service=service)
        second = queue_synchronization_run(self.definition)
        process_queued_synchronizations(execution_service=service)

        first.refresh_from_db()
        second.refresh_from_db()
        self.assertEqual(first.queued_events, 1)
        self.assertEqual(second.skipped_records, 1)
        self.assertEqual(second.queued_events, 0)
        self.assertEqual(IntegrationEvent.objects.count(), 1)

    @override_settings(SYNCHRONIZATION_ENABLED=True, EXTERNAL_APPLICATION_APIS_ENABLED=True)
    def test_update_mode_uses_mapped_identity_only_as_destination_path_parameter(self):
        self.destination_operation.method = ApiOperation.Method.PATCH
        self.destination_operation.endpoint_path = 'records/{record_id}'
        self.destination_operation.save(update_fields=('method', 'endpoint_path', 'updated_at'))
        self.mapping.field_mappings.append({
            'src': 'target_id',
            'dst': 'contact.external_id',
        })
        self.mapping.save(update_fields=('field_mappings', 'updated_at'))
        self.definition.synchronization_mode = 'UPDATE_ONLY'
        self.definition.destination_identity_path = 'contact.external_id'
        self.definition.destination_path_parameter = 'record_id'
        self.definition.save(update_fields=(
            'synchronization_mode',
            'destination_identity_path',
            'destination_path_parameter',
            'updated_at',
        ))
        self.definition.full_clean()
        run = queue_synchronization_run(self.definition)
        service = self.execute_result([{'id': 'source-1', 'name': 'Ada', 'target_id': 'remote-27'}])

        process_queued_synchronizations(execution_service=service)

        event = IntegrationEvent.objects.get()
        run.refresh_from_db()
        self.assertEqual(run.queued_events, 1)
        self.assertEqual(event.destination_path_params, {'record_id': 'remote-27'})

    @override_settings(SYNCHRONIZATION_ENABLED=True, EXTERNAL_APPLICATION_APIS_ENABLED=True)
    def test_confirmed_event_delivery_reconciles_run_counters(self):
        run = queue_synchronization_run(self.definition)
        service = self.execute_result([{'id': 'source-1', 'name': 'Ada', 'target_id': 27}])
        process_queued_synchronizations(execution_service=service)
        adapter = Mock()
        adapter.deliver.return_value = DeliveryConfirmation(confirmed=True, status_code=201)

        with override_settings(EVENT_DELIVERY_ENABLED=True):
            process_pending_events(adapter_factory=lambda application: adapter)

        run.refresh_from_db()
        self.assertEqual(run.status, SynchronizationRun.Status.COMPLETED)
        self.assertEqual(run.confirmed_deliveries, 1)
        self.assertEqual(run.pending_deliveries, 0)

    @override_settings(SYNCHRONIZATION_ENABLED=True, EXTERNAL_APPLICATION_APIS_ENABLED=True)
    def test_manual_event_reconciliation_resolves_run_outcome(self):
        run = queue_synchronization_run(self.definition)
        service = self.execute_result([{'id': 'source-1', 'name': 'Ada', 'target_id': 27}])
        process_queued_synchronizations(execution_service=service)
        event = IntegrationEvent.objects.get()
        _claim_next_event()
        event.refresh_from_db()
        event.processing_started_at = timezone.now() - timedelta(minutes=10)
        event.save(update_fields=('processing_started_at',))
        recover_stale_processing(lease_seconds=60)
        run.refresh_from_db()
        self.assertEqual(run.status, SynchronizationRun.Status.PENDING_RECONCILIATION)
        self.assertEqual(run.uncertain_outcomes, 1)

        reconcile_event(event.pk, outcome='DELIVERED')

        run.refresh_from_db()
        self.assertEqual(run.status, SynchronizationRun.Status.COMPLETED)
        self.assertEqual(run.confirmed_deliveries, 1)
        self.assertEqual(run.uncertain_outcomes, 0)


class EventPayloadRetentionTests(TestCase):
    def setUp(self):
        self.source = Application.objects.create(name='Retention Source')
        self.destination = Application.objects.create(name='Retention Destination')
        self.definition = EventDefinition.objects.create(
            source_application=self.source,
            destination_application=self.destination,
            event_type='retention.test',
        )

    def create_event(self, key, status, payload, created_at):
        event = IntegrationEvent.objects.create(
            definition=self.definition,
            source_application=self.source,
            destination_application=self.destination,
            event_type=self.definition.event_type,
            idempotency_key=key,
            status=status,
            payload=payload,
        )
        IntegrationEvent.objects.filter(pk=event.pk).update(created_at=created_at)
        return event

    def test_redaction_requires_explicit_apply_and_preserves_event_rows(self):
        cutoff_date = timezone.now() - timedelta(days=31)
        old_event = self.create_event(
            'old-terminal',
            IntegrationEvent.Status.PROCESSED,
            {'person': {'email': 'private@example.test'}},
            cutoff_date,
        )
        pending_event = self.create_event(
            'old-pending',
            IntegrationEvent.Status.PENDING,
            {'person': {'email': 'pending@example.test'}},
            cutoff_date,
        )

        call_command('redact_event_payloads', older_than_days=30)
        old_event.refresh_from_db()
        pending_event.refresh_from_db()
        self.assertEqual(old_event.payload, {'person': {'email': 'private@example.test'}})
        self.assertEqual(pending_event.payload, {'person': {'email': 'pending@example.test'}})

        call_command('redact_event_payloads', older_than_days=30, apply=True)
        old_event.refresh_from_db()
        pending_event.refresh_from_db()
        self.assertEqual(old_event.payload, {})
        self.assertEqual(old_event.status, IntegrationEvent.Status.PROCESSED)
        self.assertTrue(IntegrationEvent.objects.filter(pk=old_event.pk).exists())
        self.assertEqual(pending_event.payload, {'person': {'email': 'pending@example.test'}})
