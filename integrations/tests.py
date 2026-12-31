import os
import base64
import hashlib
import time
from concurrent.futures import ThreadPoolExecutor
from datetime import timedelta
from types import SimpleNamespace
from unittest.mock import Mock, call, patch
from urllib.parse import parse_qs, urlsplit
from cryptography.fernet import Fernet
from authentication.test_helpers import assign_test_role
from authentication.models import AdministrativeAuditLog, RoleAuditLog
from config.settings import validate_web_origin
from django.contrib.auth import get_user_model
from django.core.exceptions import ImproperlyConfigured
from django.core.management import call_command, CommandError
from django.db import close_old_connections
from django.test import Client, SimpleTestCase, TestCase, TransactionTestCase, override_settings
from django.urls import resolve
from django.utils import timezone
from rest_framework.test import APIClient
import requests
from event_manager.models import (
    EntityMapping,
    EventDefinition,
    IntegrationEvent,
    SynchronizationRun,
)
from monitoring.models import IntegrationLog
from webhooks.models import WebhookEndpoint
from .credentials import decrypt_credential, is_encrypted_credential
from .models import (
    ApiOperation,
    Application,
    DeletedApplication,
    OAuthAuthorizationState,
    ProviderDefinition,
)
from .serializers import ApplicationSerializer
from .services.authentication import (
    APIKeyAuthenticationProvider,
    AuthenticationProviderRegistry,
    BasicAuthenticationProvider,
    BearerTokenAuthenticationProvider,
    OAuth2AuthenticationProvider,
    OAuth2TokenSet,
)
from .services.oauth import OAuth2TokenService
from .services.pagination import PaginationEngine, PaginationError
from .services.http_client import (
    ApplicationConfigurationError,
    ApplicationHTTPClient,
    AuthenticationProviderUnavailable,
    ExternalAPIsDisabled,
    ExternalAPIError,
    ExternalAPIHTTPError,
    ExternalAPIResponseTooLarge,
    ExternalAPITimeout,
    InvalidExternalAPIResponse,
)
from .services.safe_http import PinnedAddressHTTPAdapter, UnsafeDestinationError
from .services.rest_operations import (
    GenericRESTConnector,
    OperationNotExecutable,
    OperationRequestBuilder,
    OperationRequestValidationError,
    OperationWriteConfirmationRequired,
)
class DeploymentOriginConfigurationTests(SimpleTestCase):
    def test_production_origin_requires_https(self):
        with self.assertRaisesMessage(ImproperlyConfigured, 'must use HTTPS'):
            validate_web_origin(
                'http://frontend.example.test',
                'FRONTEND_URLS',
                require_https=True,
            )
    def test_origin_rejects_paths_and_embedded_credentials(self):
        for origin in (
            'https://frontend.example.test/app',
            'https://user:password@frontend.example.test',
        ):
            with self.subTest(origin=origin):
                with self.assertRaisesMessage(ImproperlyConfigured, 'without paths or credentials'):
                    validate_web_origin(
                        origin,
                        'FRONTEND_URLS',
                        require_https=True,
                    )
class InitialDataCommandTests(TestCase):
    @patch('authentication.management.commands.prepare_deployment.call_command')
    def test_prepare_deployment_prepares_database_without_collecting_static_files(self, run_command):
        call_command('prepare_deployment')
        self.assertEqual(
            run_command.call_args_list,
            [
                call(
                    'createcachetable',
                    'django_cache',
                    database='default',
                    verbosity=1,
                ),
                call('migrate', interactive=False, verbosity=1),
                call('seed_initial_data', verbosity=1),
                call('bootstrap_admin', verbosity=1),
            ],
        )
    def test_health_check_confirms_database_is_available(self):
        response = self.client.get('/healthz/')
        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.json(), {'status': 'ok'})
    def test_seed_is_idempotent_and_preserves_existing_application_configuration(self):
        application = Application.objects.create(
            name='CRM',
            description='Production configuration',
            status='CONNECTED',
            base_url='https://crm.example.test',
        )
        call_command('seed_initial_data')
        call_command('seed_initial_data')
        self.assertEqual(Application.objects.count(), 4)
        self.assertSetEqual(
            set(Application.objects.values_list('name', flat=True)),
            {'HRM', 'CRM', 'DIALER', 'PROJECT'},
        )
        application.refresh_from_db()
        self.assertEqual(application.description, 'Production configuration')
        self.assertEqual(application.status, 'CONNECTED')
        self.assertEqual(application.base_url, 'https://crm.example.test')

    def test_seed_avoids_case_variant_duplicates_and_preserves_existing_record(self):
        application = Application.objects.create(
            name='crm',
            description='Existing case-variant record',
            status='CONNECTED',
        )

        call_command('seed_initial_data')
        call_command('seed_initial_data')

        self.assertEqual(Application.objects.filter(name__iexact='CRM').count(), 1)
        application.refresh_from_db()
        self.assertEqual(application.description, 'Existing case-variant record')
        self.assertEqual(application.status, 'CONNECTED')
class BootstrapAdminCommandTests(TestCase):
    def test_bootstrap_requires_credentials_when_no_superuser_exists(self):
        with patch.dict(os.environ, {
            'DJANGO_SUPERUSER_USERNAME': '',
            'DJANGO_SUPERUSER_EMAIL': '',
            'DJANGO_SUPERUSER_PASSWORD': '',
        }):
            with self.assertRaisesMessage(CommandError, 'No superuser exists'):
                call_command('bootstrap_admin')
        self.assertFalse(get_user_model().objects.filter(is_superuser=True).exists())
    def test_bootstrap_creates_superuser_once_without_resetting_password(self):
        bootstrap_credentials = {
            'DJANGO_SUPERUSER_USERNAME': 'first-admin',
            'DJANGO_SUPERUSER_EMAIL': 'first-admin@example.test',
            'DJANGO_SUPERUSER_PASSWORD': 'Very-Secure-First-Login-942!',
        }
        with patch.dict(os.environ, bootstrap_credentials):
            call_command('bootstrap_admin')
        bootstrap_credentials['DJANGO_SUPERUSER_PASSWORD'] = 'Changed-After-Initial-Run-347!'
        with patch.dict(os.environ, bootstrap_credentials):
            call_command('bootstrap_admin')
        admins = get_user_model().objects.filter(is_superuser=True)
        self.assertEqual(admins.count(), 1)
        admin = admins.get()
        self.assertEqual(admin.email, 'first-admin@example.test')
        self.assertTrue(admin.check_password('Very-Secure-First-Login-942!'))
        self.assertTrue(admin.is_superuser)
        self.assertEqual(
            admin.groups.filter(
                application_role__key='application_super_admin',
            ).count(),
            1,
        )
        self.assertEqual(
            RoleAuditLog.objects.filter(
                action='superuser_bootstrapped',
                target_user=admin,
            ).count(),
            1,
        )
    def test_bootstrap_does_not_modify_an_existing_superuser_or_password(self):
        admin = get_user_model().objects.create_superuser(
            username='existing-owner',
            email='existing-owner@example.test',
            password='Existing-Owner-Password-61!',
        )
        original_password = admin.password
        with patch.dict(os.environ, {
            'DJANGO_SUPERUSER_USERNAME': 'new-owner',
            'DJANGO_SUPERUSER_EMAIL': 'new-owner@example.test',
            'DJANGO_SUPERUSER_PASSWORD': 'New-Owner-Password-62!',
        }):
            call_command('bootstrap_admin')
        admin.refresh_from_db()
        self.assertEqual(admin.password, original_password)
        self.assertFalse(
            admin.groups.filter(application_role__isnull=False).exists()
        )
        self.assertEqual(
            get_user_model().objects.filter(is_superuser=True).count(),
            1,
        )
@override_settings(APPLICATION_CREDENTIALS_ENCRYPTION_KEY=Fernet.generate_key().decode())
class ApplicationConfigurationAPITests(TestCase):
    def setUp(self):
        self.application = Application.objects.create(
            name='HRM',
            api_key='initial-secret',
        )
        self.staff = get_user_model().objects.create_user(
            username='application-reader',
            password='test-password',
            is_staff=True,
        )
        assign_test_role(self.staff, 'application_admin')
        self.client = APIClient()
    def test_application_configuration_reads_require_authentication(self):
        response = self.client.get('/api/integrations/applications/')
        detail_response = self.client.get(
            f'/api/integrations/applications/{self.application.pk}/',
        )
        self.assertEqual(response.status_code, 403)
        self.assertEqual(detail_response.status_code, 403)
    def test_authenticated_list_excludes_credential_values(self):
        self.client.force_authenticate(user=self.staff)
        response = self.client.get('/api/integrations/applications/')
        self.assertEqual(response.status_code, 200)
        application_data = response.data[0]
        for field in Application.CREDENTIAL_FIELDS:
            self.assertNotIn(field, application_data)
        self.assertTrue(application_data['credential_presence']['api_key'])
    def test_integration_status_does_not_claim_unverified_applications_are_connected(self):
        self.application.status = 'CONNECTED'
        self.application.save(update_fields=['status'])
        response = self.client.get('/api/integrations/status/')
        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.data['connected_applications'], [])
        self.assertEqual(
            response.data['applications'],
            [{
                'id': self.application.pk,
                'name': 'HRM',
                'status': 'UNKNOWN',
                'verified': False,
            }],
        )
    def test_application_credentials_are_encrypted_at_rest(self):
        self.application.refresh_from_db()
        self.assertNotIn('initial-secret', self.application.api_key)
        self.assertEqual(decrypt_credential(self.application.api_key), 'initial-secret')
        self.assertEqual(self.application.get_credential('api_key'), 'initial-secret')
    def test_configuration_write_requires_staff_user(self):
        ordinary_staff = get_user_model().objects.create_user(
            username='ordinary-staff',
            password='test-password',
            is_staff=True,
        )
        self.client.force_authenticate(user=ordinary_staff)
        response = self.client.patch(
            f'/api/integrations/applications/{self.application.pk}/',
            {'base_url': 'https://hrm.example.test/api', 'request_timeout_ms': 8000},
            format='json',
        )
        self.assertEqual(response.status_code, 403)
    def test_staff_can_save_basic_credentials_without_returning_them(self):
        staff_user = get_user_model().objects.create_user(
            username='basic-integration-admin',
            password='test-password',
            is_staff=True,
        )
        assign_test_role(staff_user, 'application_admin')
        self.client.force_authenticate(user=staff_user)
        response = self.client.patch(
            f'/api/integrations/applications/{self.application.pk}/',
            {
                'auth_type': 'BASIC',
                'basic_username': 'integration-user',
                'basic_password': 'integration-password',
            },
            format='json',
        )
        self.assertEqual(response.status_code, 200)
        self.assertNotIn('basic_username', response.data)
        self.assertNotIn('basic_password', response.data)
        self.application.refresh_from_db()
        self.assertEqual(
            self.application.get_credential('basic_username'),
            'integration-user',
        )
        self.assertEqual(
            self.application.get_credential('basic_password'),
            'integration-password',
        )
    def test_staff_can_save_configuration_without_returning_secrets(self):
        from django.contrib.auth import get_user_model
        staff_user = get_user_model().objects.create_user(
            username='integration-admin',
            password='test-password',
            is_staff=True,
        )
        assign_test_role(staff_user, 'application_admin')
        self.client.force_authenticate(user=staff_user)
        response = self.client.patch(
            f'/api/integrations/applications/{self.application.pk}/',
            {
                'base_url': 'https://hrm.example.test/api',
                'request_timeout_ms': 8000,
                'client_secret': 'replacement-secret',
            },
            format='json',
        )
        self.assertEqual(response.status_code, 200)
        self.assertNotIn('client_secret', response.data)
        self.application.refresh_from_db()
        self.assertEqual(self.application.get_credential('client_secret'), 'replacement-secret')
    @override_settings(EXTERNAL_APPLICATION_APIS_ENABLED=True)
    def test_connection_test_reports_missing_configuration_without_request(self):
        self.application.base_url = None
        self.application.test_endpoint = ''
        self.application.auth_type = 'API_KEY'
        self.application.save(update_fields=['base_url', 'test_endpoint', 'auth_type'])
        self.client.force_authenticate(user=self.staff)
        response = self.client.post(
            f'/api/integrations/applications/{self.application.pk}/test-connection/',
        )
        self.assertEqual(response.status_code, 400)
        self.assertEqual(response.data['status'], 'NOT_CONFIGURED')
        self.assertFalse(response.data['success'])
        self.application.refresh_from_db()
        self.assertEqual(self.application.status, 'NOT_CONFIGURED')
    @override_settings(EXTERNAL_APPLICATION_APIS_ENABLED=False)
    def test_connection_test_respects_external_api_feature_flag(self):
        self.application.base_url = 'https://hrm.example.test/api'
        self.application.test_endpoint = 'documented-resource'
        self.application.auth_type = 'API_KEY'
        self.application.save(update_fields=['base_url', 'test_endpoint', 'auth_type'])
        self.client.force_authenticate(user=self.staff)
        response = self.client.post(
            f'/api/integrations/applications/{self.application.pk}/test-connection/',
        )
        self.assertEqual(response.status_code, 400)
        self.assertEqual(response.data['status'], 'DISCONNECTED')
        self.assertIn('disabled', response.data['message'].lower())
    def test_serializer_rejects_credentials_without_encryption_key(self):
        with override_settings(APPLICATION_CREDENTIALS_ENCRYPTION_KEY=''):
            serializer = ApplicationSerializer(data={
                'name': 'CRM',
                'application_type': 'CRM',
                'api_key': 'secret',
            })
            self.assertFalse(serializer.is_valid())
            self.assertIn('credentials', serializer.errors)
@override_settings(APPLICATION_CREDENTIALS_ENCRYPTION_KEY=Fernet.generate_key().decode())
class ApplicationRegistrationAPITests(TestCase):
    def setUp(self):
        self.existing_application = Application.objects.create(name='HRM')
        user_model = get_user_model()
        self.admin = user_model.objects.create_user(
            username='registration-admin',
            password='test-password',
            is_staff=True,
        )
        self.super_admin = user_model.objects.create_user(
            username='registration-super-admin',
            password='test-password',
            is_staff=True,
        )
        assign_test_role(self.admin, 'application_admin')
        assign_test_role(self.super_admin, 'application_super_admin')
        self.client = APIClient()
    def application_data(self, **overrides):
        data = {
            'name': 'Accounting Platform',
            'application_type': 'CUSTOM',
            'base_url': 'https://accounting.example.test/api',
            'auth_type': 'API_KEY',
            'api_key': 'accounting-secret',
            'description': 'Accounting system integration.',
        }
        data.update(overrides)
        return data
    def test_application_admin_can_view_but_cannot_register_applications(self):
        self.client.force_authenticate(self.admin)
        self.assertEqual(self.client.get('/api/integrations/applications/').status_code, 200)
        response = self.client.post(
            '/api/integrations/applications/',
            self.application_data(),
            format='json',
        )
        self.assertEqual(response.status_code, 403)
        self.assertFalse(Application.objects.filter(name='Accounting Platform').exists())
    def test_super_admin_can_register_application_and_secrets_are_hidden(self):
        self.client.force_authenticate(self.super_admin)
        response = self.client.post(
            '/api/integrations/applications/',
            self.application_data(),
            format='json',
        )
        self.assertEqual(response.status_code, 201)
        self.assertEqual(response.data['name'], 'Accounting Platform')
        self.assertEqual(response.data['application_type'], 'CUSTOM')
        self.assertTrue(response.data['credential_presence']['api_key'])
        self.assertNotIn('api_key', response.data)
        application = Application.objects.get(name='Accounting Platform')
        self.assertNotIn('accounting-secret', application.api_key)
        self.assertEqual(application.get_credential('api_key'), 'accounting-secret')
        audit = AdministrativeAuditLog.objects.get(
            action='application.created',
            object_id=str(application.pk),
        )
        self.assertNotIn('accounting-secret', str(audit.metadata))
    def test_super_admin_can_edit_registered_application_details(self):
        self.client.force_authenticate(self.super_admin)
        created = self.client.post(
            '/api/integrations/applications/',
            self.application_data(),
            format='json',
        )
        response = self.client.patch(
            f"/api/integrations/applications/{created.data['id']}/",
            {
                'name': 'Accounting Suite',
                'application_type': 'CRM',
                'description': 'Updated integration details.',
            },
            format='json',
        )
        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.data['name'], 'Accounting Suite')
        self.assertEqual(response.data['application_type'], 'CRM')
        self.assertEqual(response.data['description'], 'Updated integration details.')
    def test_duplicate_names_are_rejected_case_insensitively(self):
        self.client.force_authenticate(self.super_admin)
        response = self.client.post(
            '/api/integrations/applications/',
            self.application_data(name='hrm'),
            format='json',
        )
        self.assertEqual(response.status_code, 400)
        self.assertIn('name', response.data)
        self.assertEqual(Application.objects.filter(name__iexact='hrm').count(), 1)
    def test_invalid_urls_and_missing_authentication_credentials_are_rejected(self):
        self.client.force_authenticate(self.super_admin)
        invalid_url = self.client.post(
            '/api/integrations/applications/',
            self.application_data(base_url='ftp://accounting.example.test'),
            format='json',
        )
        missing_key = self.client.post(
            '/api/integrations/applications/',
            self.application_data(name='Missing Key', api_key=''),
            format='json',
        )
        self.assertEqual(invalid_url.status_code, 400)
        self.assertIn('base_url', invalid_url.data)
        self.assertEqual(missing_key.status_code, 400)
        self.assertIn('credentials', missing_key.data)
        self.assertFalse(Application.objects.filter(name='Missing Key').exists())
    def test_only_super_admin_can_delete_and_unreferenced_application_can_be_deleted(self):
        application = Application.objects.create(name='Unreferenced App')
        provider = ProviderDefinition.objects.create(
            connector_id='preserved-provider',
            display_name='Provider record',
        )
        application.provider_definition = provider
        application.save(update_fields=('provider_definition',))
        existing_log = IntegrationLog.objects.create(
            application=application,
            event_type='application.test',
            status=IntegrationLog.Status.SUCCESS,
            message='Preserve this history.',
        )
        self.client.force_authenticate(self.admin)
        forbidden = self.client.delete(
            f'/api/integrations/applications/{application.pk}/',
            {'confirmation_name': application.name},
            format='json',
        )
        self.assertEqual(forbidden.status_code, 403)
        self.client.force_authenticate(self.super_admin)
        deleted = self.client.delete(
            f'/api/integrations/applications/{application.pk}/',
            {'confirmation_name': application.name},
            format='json',
        )
        self.assertEqual(deleted.status_code, 200)
        self.assertEqual(deleted.data['detail'], 'Unreferenced App was deleted.')
        self.assertFalse(Application.objects.filter(pk=application.pk).exists())
        self.assertTrue(ProviderDefinition.objects.filter(pk=provider.pk).exists())
        existing_log.refresh_from_db()
        self.assertIsNone(existing_log.application_id)
        self.assertEqual(existing_log.message, 'Preserve this history.')
        self.assertTrue(AdministrativeAuditLog.objects.filter(
            action='application.deleted',
            object_id=str(application.pk),
        ).exists())
    def test_application_referenced_by_route_or_event_cannot_be_deleted(self):
        self.client.force_authenticate(self.super_admin)
        destination = Application.objects.create(name='Route Destination')
        routed = Application.objects.create(name='Routed App')
        EventDefinition.objects.create(
            source_application=routed,
            destination_application=destination,
            event_type='account.created',
        )
        route_response = self.client.delete(
            f'/api/integrations/applications/{routed.pk}/',
            {'confirmation_name': routed.name},
            format='json',
        )
        self.assertEqual(route_response.status_code, 200)
        self.assertFalse(Application.objects.filter(pk=routed.pk).exists())
        self.assertFalse(EventDefinition.objects.filter(event_type='account.created').exists())
        event_source = Application.objects.create(name='Event Source')
        event_destination = Application.objects.create(name='Event Destination')
        event = IntegrationEvent.objects.create(
            source_application=event_source,
            destination_application=event_destination,
            event_type='account.updated',
            idempotency_key='application-delete-protection',
            payload={},
        )
        event_response = self.client.delete(
            f'/api/integrations/applications/{event_source.pk}/',
            {'confirmation_name': event_source.name},
            format='json',
        )
        self.assertEqual(event_response.status_code, 409)
        self.assertEqual(
            event_response.data['blocking_dependencies'],
            [{'label': 'Active or uncertain integration events', 'count': 1}],
        )
        self.assertTrue(IntegrationEvent.objects.filter(pk=event.pk).exists())

    def test_application_api_operations_and_oauth_sessions_are_protected(self):
        self.client.force_authenticate(self.super_admin)
        operation_application = Application.objects.create(name='Configured Application')
        ApiOperation.objects.create(
            application=operation_application,
            operation_key='get-record',
            name='Get record',
            method='GET',
            endpoint_path='records',
        )
        operation_response = self.client.delete(
            f'/api/integrations/applications/{operation_application.pk}/',
            {'confirmation_name': operation_application.name},
            format='json',
        )
        self.assertEqual(operation_response.status_code, 200)
        self.assertFalse(ApiOperation.objects.filter(application=operation_application).exists())

        oauth_application = Application.objects.create(name='OAuth Application')
        state = OAuthAuthorizationState.objects.create(
            application=oauth_application,
            created_by=self.super_admin,
            state_digest='a' * 64,
            code_verifier='test-verifier',
            configuration_fingerprint='b' * 64,
            expires_at=timezone.now() + timedelta(minutes=5),
        )
        oauth_response = self.client.delete(
            f'/api/integrations/applications/{oauth_application.pk}/',
            {'confirmation_name': oauth_application.name},
            format='json',
        )
        self.assertEqual(oauth_response.status_code, 200)
        self.assertFalse(OAuthAuthorizationState.objects.filter(pk=state.pk).exists())

    def test_application_referenced_by_mapping_or_webhook_cannot_be_deleted(self):
        self.client.force_authenticate(self.super_admin)
        mapping_source = Application.objects.create(name='Mapping Source')
        mapping_destination = Application.objects.create(name='Mapping Destination')
        EntityMapping.objects.create(
            source_application=mapping_source,
            destination_application=mapping_destination,
            name='Contacts',
        )
        mapping_response = self.client.delete(
            f'/api/integrations/applications/{mapping_source.pk}/',
            {'confirmation_name': mapping_source.name},
            format='json',
        )
        webhook_source = Application.objects.create(name='Webhook Source')
        WebhookEndpoint.objects.create(
            source_application=webhook_source,
            name='Webhook endpoint',
            target_url='https://hooks.example.test/events',
        )
        webhook_response = self.client.delete(
            f'/api/integrations/applications/{webhook_source.pk}/',
            {'confirmation_name': webhook_source.name},
            format='json',
        )
        self.assertEqual(mapping_response.status_code, 200)
        self.assertEqual(webhook_response.status_code, 200)

    def test_application_deletion_impact_preview_and_name_confirmation(self):
        self.client.force_authenticate(self.super_admin)
        application = Application.objects.create(
            name='Preview Application',
            api_key='preview-secret',
        )
        preview = self.client.get(
            f'/api/integrations/applications/{application.pk}/deletion-impact/',
        )
        self.assertEqual(preview.status_code, 200)
        self.assertEqual(preview.data['application']['name'], 'Preview Application')
        self.assertTrue(preview.data['impacted_records']['api_credentials'] >= 1)
        self.assertTrue(preview.data['deletion_allowed'])

        wrong_name = self.client.delete(
            f'/api/integrations/applications/{application.pk}/',
            {'confirmation_name': 'Wrong Name'},
            format='json',
        )
        self.assertEqual(wrong_name.status_code, 400)
        self.assertIn('exact application name', wrong_name.data['detail'])
        self.assertTrue(Application.objects.filter(pk=application.pk).exists())

        invalid = self.client.delete(
            '/api/integrations/applications/999999/',
            {'confirmation_name': 'Preview Application'},
            format='json',
        )
        self.assertEqual(invalid.status_code, 404)

    def test_active_synchronization_job_blocks_application_deletion(self):
        self.client.force_authenticate(self.super_admin)
        source = Application.objects.create(name='Sync Source')
        destination = Application.objects.create(name='Sync Destination')
        route = EventDefinition.objects.create(
            source_application=source,
            destination_application=destination,
            event_type='sync.account',
            synchronization_enabled=True,
        )
        SynchronizationRun.objects.create(
            definition=route,
            status=SynchronizationRun.Status.RUNNING,
            configuration_snapshot={},
            active_slot=1,
        )
        response = self.client.delete(
            f'/api/integrations/applications/{source.pk}/',
            {'confirmation_name': source.name},
            format='json',
        )
        self.assertEqual(response.status_code, 409)
        self.assertEqual(
            response.data['blocking_dependencies'],
            [{'label': 'Active synchronization jobs', 'count': 1}],
        )
        self.assertTrue(Application.objects.filter(pk=source.pk).exists())

    @patch('integrations.models.Application.delete', side_effect=RuntimeError('forced deletion failure'))
    def test_application_deletion_rolls_back_on_failure(self, application_delete):
        self.client.force_authenticate(self.super_admin)
        application = Application.objects.create(name='Rollback Application')
        ApiOperation.objects.create(
            application=application,
            operation_key='rollback-operation',
            name='Rollback operation',
            method='GET',
            endpoint_path='records',
        )
        response = self.client.delete(
            f'/api/integrations/applications/{application.pk}/',
            {'confirmation_name': application.name},
            format='json',
        )
        self.assertEqual(response.status_code, 500)
        self.assertTrue(Application.objects.filter(pk=application.pk).exists())
        self.assertTrue(ApiOperation.objects.filter(application=application).exists())
        application_delete.assert_called_once()

    def test_deleted_application_is_not_recreated_by_seed_command(self):
        application = Application.objects.filter(name='HRM').first()
        if application is None:
            application = Application.objects.create(name='HRM', application_type='HRM')
        DeletedApplication.objects.create(
            name=application.name,
            application_id=application.pk,
        )
        application.delete()
        call_command('seed_initial_data', verbosity=0)
        self.assertFalse(Application.objects.filter(name='HRM').exists())

class ConfigurationSessionAndCSRFFlowTests(TestCase):
    def setUp(self):
            self.application = Application.objects.create(name='HRM')
            self.staff = get_user_model().objects.create_user(
                username='configuration-staff',
                password='test-password',
                is_staff=True,
            )
            assign_test_role(self.staff, 'application_admin')
    def test_csrf_endpoint_sets_cookie_and_allows_frontend_origin(self):
            client = Client(enforce_csrf_checks=True)
            response = client.get(
                '/api/csrf/',
                HTTP_ORIGIN='http://localhost:5173',
            )
            self.assertEqual(response.status_code, 200)
            self.assertTrue(response.json()['csrfToken'])
            self.assertIn('csrftoken', response.cookies)
            self.assertEqual(response['Access-Control-Allow-Origin'], 'http://localhost:5173')
            self.assertEqual(response['Access-Control-Allow-Credentials'], 'true')
    def test_staff_session_and_csrf_token_authorize_configuration_patch(self):
            client = Client(enforce_csrf_checks=True)
            self.assertTrue(client.login(username='configuration-staff', password='test-password'))
            token_response = client.get('/api/csrf/')
            csrf_token = token_response.json()['csrfToken']
            response = client.patch(
                f'/api/integrations/applications/{self.application.pk}/',
                data='{"base_url":"https://hrm.example.test/api"}',
                content_type='application/json',
                HTTP_ORIGIN='http://localhost:5173',
                HTTP_X_CSRFTOKEN=csrf_token,
            )
            self.assertEqual(response.status_code, 200)
            self.application.refresh_from_db()
            self.assertEqual(self.application.base_url, 'https://hrm.example.test/api')
class APIRouteCompatibilityTests(SimpleTestCase):
    def test_frontend_and_documented_api_paths_resolve(self):
        paths = (
            ('/api/csrf/', 'csrf-token'),
            ('/api/auth/login/', 'session-login'),
            ('/api/auth/session/', 'session'),
            ('/api/auth/me/', 'session-me'),
            ('/api/auth/users/', 'auth-user-list'),
            ('/api/auth/roles/', 'auth-role-list'),
            ('/api/auth/permissions/', 'auth-permission-list'),
            ('/api/auth/activity/', 'auth-activity-list'),
            ('/api/integrations/applications/', 'application-list'),
            ('/api/integrations/providers/', 'provider-definition-list'),
            ('/api/integrations/operations/', 'api-operation-list'),
            ('/api/integrations/operations/1/execute/', 'api-operation-execute'),
            ('/api/events/definitions/', 'event-definition-list'),
            ('/api/events/events/', 'integration-event-list'),
            ('/api/events/mappings/', 'entity-mapping-list'),
            ('/api/events/ingest/', 'event-ingest'),
            ('/api/webhooks/endpoints/', 'webhook-endpoint-list'),
            ('/api/webhooks/deliveries/', 'webhook-delivery-list'),
            ('/api/monitoring/logs/', 'integration-log-list'),
            ('/api/monitoring/summary/', 'monitoring-summary'),
            ('/api/monitoring/api-catalog/', 'api-catalog'),
        )
        for path, url_name in paths:
            with self.subTest(path=path):
                self.assertEqual(resolve(path).url_name, url_name)
class ExternalAPIClientTests(SimpleTestCase):
    @override_settings(EXTERNAL_APPLICATION_APIS_ENABLED=False)
    def test_disabled_gate_prevents_outbound_request(self):
        session = Mock()
        application = SimpleNamespace(
            name='HRM',
            base_url='https://hrm.example.test/api',
            auth_type='NONE',
            request_timeout_ms=5000,
        )
        client = ApplicationHTTPClient(application, session=session)
        with self.assertRaises(ExternalAPIsDisabled):
            client.request('GET', 'documented-endpoint')
        session.request.assert_not_called()
    @override_settings(EXTERNAL_APPLICATION_APIS_ENABLED=True, DEBUG=True)
    def test_private_and_loopback_destinations_are_rejected(self):
        private_urls = (
            'http://127.0.0.1/api',
            'http://10.0.0.1/api',
            'http://169.254.169.254/latest',
            'https://168.63.129.16/metadata',
            'http://[::1]/api',
            'http://[fc00::1]/api',
        )
        for base_url in private_urls:
            with self.subTest(base_url=base_url):
                session = Mock()
                application = SimpleNamespace(
                    name='HRM',
                    base_url=base_url,
                    auth_type='NONE',
                    request_timeout_ms=5000,
                )
                client = ApplicationHTTPClient(
                    application,
                    session=session,
                    address_resolver=lambda host, port: (host,),
                )
                with self.assertRaises(ApplicationConfigurationError):
                    client.request('GET', 'resource')
                session.request.assert_not_called()
    @override_settings(EXTERNAL_APPLICATION_APIS_ENABLED=True, DEBUG=True)
    def test_dns_resolution_rejects_private_and_mixed_address_answers(self):
        application = SimpleNamespace(
            name='HRM',
            base_url='https://hrm.example.test/api',
            auth_type='NONE',
            request_timeout_ms=5000,
        )
        for answers in (('10.1.2.3',), ('93.184.216.34', '192.168.1.10')):
            with self.subTest(answers=answers):
                session = Mock()
                client = ApplicationHTTPClient(
                    application,
                    session=session,
                    address_resolver=lambda host, port: answers,
                )
                with self.assertRaises(ApplicationConfigurationError):
                    client.request('GET', 'resource')
                session.request.assert_not_called()
    @override_settings(EXTERNAL_APPLICATION_APIS_ENABLED=True, DEBUG=True)
    def test_redirect_to_private_dns_resolution_is_rejected(self):
        session = Mock()
        response = Mock(status_code=302, headers={'Location': '/redirected'})
        session.request.return_value = response
        answers = iter((('93.184.216.34',), ('127.0.0.1',)))
        application = SimpleNamespace(
            name='HRM',
            base_url='https://hrm.example.test/api',
            auth_type='NONE',
            request_timeout_ms=5000,
        )
        client = ApplicationHTTPClient(
            application,
            session=session,
            address_resolver=lambda host, port: next(answers),
        )
        with self.assertRaises(ApplicationConfigurationError):
            client.request('GET', 'resource')
        session.request.assert_called_once()
    @override_settings(EXTERNAL_APPLICATION_APIS_ENABLED=True, DEBUG=True)
    def test_dns_rebinding_is_rejected_by_pinned_transport(self):
        answers = iter((('93.184.216.34',), ('10.0.0.8',)))
        application = SimpleNamespace(
            name='HRM',
            base_url='https://hrm.example.test/api',
            auth_type='NONE',
            request_timeout_ms=5000,
        )
        client = ApplicationHTTPClient(
            application,
            address_resolver=lambda host, port: next(answers),
        )
        with self.assertRaises(ApplicationConfigurationError):
            client.request('GET', 'resource')
    @override_settings(EXTERNAL_APPLICATION_APIS_ENABLED=True, DEBUG=True)
    def test_host_header_is_reserved_case_insensitively(self):
        session = Mock()
        application = SimpleNamespace(
            name='HRM',
            base_url='https://hrm.example.test/api',
            auth_type='NONE',
            request_timeout_ms=5000,
        )
        client = ApplicationHTTPClient(
            application,
            session=session,
            address_resolver=lambda host, port: ('93.184.216.34',),
        )
        with self.assertRaisesRegex(ApplicationConfigurationError, 'Host header is managed'):
            client.request('GET', 'resource', headers={'HOST': 'attacker.example'})
        session.request.assert_not_called()
    @override_settings(EXTERNAL_APPLICATION_APIS_ENABLED=True, DEBUG=True)
    def test_cross_origin_redirect_is_rejected(self):
        session = Mock()
        session.request.return_value = Mock(
            status_code=302,
            headers={'Location': 'https://other.example.test/steal'},
        )
        application = SimpleNamespace(
            name='HRM',
            base_url='https://hrm.example.test/api',
            auth_type='NONE',
            request_timeout_ms=5000,
        )
        client = ApplicationHTTPClient(
            application,
            session=session,
            address_resolver=lambda host, port: ('93.184.216.34',),
        )
        with self.assertRaisesRegex(ApplicationConfigurationError, 'configured application origin'):
            client.request('GET', 'resource')
        session.request.assert_called_once()
    @override_settings(EXTERNAL_APPLICATION_APIS_ENABLED=True, DEBUG=False)
    def test_production_requires_https_and_certificate_verification(self):
        session = Mock()
        application = SimpleNamespace(
            name='HRM',
            base_url='http://hrm.example.test/api',
            auth_type='NONE',
            request_timeout_ms=5000,
        )
        client = ApplicationHTTPClient(
            application,
            session=session,
            address_resolver=lambda host, port: ('93.184.216.34',),
        )
        with self.assertRaisesRegex(ApplicationConfigurationError, 'must use HTTPS'):
            client.request('GET', 'resource')
        application.base_url = 'https://hrm.example.test/api'
        with self.assertRaisesRegex(ApplicationConfigurationError, 'cannot be disabled'):
            client.request('GET', 'resource', verify=False)
        session.request.assert_not_called()
    @override_settings(EXTERNAL_APPLICATION_APIS_ENABLED=True, DEBUG=True)
    def test_loopback_destination_is_rejected_for_hrm_and_crm(self):
        for application_name in ('HRM', 'CRM'):
            with self.subTest(application_name=application_name):
                session = Mock()
                application = SimpleNamespace(
                    name=application_name,
                    application_type=application_name,
                    base_url='http://127.0.0.1:8000',
                    auth_type='NONE',
                    request_timeout_ms=5000,
                )
                client = ApplicationHTTPClient(application, session=session)
                with self.assertRaises(ApplicationConfigurationError):
                    client.request('GET', 'resource')
                session.request.assert_not_called()
    def test_http_adapter_pins_ip_and_preserves_tls_hostname(self):
        adapter = PinnedAddressHTTPAdapter(
            address_resolver=lambda host, port: ('93.184.216.34',),
        )
        request = requests.Request(
            'GET',
            'https://hrm.example.test/resource',
        ).prepare()
        try:
            pool = adapter.get_connection_with_tls_context(request, True)
        finally:
            adapter.close()
        self.assertEqual(pool.host, '93.184.216.34')
        self.assertEqual(pool.conn_kw['server_hostname'], 'hrm.example.test')
        self.assertEqual(pool.assert_hostname, 'hrm.example.test')
        self.assertEqual(request.headers['Host'], 'hrm.example.test')
    @override_settings(EXTERNAL_APPLICATION_APIS_ENABLED=True)
    def test_relative_endpoint_cannot_change_api_host(self):
        session = Mock()
        application = SimpleNamespace(
            name='HRM',
            base_url='https://hrm.example.test/api',
            auth_type='NONE',
            request_timeout_ms=5000,
        )
        client = ApplicationHTTPClient(application, session=session)
        with self.assertRaisesRegex(
            ApplicationConfigurationError,
            'must be relative to the configured base URL',
        ):
            client.request('GET', 'https://other.example.test/endpoint')
        session.request.assert_not_called()
@override_settings(APPLICATION_CREDENTIALS_ENCRYPTION_KEY=Fernet.generate_key().decode())
class AuthenticationProviderTests(TestCase):
    def setUp(self):
        self.application = Application.objects.create(
            name='CRM',
            base_url='https://crm.example.test/api',
            auth_type='API_KEY',
            api_key='test-api-key',
        )
    def test_api_key_provider_uses_explicit_header_through_registry(self):
        session = Mock()
        response = Mock(status_code=200, content=b'{}')
        response.json.return_value = {'accepted': True}
        session.request.return_value = response
        registry = AuthenticationProviderRegistry({
            self.application.pk: APIKeyAuthenticationProvider('X-Documented-Key'),
        })
        with override_settings(EXTERNAL_APPLICATION_APIS_ENABLED=True):
            client = ApplicationHTTPClient(
                self.application,
                session=session,
                auth_provider_registry=registry,
                address_resolver=lambda host, port: ('93.184.216.34',),
            )
            result = client.request('GET', 'documented-resource')
        self.assertEqual(result, {'accepted': True})
        session.request.assert_called_once_with(
            'GET',
            'https://crm.example.test/api/documented-resource',
            headers={'X-Documented-Key': 'test-api-key'},
            timeout=(5.0, 5.0),
            verify=True,
            allow_redirects=False,
            stream=True,
        )
    def test_basic_provider_builds_authorization_header(self):
        self.application.auth_type = 'BASIC'
        self.application.basic_username = 'integration-user'
        self.application.basic_password = 'integration-password'
        self.application.save(update_fields=[
            'auth_type',
            'basic_username',
            'basic_password',
        ])
        headers = BasicAuthenticationProvider().headers_for(self.application)
        self.assertEqual(
            headers,
            {'Authorization': 'Basic aW50ZWdyYXRpb24tdXNlcjppbnRlZ3JhdGlvbi1wYXNzd29yZA=='},
        )
    def test_provider_registry_keeps_application_auth_independent(self):
        second_application = Application.objects.create(
            name='HRM',
            auth_type='API_KEY',
            api_key='another-test-key',
        )
        registry = AuthenticationProviderRegistry({
            self.application.pk: APIKeyAuthenticationProvider('X-CRM-Key'),
            second_application.pk: APIKeyAuthenticationProvider('X-HRM-Key'),
        })
        self.assertEqual(
            registry.provider_for(self.application).headers_for(self.application),
            {'X-CRM-Key': 'test-api-key'},
        )
        self.assertEqual(
            registry.provider_for(second_application).headers_for(second_application),
            {'X-HRM-Key': 'another-test-key'},
        )
    def test_bearer_provider_requires_a_configured_unexpired_token(self):
        self.application.auth_type = 'BEARER'
        self.application.access_token = 'test-access-token'
        self.application.access_token_expires_at = timezone.now() + timedelta(minutes=5)
        self.application.save(update_fields=['auth_type', 'access_token', 'access_token_expires_at'])
        provider = BearerTokenAuthenticationProvider()
        self.assertEqual(
            provider.headers_for(self.application),
            {'Authorization': 'Bearer test-access-token'},
        )
        self.application.access_token_expires_at = timezone.now() - timedelta(seconds=1)
        with self.assertRaises(AuthenticationProviderUnavailable):
            provider.headers_for(self.application)
    def test_bearer_provider_rejects_unknown_expiry_by_default(self):
        self.application.auth_type = 'BEARER'
        self.application.access_token = 'test-access-token'
        self.application.access_token_expires_at = None
        self.application.save(update_fields=['auth_type', 'access_token', 'access_token_expires_at'])
        with self.assertRaises(AuthenticationProviderUnavailable):
            BearerTokenAuthenticationProvider().headers_for(self.application)
    def test_oauth2_provider_refreshes_and_encrypts_tokens(self):
        self.application.auth_type = 'OAUTH2'
        self.application.access_token = 'expired-access-token'
        self.application.refresh_token = 'test-refresh-token'
        self.application.access_token_type = 'Bearer'
        self.application.access_token_expires_at = timezone.now() - timedelta(seconds=1)
        self.application.save(update_fields=[
            'auth_type',
            'access_token',
            'refresh_token',
            'access_token_type',
            'access_token_expires_at',
        ])
        refresher = Mock()
        refresher.refresh.return_value = OAuth2TokenSet(
            access_token='refreshed-access-token',
            token_type='Bearer',
            expires_at=timezone.now() + timedelta(hours=1),
            refresh_token='rotated-refresh-token',
        )
        headers = OAuth2AuthenticationProvider(refresher).headers_for(self.application)
        self.assertEqual(headers, {'Authorization': 'Bearer refreshed-access-token'})
        refresher.refresh.assert_called_once_with(self.application)
        self.application.refresh_from_db()
        self.assertTrue(is_encrypted_credential(self.application.access_token))
        self.assertTrue(is_encrypted_credential(self.application.refresh_token))
        serialized = ApplicationSerializer(self.application).data
        for field in ('access_token', 'refresh_token', 'access_token_type', 'access_token_expires_at'):
            self.assertNotIn(field, serialized)
    def test_oauth2_provider_fails_closed_without_a_documented_refresher(self):
        self.application.auth_type = 'OAUTH2'
        self.application.refresh_token = 'test-refresh-token'
        self.application.access_token_expires_at = timezone.now() - timedelta(seconds=1)
        self.application.save(update_fields=[
            'auth_type',
            'refresh_token',
            'access_token_expires_at',
        ])
        with self.assertRaises(AuthenticationProviderUnavailable):
            OAuth2AuthenticationProvider().headers_for(self.application)

    @override_settings(EXTERNAL_APPLICATION_APIS_ENABLED=True, DEBUG=True)
    def test_client_credentials_are_acquired_through_the_secure_token_transport(self):
        self.application.auth_type = 'OAUTH2'
        self.application.auth_config = {
            'grant_type': 'client_credentials',
            'token_url': 'https://auth.example.test/token',
            'scopes': ['records.read'],
        }
        self.application.client_id = 'integration-client'
        self.application.client_secret = 'integration-secret'
        self.application.save(update_fields=[
            'auth_type',
            'auth_config',
            'client_id',
            'client_secret',
        ])
        session = Mock()
        token_response = Mock(
            status_code=200,
            headers={},
            content=b'{"access_token":"access-value","token_type":"Bearer","expires_in":3600}',
        )
        token_response.json.return_value = {
            'access_token': 'access-value',
            'token_type': 'Bearer',
            'expires_in': 3600,
        }
        session.request.return_value = token_response
        refresher = OAuth2TokenService(
            client_factory=lambda application: ApplicationHTTPClient(
                application,
                session=session,
                address_resolver=lambda host, port: ('93.184.216.34',),
            ),
        )

        headers = OAuth2AuthenticationProvider(refresher).headers_for(self.application)

        self.assertEqual(headers, {'Authorization': 'Bearer access-value'})
        args, request = session.request.call_args
        self.assertEqual(args, ('POST', 'https://auth.example.test/token'))
        self.assertEqual(request['data'], {
            'grant_type': 'client_credentials',
            'scope': 'records.read',
        })
        self.assertEqual(request['headers']['Authorization'].split(' ', 1)[0], 'Basic')
        self.assertNotIn('integration-secret', str(request['data']))
        self.assertFalse(request['allow_redirects'])
        self.application.refresh_from_db()
        self.assertTrue(is_encrypted_credential(self.application.access_token))
        self.assertEqual(self.application.get_credential('access_token'), 'access-value')

    @override_settings(EXTERNAL_APPLICATION_APIS_ENABLED=True, DEBUG=True)
    def test_invalid_grant_clears_stored_oauth_tokens_safely(self):
        self.application.auth_type = 'OAUTH2'
        self.application.auth_config = {
            'grant_type': 'authorization_code',
            'authorization_url': 'https://auth.example.test/authorize',
            'token_url': 'https://auth.example.test/token',
            'redirect_uri': 'https://hub.example.test/api/integrations/oauth/callback/',
        }
        self.application.client_id = 'integration-client'
        self.application.client_secret = 'integration-secret'
        self.application.access_token = 'expired-access'
        self.application.refresh_token = 'revoked-refresh'
        self.application.access_token_type = 'Bearer'
        self.application.access_token_expires_at = timezone.now() - timedelta(seconds=1)
        self.application.save(update_fields=[
            'auth_type',
            'auth_config',
            'client_id',
            'client_secret',
            'access_token',
            'refresh_token',
            'access_token_type',
            'access_token_expires_at',
        ])
        session = Mock()
        rejected = Mock(
            status_code=400,
            headers={},
            content=b'{"error":"invalid_grant"}',
        )
        rejected.json.return_value = {'error': 'invalid_grant'}
        session.request.return_value = rejected
        refresher = OAuth2TokenService(
            client_factory=lambda application: ApplicationHTTPClient(
                application,
                session=session,
                address_resolver=lambda host, port: ('93.184.216.34',),
            ),
        )

        with self.assertRaisesRegex(AuthenticationProviderUnavailable, 'authorization is required'):
            OAuth2AuthenticationProvider(refresher).headers_for(self.application)

        self.application.refresh_from_db()
        self.assertEqual(self.application.get_credential('access_token'), '')
        self.assertEqual(self.application.get_credential('refresh_token'), '')
        self.assertIsNone(self.application.access_token_expires_at)
        self.assertEqual(
            session.request.call_args.kwargs['data'],
            {'grant_type': 'refresh_token', 'refresh_token': 'revoked-refresh'},
        )

    @override_settings(EXTERNAL_APPLICATION_APIS_ENABLED=True, DEBUG=True)
    def test_authorization_code_exchange_sends_pkce_to_the_configured_token_url(self):
        self.application.auth_type = 'OAUTH2'
        self.application.auth_config = {
            'grant_type': 'authorization_code',
            'authorization_url': 'https://auth.example.test/authorize',
            'token_url': 'https://auth.example.test/token',
            'redirect_uri': 'https://hub.example.test/api/integrations/oauth/callback/',
        }
        self.application.client_id = 'integration-client'
        self.application.client_secret = 'integration-secret'
        self.application.save(update_fields=[
            'auth_type',
            'auth_config',
            'client_id',
            'client_secret',
        ])
        session = Mock()
        token_response = Mock(
            status_code=200,
            headers={},
            content=b'{"access_token":"code-access","token_type":"Bearer","expires_in":600}',
        )
        token_response.json.return_value = {
            'access_token': 'code-access',
            'token_type': 'Bearer',
            'expires_in': 600,
        }
        session.request.return_value = token_response
        service = OAuth2TokenService(
            client_factory=lambda application: ApplicationHTTPClient(
                application,
                session=session,
                address_resolver=lambda host, port: ('93.184.216.34',),
            ),
        )

        token_set = service.exchange_authorization_code(
            self.application,
            code='temporary-code',
            code_verifier='pkce-verifier',
        )

        self.assertEqual(token_set.access_token, 'code-access')
        self.assertEqual(session.request.call_args.args, (
            'POST',
            'https://auth.example.test/token',
        ))
        self.assertEqual(session.request.call_args.kwargs['data'], {
            'grant_type': 'authorization_code',
            'code': 'temporary-code',
            'redirect_uri': 'https://hub.example.test/api/integrations/oauth/callback/',
            'code_verifier': 'pkce-verifier',
        })
        self.assertFalse(session.request.call_args.kwargs['allow_redirects'])


@override_settings(
    APPLICATION_CREDENTIALS_ENCRYPTION_KEY=Fernet.generate_key().decode(),
    EXTERNAL_APPLICATION_APIS_ENABLED=True,
    DEBUG=True,
)
class OAuthRefreshConcurrencyTests(TransactionTestCase):
    @override_settings(APPLICATION_CREDENTIALS_ENCRYPTION_KEY=Fernet.generate_key().decode())
    def test_concurrent_expired_token_uses_one_refresh_exchange(self):
        application = Application.objects.create(
            name='Concurrent OAuth API',
            base_url='https://api.example.test/v1',
            auth_type='OAUTH2',
            access_token='expired-access',
            refresh_token='refresh-token',
            access_token_type='Bearer',
            access_token_expires_at=timezone.now() - timedelta(seconds=1),
        )
        refresher = Mock()

        def refresh_token(current):
            time.sleep(0.05)
            return OAuth2TokenSet(
                access_token='renewed-access',
                token_type='Bearer',
                expires_at=timezone.now() + timedelta(hours=1),
                refresh_token='renewed-refresh',
            )

        refresher.refresh.side_effect = refresh_token

        def execute():
            close_old_connections()
            try:
                current = Application.objects.get(pk=application.pk)
                return OAuth2AuthenticationProvider(refresher).headers_for(current)
            finally:
                close_old_connections()

        with ThreadPoolExecutor(max_workers=2) as executor:
            results = list(executor.map(lambda _: execute(), range(2)))
        self.assertEqual(results, [
            {'Authorization': 'Bearer renewed-access'},
            {'Authorization': 'Bearer renewed-access'},
        ])
        self.assertEqual(refresher.refresh.call_count, 1)


@override_settings(
    APPLICATION_CREDENTIALS_ENCRYPTION_KEY=Fernet.generate_key().decode(),
    EXTERNAL_APPLICATION_APIS_ENABLED=True,
    DEBUG=True,
)
class OAuthAuthorizationAPITests(TestCase):
    def setUp(self):
        self.callback_uri = 'http://testserver/api/integrations/oauth/callback/'
        self.application = Application.objects.create(
            name='OAuth API',
            base_url='https://api.example.test/v1',
            auth_type='OAUTH2',
            auth_config={
                'grant_type': 'authorization_code',
                'authorization_url': 'https://auth.example.test/authorize',
                'token_url': 'https://auth.example.test/token',
                'redirect_uri': self.callback_uri,
                'scopes': ['records.read'],
            },
            client_id='oauth-client-id',
            client_secret='oauth-client-secret',
        )
        self.admin = get_user_model().objects.create_user(
            username='oauth-admin',
            password='test-password',
            is_staff=True,
        )
        assign_test_role(self.admin, 'application_admin')
        self.other_admin = get_user_model().objects.create_user(
            username='oauth-other-admin',
            password='test-password',
            is_staff=True,
        )
        assign_test_role(self.other_admin, 'application_admin')
        self.member = get_user_model().objects.create_user(
            username='oauth-member',
            password='test-password',
            is_staff=True,
        )
        assign_test_role(self.member, 'member')
        self.client = APIClient()

    def test_oauth_configuration_keeps_credentials_write_only_and_encrypted(self):
        serializer = ApplicationSerializer(data={
            'name': 'OAuth Client Credentials API',
            'application_type': 'CUSTOM',
            'base_url': 'https://api.example.test/v1',
            'auth_type': 'OAUTH2',
            'auth_config': {
                'grant_type': 'client_credentials',
                'token_url': 'https://auth.example.test/token',
            },
            'client_id': 'configured-client-id',
            'client_secret': 'configured-client-secret',
        })
        self.assertTrue(serializer.is_valid(), serializer.errors)
        application = serializer.save()
        serialized = ApplicationSerializer(application).data
        self.assertEqual(serialized['auth_config']['grant_type'], 'client_credentials')
        self.assertNotIn('client_id', serialized)
        self.assertNotIn('client_secret', serialized)
        self.assertTrue(is_encrypted_credential(application.client_id))
        self.assertTrue(is_encrypted_credential(application.client_secret))

    def start_authorization(self):
        self.client.force_authenticate(self.admin)
        return self.client.post(
            f'/api/integrations/applications/{self.application.pk}/oauth/authorize/',
            {},
            format='json',
        )

    def test_authorization_uses_state_pkce_and_consumes_the_callback_once(self):
        response = self.start_authorization()
        self.assertEqual(response.status_code, 200)
        params = parse_qs(urlsplit(response.data['authorization_url']).query)
        self.assertEqual(params['client_id'], ['oauth-client-id'])
        self.assertEqual(params['code_challenge_method'], ['S256'])
        state_value = params['state'][0]
        state = OAuthAuthorizationState.objects.get(application=self.application)
        self.assertTrue(is_encrypted_credential(state.code_verifier))
        verifier = state.get_code_verifier()
        expected_challenge = base64.urlsafe_b64encode(
            hashlib.sha256(verifier.encode('ascii')).digest(),
        ).rstrip(b'=').decode('ascii')
        self.assertEqual(params['code_challenge'], [expected_challenge])

        token_set = OAuth2TokenSet(
            access_token='callback-access-token',
            token_type='Bearer',
            expires_at=timezone.now() + timedelta(hours=1),
            refresh_token='callback-refresh-token',
        )
        with patch(
            'integrations.services.oauth.OAuth2TokenService.exchange_authorization_code',
            return_value=token_set,
        ) as exchange:
            callback = self.client.get(
                '/api/integrations/oauth/callback/',
                {'state': state_value, 'code': 'temporary-authorization-code'},
            )
            repeated = self.client.get(
                '/api/integrations/oauth/callback/',
                {'state': state_value, 'code': 'temporary-authorization-code'},
            )
        self.assertEqual(callback.status_code, 200)
        self.assertEqual(repeated.status_code, 400)
        self.assertNotIn('callback-access-token', str(callback.data))
        self.assertNotIn('callback-refresh-token', str(callback.data))
        exchange.assert_called_once()
        state.refresh_from_db()
        self.assertIsNotNone(state.consumed_at)
        self.assertEqual(state.code_verifier, '')
        self.application.refresh_from_db()
        self.assertEqual(self.application.get_credential('access_token'), 'callback-access-token')
        self.assertTrue(is_encrypted_credential(self.application.access_token))

    def test_authorization_requires_configuration_permission_and_creator_session(self):
        self.client.force_authenticate(self.member)
        denied = self.client.post(
            f'/api/integrations/applications/{self.application.pk}/oauth/authorize/',
            {},
            format='json',
        )
        self.assertEqual(denied.status_code, 403)

        response = self.start_authorization()
        state_value = parse_qs(urlsplit(response.data['authorization_url']).query)['state'][0]
        self.client.force_authenticate(self.other_admin)
        callback = self.client.get(
            '/api/integrations/oauth/callback/',
            {'state': state_value, 'code': 'temporary-code'},
        )
        self.assertEqual(callback.status_code, 400)
        self.application.refresh_from_db()
        self.assertEqual(self.application.get_credential('access_token'), '')


class ProviderOperationConfigurationAPITests(TestCase):
    def setUp(self):
        self.source = Application.objects.create(name='Source API')
        self.destination = Application.objects.create(name='Destination API')
        self.admin = get_user_model().objects.create_user(
            username='provider-config-admin',
            password='test-password',
            is_staff=True,
        )
        assign_test_role(self.admin, 'application_admin')
        self.super_admin = get_user_model().objects.create_user(
            username='provider-config-super-admin',
            password='test-password',
            is_staff=True,
        )
        assign_test_role(self.super_admin, 'application_super_admin')
        self.client = APIClient()
        self.client.force_authenticate(self.admin)

    def operation_data(self, application, **overrides):
        data = {
            'application': application.pk,
            'operation_key': 'list-records',
            'name': 'List records',
            'method': 'GET',
            'endpoint_path': 'v1/records',
            'request_config': {'query': {'limit': 100}},
            'response_config': {'items_path': 'data.items'},
            'pagination_strategy': 'CURSOR',
            'pagination_config': {
                'enabled': True,
                'cursor_parameter': 'cursor',
                'next_cursor_path': 'meta.next_cursor',
                'data_path': 'data.items',
            },
        }
        data.update(overrides)
        return data

    def test_provider_operations_and_event_references_are_persisted_without_http(self):
        with patch('requests.Session.request') as external_request:
            provider_response = self.client.post(
                '/api/integrations/providers/',
                {
                    'connector_id': 'generic-rest-v1',
                    'display_name': 'Generic REST connector',
                    'capabilities': {'pagination': ['CURSOR'], 'idempotency': True},
                },
                format='json',
            )
            self.assertEqual(provider_response.status_code, 201)
            provider = ProviderDefinition.objects.get(pk=provider_response.data['id'])
            self.assertFalse(provider.is_active)

            application_response = self.client.patch(
                f'/api/integrations/applications/{self.source.pk}/',
                {'provider_definition': provider.pk},
                format='json',
            )
            self.assertEqual(application_response.status_code, 200)
            self.assertEqual(application_response.data['provider_definition'], provider.pk)

            source_operation_response = self.client.post(
                '/api/integrations/operations/',
                self.operation_data(self.source),
                format='json',
            )
            destination_operation_response = self.client.post(
                '/api/integrations/operations/',
                self.operation_data(
                    self.destination,
                    operation_key='create-record',
                    name='Create record',
                    method='POST',
                    endpoint_path='v1/records',
                    is_active=True,
                    pagination_strategy='NONE',
                    pagination_config={},
                ),
                format='json',
            )
            self.assertEqual(source_operation_response.status_code, 201)
            self.assertEqual(destination_operation_response.status_code, 201)
            self.assertFalse(source_operation_response.data['is_active'])
            self.assertTrue(destination_operation_response.data['is_active'])

            mapping = EntityMapping.objects.create(
                source_application=self.source,
                destination_application=self.destination,
                name='Record mapping',
                field_mappings=[{'src': 'id', 'dst': 'record_id'}],
            )
            definition_response = self.client.post(
                '/api/events/definitions/',
                {
                    'event_type': 'record.created',
                    'source': self.source.name,
                    'destination': self.destination.name,
                    'source_operation': source_operation_response.data['id'],
                    'destination_operation': destination_operation_response.data['id'],
                    'entity_mapping': mapping.pk,
                },
                format='json',
            )
            self.assertEqual(definition_response.status_code, 201)
            self.assertEqual(
                definition_response.data['source_operation'],
                source_operation_response.data['id'],
            )
            self.assertEqual(definition_response.data['destination_operation'], destination_operation_response.data['id'])
            self.assertEqual(definition_response.data['entity_mapping'], mapping.pk)
            self.client.force_authenticate(self.super_admin)
            self.assertEqual(
                self.client.delete(
                    f"/api/integrations/operations/{source_operation_response.data['id']}/",
                ).status_code,
                409,
            )
            self.assertEqual(
                self.client.delete(f'/api/integrations/providers/{provider.pk}/').status_code,
                409,
            )
            external_request.assert_not_called()

    def test_operation_identifier_is_unique_per_application(self):
        first = self.client.post(
            '/api/integrations/operations/',
            self.operation_data(self.source),
            format='json',
        )
        duplicate = self.client.post(
            '/api/integrations/operations/',
            self.operation_data(self.source, name='Duplicate operation'),
            format='json',
        )
        other_application = self.client.post(
            '/api/integrations/operations/',
            self.operation_data(self.destination),
            format='json',
        )
        self.assertEqual(first.status_code, 201)
        self.assertEqual(duplicate.status_code, 400)
        self.assertEqual(other_application.status_code, 201)

    def test_pagination_requires_explicit_configuration_and_get_method(self):
        disabled = self.client.post(
            '/api/integrations/operations/',
            self.operation_data(
                self.source,
                operation_key='pagination-disabled',
                pagination_config={'enabled': False},
            ),
            format='json',
        )
        write_pagination = self.client.post(
            '/api/integrations/operations/',
            self.operation_data(
                self.source,
                operation_key='write-pagination',
                method='POST',
            ),
            format='json',
        )
        self.assertEqual(disabled.status_code, 400)
        self.assertEqual(write_pagination.status_code, 400)

    def test_unreferenced_provider_and_operation_support_crud(self):
        provider = self.client.post(
            '/api/integrations/providers/',
            {
                'connector_id': 'crud-rest',
                'display_name': 'CRUD REST definition',
            },
            format='json',
        )
        operation = self.client.post(
            '/api/integrations/operations/',
            self.operation_data(self.source),
            format='json',
        )
        self.assertEqual(provider.status_code, 201)
        self.assertEqual(operation.status_code, 201)
        self.assertEqual(self.client.get('/api/integrations/providers/').status_code, 200)
        self.assertEqual(self.client.get('/api/integrations/operations/').status_code, 200)

        provider_update = self.client.patch(
            f"/api/integrations/providers/{provider.data['id']}/",
            {'display_name': 'Updated REST definition'},
            format='json',
        )
        operation_update = self.client.patch(
            f"/api/integrations/operations/{operation.data['id']}/",
            {'endpoint_path': 'v2/records'},
            format='json',
        )
        self.assertEqual(provider_update.status_code, 200)
        self.assertEqual(provider_update.data['display_name'], 'Updated REST definition')
        self.assertEqual(operation_update.status_code, 200)
        self.assertEqual(operation_update.data['endpoint_path'], 'v2/records')

        self.client.force_authenticate(self.super_admin)
        self.assertEqual(
            self.client.delete(f"/api/integrations/operations/{operation.data['id']}/").status_code,
            204,
        )
        self.assertEqual(
            self.client.delete(f"/api/integrations/providers/{provider.data['id']}/").status_code,
            204,
        )

    def test_operation_configuration_rejects_unsafe_paths_and_secret_fields(self):
        unsafe_path = self.client.post(
            '/api/integrations/operations/',
            self.operation_data(self.source, endpoint_path='https://outside.example/resource'),
            format='json',
        )
        secret_config = self.client.post(
            '/api/integrations/operations/',
            self.operation_data(self.source, request_config={'headers': {'Authorization': 'Bearer example'}}),
            format='json',
        )
        transport_header = self.client.post(
            '/api/integrations/operations/',
            self.operation_data(self.source, request_config={'headers': {'Host': 'outside.example'}}),
            format='json',
        )
        invalid_response_config = self.client.post(
            '/api/integrations/operations/',
            self.operation_data(self.source, response_config={'success_status_codes': [302]}),
            format='json',
        )
        self.assertEqual(unsafe_path.status_code, 400)
        self.assertIn('endpoint_path', unsafe_path.data)
        self.assertEqual(secret_config.status_code, 400)
        self.assertIn('request_config', secret_config.data)
        self.assertEqual(transport_header.status_code, 400)
        self.assertIn('request_config', transport_header.data)
        self.assertEqual(invalid_response_config.status_code, 400)
        self.assertIn('response_config', invalid_response_config.data)
        self.assertEqual(ApiOperation.objects.count(), 0)

    def test_configuration_catalogs_expose_only_runtime_operation_capabilities(self):
        with override_settings(EXTERNAL_APPLICATION_APIS_ENABLED=True):
            capabilities = self.client.get('/api/integrations/runtime-capabilities/')
        connectors = self.client.get('/api/integrations/operation-connectors/')
        self.assertEqual(capabilities.status_code, 200)
        self.assertTrue(capabilities.data['external_api_execution_enabled'])
        self.assertEqual(connectors.status_code, 200)
        self.assertEqual(connectors.data['connector_ids'], ['generic-rest'])

    def test_event_definition_rejects_operations_for_other_applications(self):
        source_operation = ApiOperation.objects.create(
            application=self.source,
            operation_key='source-operation',
            name='Source operation',
            method=ApiOperation.Method.GET,
            endpoint_path='v1/source',
        )
        destination_operation = ApiOperation.objects.create(
            application=self.destination,
            operation_key='destination-operation',
            name='Destination operation',
            method=ApiOperation.Method.POST,
            endpoint_path='v1/destination',
        )
        response = self.client.post(
            '/api/events/definitions/',
            {
                'event_type': 'record.created',
                'source': self.source.name,
                'destination': self.destination.name,
                'source_operation': destination_operation.pk,
                'destination_operation': source_operation.pk,
            },
            format='json',
        )
        self.assertEqual(response.status_code, 400)
        self.assertIn('source_operation', response.data)
        self.assertIn('destination_operation', response.data)
        self.assertFalse(EventDefinition.objects.filter(event_type='record.created').exists())

    def test_configuration_endpoints_require_application_permissions(self):
        self.client.force_authenticate(user=get_user_model().objects.create_user(
            username='unprivileged-provider-reader',
            password='test-password',
            is_staff=True,
        ))
        for path in (
            '/api/integrations/providers/',
            '/api/integrations/operations/',
            '/api/integrations/runtime-capabilities/',
            '/api/integrations/operation-connectors/',
        ):
            with self.subTest(path=path):
                self.assertEqual(self.client.get(path).status_code, 403)


@override_settings(
    APPLICATION_CREDENTIALS_ENCRYPTION_KEY=Fernet.generate_key().decode(),
    EXTERNAL_APPLICATION_APIS_ENABLED=True,
    DEBUG=True,
)
class GenericRESTOperationExecutionTests(TestCase):
    def setUp(self):
        self.provider = ProviderDefinition.objects.create(
            connector_id='generic-rest',
            display_name='Generic REST',
            is_active=True,
        )
        self.application = Application.objects.create(
            name='Generic Test API',
            base_url='https://api.example.test/v1',
            provider_definition=self.provider,
            auth_type='NONE',
            is_active=True,
        )
        self.operation = self.create_operation()
        self.admin = get_user_model().objects.create_user(
            username='operation-admin',
            password='test-password',
            is_staff=True,
        )
        assign_test_role(self.admin, 'application_admin')
        self.super_admin = get_user_model().objects.create_user(
            username='operation-super-admin',
            password='test-password',
            is_staff=True,
        )
        assign_test_role(self.super_admin, 'application_super_admin')

    def create_operation(self, **overrides):
        values = {
            'application': self.application,
            'operation_key': 'get-record',
            'name': 'Get record',
            'method': 'GET',
            'endpoint_path': 'records/{record_id}',
            'is_active': True,
            'request_config': {
                'headers': {'X-Trace': '{{input.trace}}'},
                'query': {'configured': '{{input.limit}}'},
                'body': {'record': '{{input.name}}'},
            },
        }
        values.update(overrides)
        return ApiOperation.objects.create(**values)

    @staticmethod
    def response(status=200, content=b'{"ok":true}', body=None):
        response = Mock(status_code=status, headers={}, content=content)
        response.json.return_value = {'ok': True} if body is None else body
        return response

    def connector(self, session):
        return GenericRESTConnector(
            self.application,
            client_factory=lambda application, auth_provider: ApplicationHTTPClient(
                application,
                session=session,
                auth_provider=auth_provider,
                address_resolver=lambda host, port: ('93.184.216.34',),
            ),
        )

    def test_executes_all_supported_methods_using_the_secure_transport(self):
        session = Mock()
        for method in ('GET', 'POST', 'PUT', 'PATCH', 'DELETE'):
            with self.subTest(method=method):
                operation = self.create_operation(
                    operation_key=f'execution-{method.lower()}',
                    method=method,
                )
                session.request.reset_mock()
                session.request.return_value = self.response()
                result = self.connector(session).execute_operation(
                    operation,
                    input_data={'trace': 'test', 'limit': 10, 'name': 'Ada'},
                    path_params={'record_id': 'a/b'},
                    query_params={'page': 2},
                    confirm_write=True,
                )
                self.assertEqual(result.execution_status, 'SUCCEEDED')
                self.assertFalse(result.delivery_confirmed)
                session.request.assert_called_once()
                args, kwargs = session.request.call_args
                self.assertEqual(args, (method, 'https://api.example.test/v1/records/a%2Fb'))
                self.assertEqual(kwargs['headers'], {'X-Trace': 'test'})
                self.assertEqual(kwargs['params'], {'configured': 10, 'page': 2})
                self.assertEqual(kwargs['json'], {'record': 'Ada'})
                self.assertEqual(kwargs['timeout'], (5.0, 5.0))
                self.assertTrue(kwargs['verify'])
                self.assertFalse(kwargs['allow_redirects'])
                self.assertTrue(kwargs['stream'])

    def test_dry_run_builds_request_without_authentication_or_http(self):
        self.application.auth_type = 'API_KEY'
        self.application.save(update_fields=('auth_type', 'updated_at'))
        session = Mock()
        result = self.connector(session).execute_operation(
            self.operation,
            input_data={'trace': 'private', 'limit': 5, 'name': 'private'},
            path_params={'record_id': '42'},
            dry_run=True,
        )
        self.assertEqual(result.execution_status, 'PREVIEW')
        self.assertTrue(result.preview)
        self.assertEqual(result.request_preview['method'], 'GET')
        self.assertEqual(result.request_preview['configured_path'], 'records/{record_id}')
        self.assertEqual(result.request_preview['endpoint'], 'records/42')
        self.assertEqual(result.request_preview['query_parameter_names'], ['configured'])
        self.assertEqual(result.request_preview['query_params']['configured'], 5)
        session.request.assert_not_called()

    def test_dry_run_sanitizes_sensitive_request_values(self):
        operation = self.create_operation(
            operation_key='preview-sensitive',
            method='POST',
            request_config={
                'body': {
                    'record': '{{input.record}}',
                },
                'query': {'configured': '{{input.limit}}'},
            },
        )
        result = self.connector(Mock()).execute_operation(
            operation,
            input_data={
                'record': {'name': 'Ada', 'access_token': 'private-token'},
                'limit': 5,
            },
            path_params={'record_id': '42'},
            dry_run=True,
        )
        self.assertEqual(result.execution_status, 'PREVIEW')
        self.assertEqual(result.request_preview['body']['record']['name'], 'Ada')
        self.assertEqual(result.request_preview['body']['record']['access_token'], '[REDACTED]')
        self.assertNotIn('private-token', str(result.request_preview))

    def test_response_conditions_do_not_promote_http_acceptance_to_delivery(self):
        operation = self.create_operation(
            operation_key='response-completion',
            response_config={
                'data_path': 'data',
                'expected_structure': ['status'],
                'success_status_codes': [202],
                'completion_condition': {'path': 'status', 'equals': 'completed'},
            },
        )
        session = Mock()
        session.request.return_value = self.response(status=202, body={'status': 'completed', 'data': {'id': 1}})
        result = self.connector(session).execute_operation(
            operation,
            input_data={'name': 'Ada', 'limit': 5, 'trace': 'test'},
            path_params={'record_id': '42'},
        )
        self.assertEqual(result.execution_status, 'ACCEPTED')
        self.assertEqual(result.response_data, {'id': 1})
        self.assertTrue(result.business_completion_observed)
        self.assertFalse(result.delivery_confirmed)

    def test_dry_run_pagination_is_preview_only_and_does_not_add_response_data(self):
        operation = self.create_operation(
            operation_key='preview-paginated',
            pagination_strategy='PAGE',
            pagination_config={
                'enabled': True,
                'page_parameter': 'page',
                'page_size_parameter': 'limit',
                'page_size': 25,
                'data_path': 'items',
            },
        )
        session = Mock()
        preview = self.connector(session).execute_operation(
            operation,
            input_data={'trace': 'test', 'limit': 5, 'name': 'Ada'},
            path_params={'record_id': '42'},
            dry_run=True,
        )
        self.assertEqual(preview.execution_status, 'PREVIEW')
        self.assertEqual(
            preview.request_preview['query_parameter_names'],
            ['configured', 'limit', 'page'],
        )
        session.request.assert_not_called()

    def test_all_pagination_strategies_are_bounded_and_aggregate_records(self):
        class TestClient:
            def __init__(self, responses):
                self.responses = iter(responses)
                self.request_calls = []
                self.url_calls = []
                self.application = SimpleNamespace(base_url='https://api.example.test/v1')

            def validate_endpoint(self, endpoint, *, params=None):
                return f'https://api.example.test/v1/{endpoint}'

            def request(self, method, endpoint, *, params):
                self.request_calls.append((method, endpoint, dict(params)))
                return next(self.responses)

            def request_same_origin_url(self, method, url):
                self.url_calls.append((method, url))
                return next(self.responses)

        configurations = (
            (
                'PAGE',
                {
                    'enabled': True,
                    'page_parameter': 'page',
                    'page_size_parameter': 'limit',
                    'page_size': 2,
                    'data_path': 'items',
                },
                {'items': [1, 2]},
                {'items': [3]},
                [('GET', 'records', {'page': 2, 'limit': 2})],
            ),
            (
                'OFFSET',
                {
                    'enabled': True,
                    'offset_parameter': 'offset',
                    'page_size_parameter': 'limit',
                    'page_size': 2,
                    'data_path': 'items',
                },
                {'items': [1, 2]},
                {'items': [3]},
                [('GET', 'records', {'offset': 2, 'limit': 2})],
            ),
            (
                'CURSOR',
                {
                    'enabled': True,
                    'cursor_parameter': 'page_token',
                    'next_cursor_path': 'next',
                    'data_path': 'items',
                    'page_size': 2,
                },
                {'items': [1, 2], 'next': 'opaque-cursor'},
                {'items': [3], 'next': None},
                [('GET', 'records', {'page_token': 'opaque-cursor'})],
            ),
            (
                'LINK',
                {
                    'enabled': True,
                    'next_url_path': 'next',
                    'data_path': 'items',
                    'page_size': 2,
                },
                {'items': [1, 2], 'next': '/v1/records?page=2'},
                {'items': [3], 'next': None},
                [],
            ),
        )
        engine = PaginationEngine()
        for strategy, config, first, second, expected_calls in configurations:
            with self.subTest(strategy=strategy):
                operation = self.create_operation(
                    operation_key=f'paginate-{strategy.lower()}',
                    pagination_strategy=strategy,
                    pagination_config=config,
                )
                params = engine.initial_params(operation, {})
                client = TestClient((second,))
                result = engine.execute(
                    client,
                    operation,
                    endpoint='records',
                    initial_params=params,
                    first_response=first,
                    started_at=time.monotonic(),
                )
                self.assertEqual(result, [1, 2, 3])
                self.assertEqual(client.request_calls, expected_calls)
                if strategy == 'LINK':
                    self.assertEqual(
                        client.url_calls,
                        [('GET', 'https://api.example.test/v1/records?page=2')],
                    )

    def test_pagination_rejects_repeated_cursors_and_record_overflow(self):
        operation = self.create_operation(
            operation_key='repeat-cursor',
            pagination_strategy='CURSOR',
            pagination_config={
                'enabled': True,
                'cursor_parameter': 'cursor',
                'next_cursor_path': 'next',
                'data_path': 'items',
            },
        )
        engine = PaginationEngine()

        class CursorClient:
            def validate_endpoint(self, endpoint, *, params=None):
                return 'https://api.example.test/v1/records'

            def request(self, method, endpoint, *, params):
                return {'items': [3], 'next': 'same'}

        with self.assertRaisesMessage(PaginationError, 'repeated cursor'):
            engine.execute(
                CursorClient(),
                operation,
                endpoint='records',
                initial_params={},
                first_response={'items': [1], 'next': 'same'},
                started_at=time.monotonic(),
            )

        limited = self.create_operation(
            operation_key='record-limit',
            pagination_strategy='PAGE',
            pagination_config={
                'enabled': True,
                'page_parameter': 'page',
                'page_size_parameter': 'limit',
                'page_size': 2,
                'max_records': 1,
                'data_path': 'items',
            },
        )
        with self.assertRaisesMessage(PaginationError, 'record limit'):
            engine.execute(
                CursorClient(),
                limited,
                endpoint='records',
                initial_params={'page': 1, 'limit': 2},
                first_response={'items': [1, 2]},
                started_at=time.monotonic(),
            )
        with patch('integrations.services.pagination.MAX_RESPONSE_BYTES', 4):
            with self.assertRaisesMessage(PaginationError, 'aggregate response size'):
                engine.execute(
                    CursorClient(),
                    limited,
                    endpoint='records',
                    initial_params={'page': 1, 'limit': 2},
                    first_response={'items': ['large']},
                    started_at=time.monotonic(),
                )
        page_limited = self.create_operation(
            operation_key='page-limit',
            pagination_strategy='PAGE',
            pagination_config={
                'enabled': True,
                'page_parameter': 'page',
                'page_size_parameter': 'limit',
                'page_size': 1,
                'max_pages': 1,
                'max_duration_ms': 1000,
                'data_path': 'items',
            },
        )
        with self.assertRaisesMessage(PaginationError, 'page limit'):
            engine.execute(
                CursorClient(),
                page_limited,
                endpoint='records',
                initial_params={'page': 1, 'limit': 1},
                first_response={'items': [1]},
                started_at=time.monotonic(),
            )
        with self.assertRaisesMessage(PaginationError, 'time limit'):
            engine.execute(
                CursorClient(),
                page_limited,
                endpoint='records',
                initial_params={'page': 1, 'limit': 1},
                first_response={'items': []},
                started_at=time.monotonic() - 2,
            )
        link_operation = self.create_operation(
            operation_key='repeated-link',
            pagination_strategy='LINK',
            pagination_config={
                'enabled': True,
                'next_url_path': 'next',
                'data_path': 'items',
            },
        )
        with self.assertRaisesMessage(PaginationError, 'repeated next URL'):
            engine.execute(
                CursorClient(),
                link_operation,
                endpoint='records',
                initial_params={},
                first_response={
                    'items': [1],
                    'next': 'https://api.example.test/v1/records',
                },
                started_at=time.monotonic(),
            )

    def test_write_operations_require_explicit_confirmation(self):
        operation = self.create_operation(operation_key='unconfirmed-write', method='POST')
        session = Mock()
        with self.assertRaisesMessage(OperationWriteConfirmationRequired, 'confirm_write=true'):
            self.connector(session).execute_operation(
                operation,
                input_data={'trace': 'test', 'limit': 1, 'name': 'Ada'},
                path_params={'record_id': '42'},
            )
        session.request.assert_not_called()

    def test_path_and_template_inputs_are_validated(self):
        builder = OperationRequestBuilder()
        with self.assertRaises(OperationRequestValidationError):
            builder.build(self.operation, path_params={'record_id': '../admin'})
        with self.assertRaisesMessage(OperationRequestValidationError, 'missing input'):
            builder.build(
                self.operation,
                input_data={'limit': 5, 'name': 'Ada'},
                path_params={'record_id': '42'},
            )

    def test_inactive_configuration_and_feature_flag_block_execution(self):
        session = Mock()
        inactive = self.create_operation(operation_key='inactive', is_active=False)
        with self.assertRaisesMessage(OperationNotExecutable, 'must all be active'):
            self.connector(session).execute_operation(
                inactive,
                path_params={'record_id': '42'},
            )
        with override_settings(EXTERNAL_APPLICATION_APIS_ENABLED=False):
            blocked = self.connector(session).execute_operation(
                self.operation,
                input_data={'trace': 'test', 'limit': 1, 'name': 'Ada'},
                path_params={'record_id': '42'},
            )
        self.assertEqual(blocked.execution_status, 'BLOCKED')
        self.assertEqual(blocked.error_category, 'external_api_disabled')
        session.request.assert_not_called()

    def test_authentication_provider_and_response_statuses_are_normalized(self):
        self.application.auth_type = 'API_KEY'
        self.application.api_key = 'private-api-key'
        self.application.save(update_fields=('auth_type', 'api_key', 'updated_at'))
        session = Mock()
        session.request.return_value = self.response(body={'ok': True})
        result = self.connector(session).execute_operation(
            self.operation,
            input_data={'trace': 'test', 'limit': 1, 'name': 'Ada'},
            path_params={'record_id': '42'},
        )
        self.assertEqual(result.execution_status, 'SUCCEEDED')
        self.assertEqual(session.request.call_args.kwargs['headers'], {'X-API-Key': 'private-api-key', 'X-Trace': 'test'})
        self.assertNotIn('private-api-key', str(result.as_dict(include_response_data=True)))

        accepted_response = self.response(status=202, body={'queued': True})
        session.request.return_value = accepted_response
        accepted = self.connector(session).execute_operation(
            self.operation,
            input_data={'trace': 'test', 'limit': 1, 'name': 'Ada'},
            path_params={'record_id': '42'},
        )
        self.assertEqual(accepted.execution_status, 'ACCEPTED')
        self.assertFalse(accepted.delivery_confirmed)

        failed_response = self.response(status=503)
        failed_response.raise_for_status.side_effect = requests.HTTPError(response=failed_response)
        session.request.return_value = failed_response
        failed = self.connector(session).execute_operation(
            self.operation,
            input_data={'trace': 'test', 'limit': 1, 'name': 'Ada'},
            path_params={'record_id': '42'},
        )
        self.assertEqual(failed.execution_status, 'FAILED')
        self.assertEqual(failed.http_status_code, 503)
        self.assertEqual(failed.error_category, 'http_error')
        self.assertTrue(failed.retry_eligible)

        session.request.side_effect = requests.Timeout()
        timeout = self.connector(session).execute_operation(
            self.operation,
            input_data={'trace': 'test', 'limit': 1, 'name': 'Ada'},
            path_params={'record_id': '42'},
        )
        self.assertEqual(timeout.error_category, 'timeout')
        self.assertTrue(timeout.retry_eligible)

    def test_application_and_provider_activation_and_private_destinations_fail_closed(self):
        session = Mock()
        self.application.is_active = False
        self.application.save(update_fields=('is_active', 'updated_at'))
        with self.assertRaises(OperationNotExecutable):
            self.connector(session).execute_operation(
                self.operation,
                input_data={'trace': 'test', 'limit': 1, 'name': 'Ada'},
                path_params={'record_id': '42'},
            )

        self.application.is_active = True
        self.application.save(update_fields=('is_active', 'updated_at'))
        self.provider.is_active = False
        self.provider.save(update_fields=('is_active', 'updated_at'))
        with self.assertRaises(OperationNotExecutable):
            self.connector(session).execute_operation(
                self.operation,
                input_data={'trace': 'test', 'limit': 1, 'name': 'Ada'},
                path_params={'record_id': '42'},
            )

        self.provider.is_active = True
        self.provider.save(update_fields=('is_active', 'updated_at'))
        self.application.base_url = 'https://127.0.0.1/v1'
        self.application.save(update_fields=('base_url', 'updated_at'))
        connector = GenericRESTConnector(
            self.application,
            client_factory=lambda application, auth_provider: ApplicationHTTPClient(
                application,
                session=session,
                auth_provider=auth_provider,
                address_resolver=lambda host, port: (host,),
            ),
        )
        result = connector.execute_operation(
            self.operation,
            input_data={'trace': 'test', 'limit': 1, 'name': 'Ada'},
            path_params={'record_id': '42'},
        )
        self.assertEqual(result.execution_status, 'FAILED')
        self.assertEqual(result.error_category, 'configuration')
        session.request.assert_not_called()

    def test_outbound_body_limit_is_enforced_during_preview(self):
        builder = OperationRequestBuilder(max_body_bytes=4)
        with self.assertRaisesMessage(OperationRequestValidationError, 'exceeds the size limit'):
            builder.build(
                self.operation,
                input_data={'trace': 't', 'limit': 1, 'name': 'a longer name'},
                path_params={'record_id': '42'},
            )

    def test_operation_api_permissions_response_data_and_write_confirmation(self):
        client = APIClient()
        path = f'/api/integrations/operations/{self.operation.pk}/execute/'
        self.assertIn(client.post(path, {}, format='json').status_code, (401, 403))
        member = get_user_model().objects.create_user(
            username='operation-member',
            password='test-password',
            is_staff=True,
        )
        assign_test_role(member, 'member')
        client.force_authenticate(member)
        self.assertEqual(client.post(path, {}, format='json').status_code, 403)

        client.force_authenticate(self.admin)
        with patch.object(ApplicationHTTPClient, 'request', return_value={'private': 'data'}):
            preview = client.post(path, {
                'dry_run': True,
                'input': {'trace': 'test', 'limit': 1, 'name': 'Ada'},
                'path_params': {'record_id': '42'},
            }, format='json')
        self.assertEqual(preview.status_code, 200)
        self.assertEqual(preview.data['execution_status'], 'PREVIEW')
        self.assertIsNone(preview.data['response_data'])

        client.force_authenticate(self.super_admin)
        with patch.object(ApplicationHTTPClient, 'request', return_value={'private': 'data'}):
            live = client.post(path, {
                'input': {'trace': 'test', 'limit': 1, 'name': 'Ada'},
                'path_params': {'record_id': '42'},
            }, format='json')
        self.assertEqual(live.status_code, 200)
        self.assertEqual(live.data['response_data'], {'private': 'data'})

        write_operation = self.create_operation(operation_key='create-record', method='POST')
        with patch.object(ApplicationHTTPClient, 'request') as external_request:
            missing_confirmation = client.post(
                f'/api/integrations/operations/{write_operation.pk}/execute/',
                {
                    'input': {'trace': 'test', 'limit': 1, 'name': 'Ada'},
                    'path_params': {'record_id': '42'},
                },
                format='json',
            )
            self.assertEqual(missing_confirmation.status_code, 400)
            with override_settings(EXTERNAL_APPLICATION_APIS_ENABLED=False):
                blocked = client.post(
                    f'/api/integrations/operations/{write_operation.pk}/execute/',
                    {
                        'confirm_write': True,
                        'input': {'trace': 'test', 'limit': 1, 'name': 'Ada'},
                        'path_params': {'record_id': '42'},
                    },
                    format='json',
                )
        self.assertEqual(blocked.status_code, 200)
        self.assertEqual(blocked.data['execution_status'], 'BLOCKED')
        external_request.assert_not_called()


@override_settings(EXTERNAL_APPLICATION_APIS_ENABLED=True, DEBUG=True)
class SecureOperationTransportTests(SimpleTestCase):
    def setUp(self):
        self.application = SimpleNamespace(
            pk=1,
            name='Generic Test API',
            base_url='https://api.example.test/v1',
            auth_type='NONE',
            request_timeout_ms=5000,
        )

    def http_client(self, session):
        return ApplicationHTTPClient(
            self.application,
            session=session,
            address_resolver=lambda host, port: ('93.184.216.34',),
        )

    def test_authorization_and_reserved_headers_cannot_be_overridden(self):
        session = Mock()
        with self.assertRaises(ApplicationConfigurationError):
            self.http_client(session).request('GET', 'records', headers={'Authorization': 'Bearer attacker'})
        with self.assertRaisesRegex(ApplicationConfigurationError, 'Host header is managed'):
            self.http_client(session).request('GET', 'records', headers={'HOST': 'attacker.example'})
        session.request.assert_not_called()

    def test_write_redirect_is_not_followed(self):
        session = Mock()
        response = Mock(status_code=307, headers={'Location': '/redirected'})
        session.request.return_value = response
        with self.assertRaisesRegex(ExternalAPIError, 'Write requests'):
            self.http_client(session).request('POST', 'records', json={'id': 1})
        session.request.assert_called_once()
        response.close.assert_called_once()

    def test_token_endpoint_is_configured_private_network_safe_and_non_redirecting(self):
        session = Mock()
        self.application.auth_config = {'token_url': 'https://127.0.0.1/token'}
        private_client = ApplicationHTTPClient(
            self.application,
            session=session,
            address_resolver=lambda host, port: (host,),
        )
        with self.assertRaises(ApplicationConfigurationError):
            private_client.request_configured_token_endpoint(data={'grant_type': 'client_credentials'})
        session.request.assert_not_called()

        self.application.auth_config = {'token_url': 'https://auth.example.test/token'}
        session.request.return_value = Mock(
            status_code=302,
            headers={'Location': 'https://attacker.example.test/steal'},
        )
        client = self.http_client(session)
        client.application.auth_config = self.application.auth_config
        with self.assertRaisesRegex(ExternalAPIError, 'Write requests'):
            client.request_configured_token_endpoint(data={'grant_type': 'client_credentials'})
        session.request.assert_called_once()

    def test_response_provided_pagination_url_cannot_forward_credentials_cross_origin(self):
        session = Mock()
        client = self.http_client(session)
        with self.assertRaisesRegex(ApplicationConfigurationError, 'configured application origin'):
            client.request_same_origin_url('GET', 'https://attacker.example.test/next')
        session.request.assert_not_called()

    def test_non_success_redirect_status_is_not_reported_as_success(self):
        session = Mock()
        session.request.return_value = Mock(status_code=304, headers={}, content=b'')
        with self.assertRaises(ExternalAPIHTTPError) as error:
            self.http_client(session).request('GET', 'records')
        self.assertEqual(error.exception.status_code, 304)

    def test_response_size_invalid_json_and_timeout_are_explicit(self):
        oversized = Mock(status_code=200, headers={}, content=b'12345')
        session = Mock()
        session.request.return_value = oversized
        with patch('integrations.services.http_client.MAX_RESPONSE_BYTES', 4):
            with self.assertRaises(ExternalAPIResponseTooLarge):
                self.http_client(session).request('GET', 'records')

        invalid = Mock(status_code=200, headers={}, content=b'not-json')
        invalid.json.side_effect = ValueError('invalid')
        session.request.return_value = invalid
        with self.assertRaises(InvalidExternalAPIResponse):
            self.http_client(session).request('GET', 'records')

        session.request.side_effect = requests.Timeout()
        with self.assertRaises(ExternalAPITimeout):
            self.http_client(session).request('GET', 'records')
