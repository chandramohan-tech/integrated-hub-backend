import hashlib
import hmac
import json
from datetime import timedelta

from cryptography.fernet import Fernet
from django.core.cache import cache
from django.contrib.auth import get_user_model
from django.test import TestCase, override_settings
from django.utils import timezone
from rest_framework.test import APIClient
from rest_framework.throttling import ScopedRateThrottle
from unittest.mock import patch

from integrations.models import ApiOperation, Application, ProviderDefinition
from data_explorer.models import DataCollection
from authentication.test_helpers import assign_test_role
from authentication.models import AdministrativeAuditLog

from .models import WebhookDelivery, WebhookEndpoint


@override_settings(APPLICATION_CREDENTIALS_ENCRYPTION_KEY=Fernet.generate_key().decode('ascii'))
class WebhookWorkflowTests(TestCase):
    def setUp(self):
        self.source = Application.objects.create(name='HRM')
        self.destination = Application.objects.create(name='PROJECT')
        from event_manager.models import EventDefinition

        EventDefinition.objects.create(
            source_application=self.source,
            destination_application=self.destination,
            event_type='hrm.employee.created',
            required_fields=['employee.id'],
        )
        self.endpoint = WebhookEndpoint(
            source_application=self.source,
            name='Employee feed',
            target_url='https://example.test/events',
            event_types=['hrm.employee.created'],
        )
        self.endpoint.set_signing_secret('local-test-secret')
        self.endpoint.save()
        self.staff = get_user_model().objects.create_user(
            username='webhook-admin',
            password='test-password',
            is_staff=True,
        )
        assign_test_role(self.staff, 'application_admin')

    def _signed_request(self, payload, signature=None):
        body = json.dumps(payload).encode('utf-8')
        digest = hmac.new(b'local-test-secret', body, hashlib.sha256).hexdigest()
        client = APIClient()
        return client.post(
            f'/api/webhooks/inbound/{self.endpoint.token}/',
            body,
            content_type='application/json',
            HTTP_X_INTEGRATION_SIGNATURE=f'sha256={signature or digest}',
            HTTP_IDEMPOTENCY_KEY='external-event-1',
        )

    def test_inbound_webhook_verifies_signature_and_queues_event_idempotently(self):
        payload = {'event_type': 'hrm.employee.created', 'employee': {'id': 17}}
        first = self._signed_request(payload)
        duplicate = self._signed_request(payload)
        self.assertEqual(first.status_code, 202)
        self.assertEqual(duplicate.status_code, 200)
        self.assertTrue(duplicate.json()['duplicate'])
        self.assertEqual(WebhookDelivery.objects.filter(category=WebhookDelivery.Category.ACCEPTED).count(), 1)
        self.assertEqual(WebhookDelivery.objects.filter(category=WebhookDelivery.Category.DUPLICATE).count(), 1)

    def test_invalid_signature_is_rejected(self):
        response = self._signed_request(
            {'event_type': 'hrm.employee.created', 'employee': {'id': 17}},
            signature='bad-signature',
        )
        self.assertEqual(response.status_code, 401)
        self.assertEqual(WebhookDelivery.objects.filter(category=WebhookDelivery.Category.REJECTED).count(), 1)

    def test_direct_payload_timestamp_path_outside_tolerance_is_rejected(self):
        provider = ProviderDefinition.objects.create(connector_id='timestamp-provider', display_name='Timestamp', is_active=True)
        application = Application.objects.create(name='Timestamp App', application_type='CUSTOM', provider_definition=provider, is_active=True)
        operation = ApiOperation.objects.create(application=application, operation_key='timestamp-list', name='List', method='GET', endpoint_path='records', is_active=True)
        collection = DataCollection.objects.create(name='Records', identifier='records', application=application, operation=operation, identity_fields=['id'], allowed_fields=['id'])
        self.endpoint.collection = collection
        self.endpoint.ingestion_strategy = 'DIRECT_PAYLOAD'
        self.endpoint.event_type_path = 'event.type'
        self.endpoint.event_id_path = 'event.id'
        self.endpoint.timestamp_path = 'event.timestamp'
        self.endpoint.payload_record_path = 'data.records'
        self.endpoint.save(update_fields=('collection', 'ingestion_strategy', 'event_type_path', 'event_id_path', 'timestamp_path', 'payload_record_path'))
        payload = {
            'event': {
                'type': 'hrm.employee.created',
                'id': 'timestamp-event',
                'timestamp': (timezone.now() - timedelta(days=2)).isoformat(),
            },
            'data': {'records': [{'id': 1}]},
        }
        response = self._signed_request(payload)
        self.assertEqual(response.status_code, 401)
        self.assertEqual(WebhookDelivery.objects.filter(category=WebhookDelivery.Category.REJECTED).count(), 1)

    def test_public_webhook_is_rate_limited_by_client_ip(self):
        throttle_rates = {
            **ScopedRateThrottle.THROTTLE_RATES,
            'public_webhook': '1/minute',
        }
        with patch.object(ScopedRateThrottle, 'THROTTLE_RATES', throttle_rates), override_settings(
            CACHES={
                'default': {
                    'BACKEND': 'django.core.cache.backends.db.DatabaseCache',
                    'LOCATION': 'django_cache',
                },
            },
        ):
            cache.clear()
            client = APIClient()
            path = f'/api/webhooks/inbound/{self.endpoint.token}/'
            first = client.post(path, b'{}', content_type='application/json')
            second = client.post(path, b'{}', content_type='application/json')

        self.assertEqual(first.status_code, 401)
        self.assertEqual(second.status_code, 429)

    @override_settings(
        WEBHOOK_MAX_BODY_BYTES=16,
        MAX_REQUEST_BODY_BYTES=1024,
        DATA_UPLOAD_MAX_MEMORY_SIZE=1024,
    )
    def test_oversized_webhook_body_is_rejected_before_signature_processing(self):
        client = APIClient()
        response = client.post(
            f'/api/webhooks/inbound/{self.endpoint.token}/',
            b'{' + (b'a' * 32) + b'}',
            content_type='application/json',
        )

        self.assertEqual(response.status_code, 413)
        self.assertEqual(
            response.data['detail'],
            'Webhook request body exceeds the configured size limit.',
        )

    def test_webhook_rejects_non_json_content_type_and_malformed_json(self):
        client = APIClient()
        path = f'/api/webhooks/inbound/{self.endpoint.token}/'
        unsupported = client.post(path, b'{}', content_type='text/plain')
        malformed_body = b'{invalid json'
        signature = hmac.new(
            b'local-test-secret',
            malformed_body,
            hashlib.sha256,
        ).hexdigest()
        malformed = client.post(
            path,
            malformed_body,
            content_type='application/json',
            HTTP_X_INTEGRATION_SIGNATURE=f'sha256={signature}',
        )

        self.assertEqual(unsupported.status_code, 415)
        self.assertEqual(malformed.status_code, 400)
        self.assertNotIn('invalid json', json.dumps(malformed.data).lower())

    def test_admin_can_create_webhook_without_exposing_stored_secret(self):
        client = APIClient()
        client.force_authenticate(self.staff)
        response = client.post('/api/webhooks/endpoints/', {
            'name': 'Calls',
            'source': 'HRM',
            'url': 'https://example.test/calls',
            'method': 'POST',
            'events': ['hrm.employee.created'],
        }, format='json')
        self.assertEqual(response.status_code, 201)
        self.assertIn('signing_secret_once', response.data)
        self.assertNotIn('secret_encrypted', response.data)
        self.assertNotIn('signing_secret', response.data)
        audit = AdministrativeAuditLog.objects.get(
            action='webhook.created',
            object_id=str(response.data['id']),
        )
        self.assertNotIn(response.data['signing_secret_once'], str(audit.metadata))

        listed = client.get('/api/webhooks/endpoints/')
        self.assertNotIn('signing_secret_once', listed.data[0])

    def test_endpoint_with_delivery_history_cannot_be_deleted(self):
        client = APIClient()
        client.force_authenticate(self.staff)
        delivery = WebhookDelivery.objects.create(
            endpoint=self.endpoint,
            status=WebhookDelivery.Status.SIMULATED,
        )

        response = client.delete(f'/api/webhooks/endpoints/{self.endpoint.pk}/')

        self.assertEqual(response.status_code, 409)
        self.assertTrue(WebhookEndpoint.objects.filter(pk=self.endpoint.pk).exists())
        self.assertTrue(WebhookDelivery.objects.filter(pk=delivery.pk).exists())
