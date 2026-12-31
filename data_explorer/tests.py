from types import SimpleNamespace
from unittest.mock import patch

from django.contrib.auth import get_user_model
from django.test import TestCase
from django.utils import timezone
from rest_framework.test import APIClient

from authentication.test_helpers import assign_test_role
from integrations.models import ApiOperation, Application, ProviderDefinition

from .models import CentralizedRecord, DataCollection, IngestionRun


class DataExplorerTests(TestCase):
    def setUp(self):
        self.client = APIClient()
        user_model = get_user_model()
        self.super_admin = user_model.objects.create_superuser(
            username='data-super',
            email='data-super@example.test',
            password='TestPass123!',
        )
        assign_test_role(self.super_admin, 'application_super_admin')
        self.client.force_authenticate(self.super_admin)
        self.provider = ProviderDefinition.objects.create(
            connector_id='test-provider',
            display_name='Test Provider',
            is_active=True,
        )
        self.application = Application.objects.create(
            name='Test Data Application',
            application_type='CUSTOM',
            provider_definition=self.provider,
            is_active=True,
            status='CONNECTED',
        )
        self.operation = ApiOperation.objects.create(
            application=self.application,
            operation_key='list-users',
            name='List users',
            method='GET',
            endpoint_path='users',
            is_active=True,
        )
        self.collection = DataCollection.objects.create(
            name='Users',
            identifier='users',
            application=self.application,
            operation=self.operation,
            identity_fields=['id'],
            allowed_fields=['id', 'name', 'active'],
            display_fields=['id', 'name', 'active'],
            searchable_fields=['id', 'name'],
            filterable_fields=['active'],
            sortable_fields=['name', 'id'],
            field_types={'id': 'integer', 'name': 'string', 'active': 'boolean'},
        )

    def test_collection_validation_and_preview(self):
        preview = self.client.post(f'/api/data-explorer/collections/{self.collection.pk}/preview/')
        self.assertEqual(preview.status_code, 200)
        self.assertTrue(preview.data['valid'])
        self.assertFalse(preview.data['network_request'])

    def test_successful_ingestion_created_and_updated_records(self):
        with patch(
            'data_explorer.services.OperationExecutionService',
            return_value=SimpleNamespace(
                execute=lambda *args, **kwargs: SimpleNamespace(
                    execution_status='SUCCEEDED',
                    response_data=[
                        {'id': 1, 'name': 'Alice', 'active': True, 'password': 'do-not-store'},
                        {'id': 2, 'name': 'Bob', 'active': False},
                    ],
                    error_category=None,
                    error_message=None,
                ),
            ),
        ):
            response = self.client.post(f'/api/data-explorer/collections/{self.collection.pk}/ingest/')
        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.data['records_retrieved'], 2)
        self.assertEqual(response.data['records_created'], 2)
        self.assertEqual(CentralizedRecord.objects.count(), 2)
        stored = CentralizedRecord.objects.get(external_identity=CentralizedRecord.objects.first().external_identity)
        self.assertNotIn('password', stored.data)

    def test_duplicate_identity_is_updated_not_duplicated(self):
        record_result = SimpleNamespace(
            execution_status='SUCCEEDED',
            response_data=[{'id': 7, 'name': 'Before', 'active': True}],
            error_category=None,
            error_message=None,
        )
        with patch('data_explorer.services.OperationExecutionService', return_value=SimpleNamespace(execute=lambda *args, **kwargs: record_result)):
            self.client.post(f'/api/data-explorer/collections/{self.collection.pk}/ingest/')
        record_result.response_data = [{'id': 7, 'name': 'After', 'active': True}]
        with patch('data_explorer.services.OperationExecutionService', return_value=SimpleNamespace(execute=lambda *args, **kwargs: record_result)):
            response = self.client.post(f'/api/data-explorer/collections/{self.collection.pk}/ingest/')
        self.assertEqual(response.status_code, 200)
        self.assertEqual(CentralizedRecord.objects.count(), 1)
        self.assertEqual(CentralizedRecord.objects.first().data['name'], 'After')
        self.assertEqual(IngestionRun.objects.count(), 2)

    def test_missing_identity_is_rejected(self):
        result = SimpleNamespace(
            execution_status='SUCCEEDED',
            response_data=[{'name': 'Missing ID', 'active': True}],
            error_category=None,
            error_message=None,
        )
        with patch('data_explorer.services.OperationExecutionService', return_value=SimpleNamespace(execute=lambda *args, **kwargs: result)):
            response = self.client.post(f'/api/data-explorer/collections/{self.collection.pk}/ingest/')
        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.data['records_rejected'], 1)
        self.assertFalse(CentralizedRecord.objects.exists())

    def test_write_operation_is_rejected(self):
        self.operation.method = 'POST'
        self.operation.save(update_fields=('method',))
        preview = self.client.post(f'/api/data-explorer/collections/{self.collection.pk}/preview/')
        self.assertEqual(preview.status_code, 200)
        self.assertFalse(preview.data['valid'])
        self.assertIn('GET', preview.data['error'])

    def test_search_filter_and_sort(self):
        CentralizedRecord.objects.create(
            application=self.application,
            collection=self.collection,
            external_identity='1',
            data={'id': 1, 'name': 'Alice', 'active': True},
            content_hash='a',
        )
        CentralizedRecord.objects.create(
            application=self.application,
            collection=self.collection,
            external_identity='2',
            data={'id': 2, 'name': 'Bob', 'active': False},
            content_hash='b',
        )
        response = self.client.get(
            f'/api/data-explorer/collections/{self.collection.pk}/records/',
            {'search': 'bob', 'active': 'false', 'sort': 'name', 'direction': 'asc'},
        )
        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.data['count'], 1)
        self.assertEqual(response.data['results'][0]['data']['name'], 'Bob')

    def test_collection_delete_requires_confirmation_and_impact(self):
        CentralizedRecord.objects.create(
            application=self.application,
            collection=self.collection,
            external_identity='delete-me',
            data={'id': 1, 'name': 'Alice', 'active': True},
            content_hash='c',
        )
        impact = self.client.get(f'/api/data-explorer/collections/{self.collection.pk}/deletion-impact/')
        self.assertEqual(impact.status_code, 200)
        self.assertEqual(impact.data['stored_records'], 1)

        denied = self.client.delete(
            f'/api/data-explorer/collections/{self.collection.pk}/',
            {'confirmation_name': 'wrong'},
            format='json',
        )
        self.assertEqual(denied.status_code, 400)

        deleted = self.client.delete(
            f'/api/data-explorer/collections/{self.collection.pk}/',
            {'confirmation_name': 'Users'},
            format='json',
        )
        self.assertEqual(deleted.status_code, 200)
        self.assertFalse(DataCollection.objects.filter(pk=self.collection.pk).exists())

    def test_application_delete_removes_phase7_data_without_deleting_provider(self):
        CentralizedRecord.objects.create(
            application=self.application,
            collection=self.collection,
            external_identity='app-delete-record',
            data={'id': 1},
            content_hash='d',
        )
        IngestionRun.objects.create(
            application=self.application,
            collection=self.collection,
            triggered_by=self.super_admin,
            status=IngestionRun.Status.SUCCEEDED,
        )
        provider_id = self.provider.pk
        response = self.client.delete(
            f'/api/integrations/applications/{self.application.pk}/',
            {'confirmation_name': self.application.name},
            format='json',
        )
        self.assertEqual(response.status_code, 200)
        self.assertFalse(Application.objects.filter(pk=self.application.pk).exists())
        self.assertFalse(DataCollection.objects.filter(pk=self.collection.pk).exists())
        self.assertFalse(CentralizedRecord.objects.exists())
        self.assertTrue(ProviderDefinition.objects.filter(pk=provider_id).exists())

    def test_running_ingestion_blocks_collection_deletion(self):
        IngestionRun.objects.create(
            application=self.application,
            collection=self.collection,
            triggered_by=self.super_admin,
            status=IngestionRun.Status.RUNNING,
        )
        denied = self.client.delete(
            f'/api/data-explorer/collections/{self.collection.pk}/',
            {'confirmation_name': 'Users'},
            format='json',
        )
        self.assertEqual(denied.status_code, 409)
        self.assertTrue(DataCollection.objects.filter(pk=self.collection.pk).exists())
