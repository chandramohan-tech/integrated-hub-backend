import threading

from django.core.management import call_command
from django.db import close_old_connections
from django.test import TestCase, TransactionTestCase
from rest_framework.test import APIClient
from unittest.mock import patch
from django.utils import timezone

from integrations.models import ApiOperation, Application, ProviderDefinition
from authentication.test_helpers import assign_test_role
from .models import DataCollection, IngestionJob, IngestionRun, SynchronizationSchedule
from integrations.services.pagination import PaginationEngine
from .management.commands.process_ingestion_jobs import _resolve_query_source
from .management.commands.process_ingestion_jobs import Command as WorkerCommand
from .services import extract_approved_records, validate_job_snapshot


class Phase8ScheduleTests(TestCase):
    def setUp(self):
        self.provider = ProviderDefinition.objects.create(connector_id='phase8-provider', display_name='Phase 8', is_active=True)
        self.application = Application.objects.create(name='Phase 8 App', application_type='CUSTOM', provider_definition=self.provider, is_active=True)
        self.operation = ApiOperation.objects.create(application=self.application, operation_key='phase8-list', name='List', method='GET', endpoint_path='records', is_active=True)
        self.collection = DataCollection.objects.create(name='Records', identifier='records', application=self.application, operation=self.operation, identity_fields=['id'], allowed_fields=['id', 'name'])

    def test_schedule_model_and_due_scheduler_create_one_job(self):
        schedule = SynchronizationSchedule.objects.create(
            name='Every minute',
            application=self.application,
            collection=self.collection,
            mode=SynchronizationSchedule.Mode.SCHEDULED,
            is_enabled=True,
            interval=SynchronizationSchedule.Interval.MINUTE,
            next_scheduled_execution=timezone.now(),
        )
        call_command('run_synchronization_scheduler', once=True)
        call_command('run_synchronization_scheduler', once=True)
        self.assertEqual(IngestionJob.objects.filter(schedule=schedule).count(), 1)
        self.assertEqual(IngestionJob.objects.filter(schedule=schedule).first().trigger_source, 'SCHEDULE')

    def test_custom_interval_requires_safe_minimum(self):
        schedule = SynchronizationSchedule.objects.create(
            name='Unsafe',
            application=self.application,
            collection=self.collection,
            interval=SynchronizationSchedule.Interval.CUSTOM,
            custom_interval_seconds=30,
        )
        self.assertLess(schedule.interval_seconds(), 60)

    def test_stale_configuration_snapshot_is_rejected(self):
        schedule = SynchronizationSchedule.objects.create(name='Snapshot', application=self.application, collection=self.collection)
        job = IngestionJob.objects.create(
            application=self.application,
            collection=self.collection,
            schedule=schedule,
            trigger_source='MANUAL',
            idempotency_identifier='snapshot-test',
            configuration_snapshot={'operation_id': 999},
        )
        self.assertFalse(validate_job_snapshot(job))

    def test_direct_payload_extracts_only_approved_fields(self):
        records = extract_approved_records(
            self.collection,
            [{'id': 1, 'name': 'Approved', 'secret': 'not-approved'}],
        )
        self.assertEqual(records, [{'id': '1', 'name': 'Approved'}])

    def test_arbitrary_scheduled_query_mapping_sources(self):
        schedule = SynchronizationSchedule.objects.create(
            name='Mapping',
            application=self.application,
            collection=self.collection,
            incremental_config={'enabled': True},
            last_successful_cursor='cursor-1',
        )
        job = IngestionJob.objects.create(
            application=self.application,
            collection=self.collection,
            schedule=schedule,
            trigger_source='SCHEDULE',
            idempotency_identifier='mapping-job',
        )
        self.assertEqual(_resolve_query_source(job, 'LAST_CURSOR', 'cursor-1'), 'cursor-1')
        self.assertEqual(_resolve_query_source(job, {'source': 'FIXED', 'value': 'fixed-value'}, None), 'fixed-value')
        self.assertEqual(_resolve_query_source(job, 'COLLECTION_IDENTIFIER', None), 'records')
        self.assertEqual(_resolve_query_source(job, 'APPLICATION_NAME', None), 'Phase 8 App')
        self.assertEqual(_resolve_query_source(job, 'SCHEDULE_FIELD:name', None), 'Mapping')

    def test_cursor_pagination_preserves_existing_provider_cursor(self):
        self.operation.pagination_strategy = ApiOperation.PaginationStrategy.CURSOR
        self.operation.pagination_config = {
            'enabled': True,
            'cursor_parameter': 'cursor',
            'next_cursor_path': 'next',
            'initial_cursor': 'operation-initial',
            'max_pages': 10,
            'max_records': 100,
            'max_duration_ms': 30000,
        }
        self.operation.save(update_fields=('pagination_strategy', 'pagination_config'))
        params = PaginationEngine().initial_params(self.operation, {'cursor': 'provider-cursor'})
        self.assertEqual(params['cursor'], 'provider-cursor')


class Phase8ManualBackgroundTests(TestCase):
    def test_manual_ingestion_background_returns_queued_job(self):
        provider = ProviderDefinition.objects.create(connector_id='manual-provider', display_name='Manual', is_active=True)
        application = Application.objects.create(name='Manual App', application_type='CUSTOM', provider_definition=provider, is_active=True)
        operation = ApiOperation.objects.create(application=application, operation_key='manual-list', name='List', method='GET', endpoint_path='records', is_active=True)
        collection = DataCollection.objects.create(name='Records', identifier='records', application=application, operation=operation, identity_fields=['id'], allowed_fields=['id'])
        from django.contrib.auth import get_user_model
        user = get_user_model().objects.create_superuser(username='manual-admin', email='manual@example.test', password='TestPass123!')
        assign_test_role(user, 'application_super_admin')
        client = APIClient()
        client.force_authenticate(user)
        response = client.post(f'/api/data-explorer/collections/{collection.pk}/ingest/', {'background': True}, format='json')
        self.assertEqual(response.status_code, 202)
        self.assertIn('job_identifier', response.data)
        self.assertEqual(IngestionJob.objects.filter(collection=collection, trigger_source='MANUAL').count(), 1)

    def test_authenticated_empty_schedule_list_returns_200(self):
        from django.contrib.auth import get_user_model
        user = get_user_model().objects.create_superuser(
            username='schedule-admin',
            email='schedule-admin@example.test',
            password='TestPass123!',
        )
        assign_test_role(user, 'application_super_admin')
        client = APIClient()
        client.force_authenticate(user)
        response = client.get('/api/data-explorer/schedules/')
        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.data, [])


class Phase8ConcurrencyTests(TransactionTestCase):
    reset_sequences = True

    def test_two_workers_claim_one_job_only_once(self):
        provider = ProviderDefinition.objects.create(connector_id='phase8-concurrency', display_name='Concurrency', is_active=True)
        application = Application.objects.create(name='Concurrency App', application_type='CUSTOM', provider_definition=provider, is_active=True)
        operation = ApiOperation.objects.create(application=application, operation_key='concurrency-list', name='List', method='GET', endpoint_path='records', is_active=True)
        collection = DataCollection.objects.create(name='Records', identifier='records', application=application, operation=operation, identity_fields=['id'], allowed_fields=['id'])
        job = IngestionJob.objects.create(application=application, collection=collection, trigger_source='MANUAL', idempotency_identifier='concurrency-job')
        results = []
        barrier = threading.Barrier(2)

        def claim(worker):
            close_old_connections()
            barrier.wait()
            results.append(WorkerCommand()._claim(worker))
            close_old_connections()

        threads = [threading.Thread(target=claim, args=(f'worker-{index}',)) for index in range(2)]
        for thread in threads:
            thread.start()
        for thread in threads:
            thread.join()
        self.assertEqual(sum(item is not None for item in results), 1)
        job.refresh_from_db()
        self.assertEqual(job.status, IngestionJob.Status.RUNNING)

    def test_abandoned_lease_recovery_requeues_job(self):
        provider = ProviderDefinition.objects.create(connector_id='lease-provider', display_name='Lease', is_active=True)
        application = Application.objects.create(name='Lease App', application_type='CUSTOM', provider_definition=provider, is_active=True)
        operation = ApiOperation.objects.create(application=application, operation_key='lease-list', name='List', method='GET', endpoint_path='records', is_active=True)
        collection = DataCollection.objects.create(name='Records', identifier='records', application=application, operation=operation, identity_fields=['id'], allowed_fields=['id'])
        job = IngestionJob.objects.create(
            application=application, collection=collection, trigger_source='MANUAL',
            idempotency_identifier='lease-job', status=IngestionJob.Status.RUNNING,
            worker_identifier='old-worker', lease_expires_at=timezone.now() - timezone.timedelta(seconds=1),
        )
        WorkerCommand()._recover_abandoned()
        job.refresh_from_db()
        self.assertEqual(job.status, IngestionJob.Status.RETRY_SCHEDULED)
        self.assertEqual(job.failure_category, 'worker_interrupted')

    def test_retry_scheduling_uses_bounded_backoff(self):
        provider = ProviderDefinition.objects.create(connector_id='retry-provider', display_name='Retry', is_active=True)
        application = Application.objects.create(name='Retry App', application_type='CUSTOM', provider_definition=provider, is_active=True)
        operation = ApiOperation.objects.create(application=application, operation_key='retry-list', name='List', method='GET', endpoint_path='records', is_active=True)
        collection = DataCollection.objects.create(name='Records', identifier='records', application=application, operation=operation, identity_fields=['id'], allowed_fields=['id'])
        job = IngestionJob.objects.create(
            application=application, collection=collection, trigger_source='MANUAL',
            idempotency_identifier='retry-job', status=IngestionJob.Status.RUNNING,
            worker_identifier='worker', attempt_count=1, maximum_attempts=3,
            configuration_snapshot={
                'application_active': True,
                'provider_active': True,
                'operation_id': operation.pk,
                'operation_method': 'GET',
                'operation_active': True,
                'identity_fields': ['id'],
                'allowed_fields': ['id'],
                'field_types': {},
                'response_record_path': '',
            },
        )
        run = IngestionRun.objects.create(
            application=application, collection=collection,
            status=IngestionRun.Status.FAILED,
            error_details={'category': 'timeout', 'message': 'Timed out.'},
            completed_at=timezone.now(),
        )
        with patch('data_explorer.management.commands.process_ingestion_jobs.ingest_collection', return_value=run):
            WorkerCommand()._execute(job, 'worker')
        job.refresh_from_db()
        self.assertEqual(job.status, IngestionJob.Status.RETRY_SCHEDULED)
        self.assertIsNotNone(job.next_retry_at)

    def test_stale_worker_result_cannot_overwrite_replacement(self):
        provider = ProviderDefinition.objects.create(connector_id='stale-provider', display_name='Stale', is_active=True)
        application = Application.objects.create(name='Stale App', application_type='CUSTOM', provider_definition=provider, is_active=True)
        operation = ApiOperation.objects.create(application=application, operation_key='stale-list', name='List', method='GET', endpoint_path='records', is_active=True)
        collection = DataCollection.objects.create(name='Records', identifier='records', application=application, operation=operation, identity_fields=['id'], allowed_fields=['id'])
        job = IngestionJob.objects.create(
            application=application, collection=collection, trigger_source='MANUAL',
            idempotency_identifier='stale-job', status=IngestionJob.Status.RUNNING,
            worker_identifier='replacement-worker',
            configuration_snapshot={
                'application_active': True, 'provider_active': True,
                'operation_id': operation.pk, 'operation_method': 'GET',
                'operation_active': True, 'identity_fields': ['id'],
                'allowed_fields': ['id'], 'field_types': {},
                'response_record_path': '',
            },
        )
        run = IngestionRun.objects.create(
            application=application, collection=collection,
            status=IngestionRun.Status.SUCCEEDED,
            completed_at=timezone.now(),
        )
        with patch('data_explorer.management.commands.process_ingestion_jobs.ingest_collection', return_value=run):
            WorkerCommand()._execute(job, 'expired-worker')
        job.refresh_from_db()
        self.assertEqual(job.status, IngestionJob.Status.RUNNING)
        self.assertEqual(job.worker_identifier, 'replacement-worker')
        self.assertIsNone(job.ingestion_run_id)

    def test_retry_after_429_uses_safety_limited_delay(self):
        provider = ProviderDefinition.objects.create(connector_id='retry-after-provider', display_name='Retry After', is_active=True)
        application = Application.objects.create(name='Retry After App', application_type='CUSTOM', provider_definition=provider, is_active=True)
        operation = ApiOperation.objects.create(application=application, operation_key='retry-after-list', name='List', method='GET', endpoint_path='records', is_active=True)
        collection = DataCollection.objects.create(name='Records', identifier='records', application=application, operation=operation, identity_fields=['id'], allowed_fields=['id'])
        job = IngestionJob.objects.create(
            application=application, collection=collection, trigger_source='MANUAL',
            idempotency_identifier='retry-after-job', status=IngestionJob.Status.RUNNING,
            worker_identifier='worker', attempt_count=1, maximum_attempts=3,
            configuration_snapshot={
                'application_active': True, 'provider_active': True,
                'operation_id': operation.pk, 'operation_method': 'GET',
                'operation_active': True, 'identity_fields': ['id'],
                'allowed_fields': ['id'], 'field_types': {},
                'response_record_path': '',
            },
        )
        run = IngestionRun.objects.create(
            application=application, collection=collection,
            status=IngestionRun.Status.FAILED,
            error_details={
                'category': 'http_error', 'message': 'Rate limited.',
                'http_status_code': 429, 'retry_after_seconds': 45,
            },
            completed_at=timezone.now(),
        )
        before = timezone.now()
        with patch('data_explorer.management.commands.process_ingestion_jobs.ingest_collection', return_value=run):
            WorkerCommand()._execute(job, 'worker')
        job.refresh_from_db()
        self.assertEqual(job.status, IngestionJob.Status.RETRY_SCHEDULED)
        self.assertGreaterEqual((job.next_retry_at - before).total_seconds(), 33)
        self.assertLessEqual((job.next_retry_at - before).total_seconds(), 58)

    def test_scheduler_concurrency_creates_one_occurrence(self):
        provider = ProviderDefinition.objects.create(connector_id='scheduler-provider', display_name='Scheduler', is_active=True)
        application = Application.objects.create(name='Scheduler App', application_type='CUSTOM', provider_definition=provider, is_active=True)
        operation = ApiOperation.objects.create(application=application, operation_key='scheduler-list', name='List', method='GET', endpoint_path='records', is_active=True)
        collection = DataCollection.objects.create(name='Records', identifier='records', application=application, operation=operation, identity_fields=['id'], allowed_fields=['id'])
        schedule = SynchronizationSchedule.objects.create(
            name='Concurrent',
            application=application,
            collection=collection,
            mode=SynchronizationSchedule.Mode.SCHEDULED,
            is_enabled=True,
            interval=SynchronizationSchedule.Interval.MINUTE,
            next_scheduled_execution=timezone.now(),
        )
        from .management.commands.run_synchronization_scheduler import Command as SchedulerCommand
        barrier = threading.Barrier(2)
        results = []

        def queue():
            close_old_connections()
            barrier.wait()
            results.append(SchedulerCommand()._queue_due())
            close_old_connections()

        threads = [threading.Thread(target=queue) for _ in range(2)]
        for thread in threads:
            thread.start()
        for thread in threads:
            thread.join()
        self.assertEqual(IngestionJob.objects.filter(schedule=schedule).count(), 1)
        self.assertEqual(sum(results), 1)
