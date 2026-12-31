import time
import uuid
import random
from datetime import timedelta

from django.conf import settings
from django.core.cache import cache
from django.core.management.base import BaseCommand, CommandError
from django.db import transaction
from django.utils import timezone

from data_explorer.models import IngestionJob, WorkerHeartbeat
from data_explorer.services import ingest_collection, persist_records, validate_job_snapshot


class Command(BaseCommand):
    help = 'Process MySQL-backed data ingestion jobs.'

    def add_arguments(self, parser):
        parser.add_argument('--once', action='store_true')
        parser.add_argument('--poll-interval', type=float, default=2.0)
        parser.add_argument('--batch-size', type=int, default=10)

    def handle(self, *args, **options):
        if options['poll_interval'] <= 0:
            raise CommandError('--poll-interval must be greater than zero.')
        if not 1 <= options['batch_size'] <= 100:
            raise CommandError('--batch-size must be between 1 and 100.')
        worker_id = uuid.uuid4().hex
        WorkerHeartbeat.objects.update_or_create(
            worker_identifier=worker_id,
            defaults={'worker_type': 'INGESTION_WORKER', 'heartbeat_at': timezone.now(), 'status': 'ACTIVE'},
        )
        cache.set('phase8.worker.%s' % worker_id, timezone.now().isoformat(), timeout=300)
        WorkerHeartbeat.objects.filter(worker_identifier=worker_id).update(
            heartbeat_at=timezone.now(), status='ACTIVE',
        )
        while True:
            cache.set('phase8.worker.%s' % worker_id, timezone.now().isoformat(), timeout=300)
            processed = self._process_batch(worker_id, options['batch_size'])
            if processed:
                self.stdout.write(f'Processed {processed} ingestion job(s).')
            if options['once']:
                break
            time.sleep(options['poll_interval'])

    def _process_batch(self, worker_id, batch_size):
        self._recover_abandoned()
        processed = 0
        while processed < batch_size:
            job = self._claim(worker_id)
            if not job:
                break
            processed += 1
            self._execute(job, worker_id)
        return processed

    def _recover_abandoned(self):
        now = timezone.now()
        with transaction.atomic():
            abandoned = IngestionJob.objects.select_for_update().filter(
                status=IngestionJob.Status.RUNNING,
                lease_expires_at__lt=now,
            )
            for job in abandoned:
                job.status = IngestionJob.Status.RETRY_SCHEDULED
                job.next_retry_at = now
                job.failure_category = 'worker_interrupted'
                job.failure_message = 'The worker lease expired before completion.'
                job.save(update_fields=('status', 'next_retry_at', 'failure_category', 'failure_message', 'updated_at'))

    def _claim(self, worker_id):
        now = timezone.now()
        with transaction.atomic():
            candidates = IngestionJob.objects.select_for_update().filter(
                status__in=(IngestionJob.Status.PENDING, IngestionJob.Status.RETRY_SCHEDULED)
            ).filter(
                next_retry_at__isnull=True
            )
            retry_candidates = IngestionJob.objects.select_for_update().filter(
                status=IngestionJob.Status.RETRY_SCHEDULED,
                next_retry_at__lte=now,
            )
            job = candidates.order_by('priority', 'queued_at').first()
            if not job:
                job = retry_candidates.order_by('priority', 'queued_at').first()
            if not job:
                return None
            job.status = IngestionJob.Status.RUNNING
            job.worker_identifier = worker_id
            job.started_at = now
            job.lease_expires_at = now + timedelta(seconds=getattr(settings, 'INGESTION_JOB_LEASE_SECONDS', 300))
            job.attempt_count += 1
            job.save(update_fields=('status', 'worker_identifier', 'started_at', 'lease_expires_at', 'attempt_count', 'updated_at'))
            return job

    def _execute(self, job, worker_id):
        if not validate_job_snapshot(job):
            job.status = IngestionJob.Status.BLOCKED
            job.completed_at = timezone.now()
            job.failure_category = 'stale_configuration'
            job.failure_message = 'The queued job configuration is incompatible with current configuration.'
            job.save(update_fields=('status', 'completed_at', 'failure_category', 'failure_message', 'updated_at'))
            return
        started = time.monotonic()
        query_params = {}
        source_update_path = ''
        if job.schedule and job.schedule.incremental_config.get('enabled'):
            config = job.schedule.incremental_config
            source_update_path = config.get('source_update_timestamp_path', '')
            cursor = job.schedule.last_successful_cursor
            for param, source in config.get('query_param_mapping', {}).items():
                value = _resolve_query_source(job, source, cursor)
                if value is not None:
                    query_params[param] = value
            pagination_parameter = config.get('pagination_cursor_parameter')
            if pagination_parameter and cursor:
                query_params[pagination_parameter] = cursor
        if job.trigger_source == 'WEBHOOK' and job.payload_records:
            run = persist_records(job.collection, None, job.payload_records)
        else:
            run = ingest_collection(job.collection, user=None, query_params=query_params, source_update_path=source_update_path)
        job.refresh_from_db()
        if job.status != IngestionJob.Status.RUNNING or job.worker_identifier != worker_id:
            return
        job.ingestion_run = run
        job.completed_at = timezone.now()
        if run.status in ('SUCCEEDED', 'PARTIAL'):
            job.status = IngestionJob.Status.SUCCEEDED
            job.failure_category = ''
            job.failure_message = ''
            if job.schedule:
                job.schedule.last_execution_at = timezone.now()
                job.schedule.last_successful_execution = timezone.now()
                job.schedule.consecutive_failure_count = 0
                job.schedule.save(update_fields=('last_execution_at', 'last_successful_execution', 'consecutive_failure_count', 'updated_at'))
                if job.schedule.incremental_config.get('enabled') and run.status in ('SUCCEEDED', 'PARTIAL'):
                    maximum = job.collection.records.exclude(source_update_at__isnull=True).order_by('-source_update_at').values_list('source_update_at', flat=True).first()
                    if maximum:
                        overlap = job.schedule.incremental_config.get('overlap_seconds', 0)
                        cursor_value = maximum - timedelta(seconds=overlap)
                        job.schedule.last_successful_cursor = cursor_value.isoformat()
                        job.schedule.save(update_fields=('last_successful_cursor', 'updated_at'))
        else:
            category = run.error_details.get('category', 'execution_failed')
            status_code = run.error_details.get('http_status_code')
            permanent = category in (
                'collection_blocked', 'invalid_response', 'invalid_configuration',
                'authentication', 'authorization', 'configuration',
            )
            if category in ('response_status', 'http_error') and status_code:
                permanent = not (status_code == 429 or 500 <= status_code <= 599)
            if not permanent and job.attempt_count < job.maximum_attempts:
                job.status = IngestionJob.Status.RETRY_SCHEDULED
                retry_after = run.error_details.get('retry_after_seconds')
                delay = min(3600, max(1, int(retry_after))) if retry_after else min(300, 2 ** (job.attempt_count - 1) * 10)
                delay = max(1, int(delay * (0.75 + random.random() * 0.5)))
                job.next_retry_at = timezone.now() + timedelta(seconds=delay)
                job.failure_category = category
                job.failure_message = str(run.error_details.get('message', ''))[:500]
            else:
                job.status = IngestionJob.Status.FAILED
                job.failure_category = category
                job.failure_message = str(run.error_details.get('message', ''))[:500]
                if job.schedule:
                    job.schedule.consecutive_failure_count += 1
                    job.schedule.last_execution_at = timezone.now()
                    job.schedule.save(update_fields=('consecutive_failure_count', 'last_execution_at', 'updated_at'))
        job.save(update_fields=('ingestion_run', 'status', 'completed_at', 'failure_category', 'failure_message', 'next_retry_at', 'updated_at'))
        for delivery in job.webhook_deliveries.all():
            delivery.category = (
                delivery.Category.INGESTION_SUCCEEDED
                if job.status == IngestionJob.Status.SUCCEEDED
                else delivery.Category.INGESTION_FAILED
            )
            delivery.status = (
                delivery.Status.SUCCEEDED
                if job.status == IngestionJob.Status.SUCCEEDED
                else delivery.Status.FAILED
            )
            delivery.completed_at = timezone.now()
            delivery.save(update_fields=('category', 'status', 'completed_at'))


def _resolve_query_source(job, source, cursor):
    source_kind = source
    source_value = None
    if isinstance(source, dict):
        source_kind = source.get('source', 'FIXED')
        source_value = source.get('value')
    if source_kind == 'LAST_CURSOR':
        return cursor
    if source_kind in ('NOW', 'CURRENT_TIMESTAMP'):
        return timezone.now().isoformat()
    if source_kind in ('FIXED', 'CONSTANT') and source_value is not None:
        return source_value
    if isinstance(source_kind, str) and source_kind.startswith(('FIXED:', 'CONST:', 'CONSTANT:')):
        return source_kind.split(':', 1)[1]
    schedule = job.schedule
    if source_kind == 'SCHEDULE_LAST_SUCCESSFUL_EXECUTION':
        return schedule.last_successful_execution.isoformat() if schedule and schedule.last_successful_execution else None
    if source_kind == 'SCHEDULE_LAST_SCHEDULED_EXECUTION':
        return schedule.last_scheduled_execution.isoformat() if schedule and schedule.last_scheduled_execution else None
    if source_kind == 'SCHEDULE_NEXT_SCHEDULED_EXECUTION':
        return schedule.next_scheduled_execution.isoformat() if schedule and schedule.next_scheduled_execution else None
    if source_kind == 'COLLECTION_LAST_SUCCESSFUL_INGESTION_AT':
        return job.collection.last_successful_ingestion_at.isoformat() if job.collection.last_successful_ingestion_at else None
    if source_kind == 'JOB_QUEUED_AT':
        return job.queued_at.isoformat()
    if source_kind == 'JOB_STARTED_AT':
        return job.started_at.isoformat() if job.started_at else None
    if source_kind == 'APPLICATION_NAME':
        return job.application.name
    if source_kind == 'COLLECTION_IDENTIFIER':
        return job.collection.identifier
    if source_kind == 'COLLECTION_ID':
        return job.collection_id
    if source_kind == 'SCHEDULE_ID':
        return schedule.pk if schedule else None
    if isinstance(source_kind, str):
        prefix, separator, field_name = source_kind.partition(':')
        if separator and prefix == 'SCHEDULE_FIELD':
            return getattr(schedule, field_name, None)
        if separator and prefix == 'COLLECTION_FIELD':
            return getattr(job.collection, field_name, None)
        if separator and prefix == 'APPLICATION_FIELD':
            return getattr(job.application, field_name, None)
        if separator and prefix == 'JOB_FIELD':
            return getattr(job, field_name, None)
    return None
