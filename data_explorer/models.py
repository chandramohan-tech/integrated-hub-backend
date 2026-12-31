import hashlib
import uuid

from django.conf import settings
from django.db import models
from django.utils import timezone

from integrations.models import ApiOperation, Application


class DataCollection(models.Model):
    name = models.CharField(max_length=160)
    identifier = models.SlugField(max_length=120)
    application = models.ForeignKey(Application, on_delete=models.PROTECT, related_name='data_collections')
    operation = models.ForeignKey(ApiOperation, on_delete=models.PROTECT, related_name='data_collections')
    description = models.TextField(blank=True)
    response_record_path = models.CharField(max_length=500, blank=True)
    identity_fields = models.JSONField(default=list, blank=True)
    allowed_fields = models.JSONField(default=list, blank=True)
    display_fields = models.JSONField(default=list, blank=True)
    field_types = models.JSONField(default=dict, blank=True)
    searchable_fields = models.JSONField(default=list, blank=True)
    filterable_fields = models.JSONField(default=list, blank=True)
    sortable_fields = models.JSONField(default=list, blank=True)
    is_active = models.BooleanField(default=True)
    retention_days = models.PositiveIntegerField(default=0)
    last_successful_ingestion_at = models.DateTimeField(null=True, blank=True)
    created_at = models.DateTimeField(auto_now_add=True)
    updated_at = models.DateTimeField(auto_now=True)

    class Meta:
        ordering = ('name',)
        constraints = [
            models.UniqueConstraint(fields=('application', 'identifier'), name='unique_app_collection_identifier'),
        ]
        indexes = [
            models.Index(fields=('application', 'is_active'), name='data_coll_app_active_idx'),
        ]

    def __str__(self):
        return self.name


class CentralizedRecord(models.Model):
    application = models.ForeignKey(Application, on_delete=models.CASCADE, related_name='centralized_records')
    collection = models.ForeignKey(DataCollection, on_delete=models.CASCADE, related_name='records')
    external_identity = models.CharField(max_length=255)
    source_update_at = models.DateTimeField(null=True, blank=True)
    data = models.JSONField(default=dict)
    content_hash = models.CharField(max_length=64)
    first_retrieved_at = models.DateTimeField(auto_now_add=True)
    last_retrieved_at = models.DateTimeField(auto_now=True)
    created_at = models.DateTimeField(auto_now_add=True)
    updated_at = models.DateTimeField(auto_now=True)

    class Meta:
        ordering = ('-updated_at', '-pk')
        constraints = [
            models.UniqueConstraint(
                fields=('application', 'collection', 'external_identity'),
                name='unique_collection_external_record',
            ),
        ]
        indexes = [
            models.Index(fields=('collection', 'external_identity'), name='central_record_identity_idx'),
            models.Index(fields=('collection', 'source_update_at'), name='central_record_update_idx'),
        ]


class IngestionRun(models.Model):
    class Status(models.TextChoices):
        PENDING = 'PENDING', 'Pending'
        RUNNING = 'RUNNING', 'Running'
        SUCCEEDED = 'SUCCEEDED', 'Succeeded'
        FAILED = 'FAILED', 'Failed'
        BLOCKED = 'BLOCKED', 'Blocked'
        PARTIAL = 'PARTIAL', 'Partial'

    run_identifier = models.UUIDField(default=__import__('uuid').uuid4, editable=False, unique=True)
    application = models.ForeignKey(Application, on_delete=models.CASCADE, related_name='data_ingestion_runs')
    collection = models.ForeignKey(DataCollection, on_delete=models.CASCADE, related_name='ingestion_runs')
    triggered_by = models.ForeignKey(settings.AUTH_USER_MODEL, on_delete=models.SET_NULL, null=True, blank=True)
    started_at = models.DateTimeField(auto_now_add=True)
    completed_at = models.DateTimeField(null=True, blank=True)
    execution_duration_ms = models.PositiveIntegerField(default=0)
    records_retrieved = models.PositiveIntegerField(default=0)
    records_created = models.PositiveIntegerField(default=0)
    records_updated = models.PositiveIntegerField(default=0)
    records_unchanged = models.PositiveIntegerField(default=0)
    records_rejected = models.PositiveIntegerField(default=0)
    status = models.CharField(max_length=12, choices=Status.choices, default=Status.PENDING)
    error_details = models.JSONField(default=dict, blank=True)
    created_at = models.DateTimeField(auto_now_add=True)

    class Meta:
        ordering = ('-started_at', '-pk')
        indexes = [
            models.Index(fields=('collection', 'status'), name='ingest_collection_status_idx'),
            models.Index(fields=('application', 'started_at'), name='ingest_app_started_idx'),
        ]


class SynchronizationSchedule(models.Model):
    class Mode(models.TextChoices):
        MANUAL = 'MANUAL', 'Manual'
        SCHEDULED = 'SCHEDULED', 'Scheduled'
        WEBHOOK = 'WEBHOOK', 'Webhook'
        HYBRID = 'HYBRID', 'Hybrid'

    class Interval(models.TextChoices):
        MINUTE = '1_MINUTE', 'Every minute'
        FIVE_MINUTES = '5_MINUTES', 'Every 5 minutes'
        FIFTEEN_MINUTES = '15_MINUTES', 'Every 15 minutes'
        THIRTY_MINUTES = '30_MINUTES', 'Every 30 minutes'
        HOUR = '1_HOUR', 'Every hour'
        SIX_HOURS = '6_HOURS', 'Every 6 hours'
        TWELVE_HOURS = '12_HOURS', 'Every 12 hours'
        DAY = '1_DAY', 'Every day'
        CUSTOM = 'CUSTOM', 'Custom interval'

    name = models.CharField(max_length=160)
    application = models.ForeignKey(Application, on_delete=models.CASCADE, related_name='synchronization_schedules')
    collection = models.ForeignKey(DataCollection, on_delete=models.CASCADE, related_name='synchronization_schedules')
    mode = models.CharField(max_length=12, choices=Mode.choices, default=Mode.SCHEDULED)
    is_enabled = models.BooleanField(default=False)
    interval = models.CharField(max_length=20, choices=Interval.choices, default=Interval.HOUR)
    custom_interval_seconds = models.PositiveIntegerField(null=True, blank=True)
    last_scheduled_execution = models.DateTimeField(null=True, blank=True)
    last_execution_at = models.DateTimeField(null=True, blank=True)
    last_successful_execution = models.DateTimeField(null=True, blank=True)
    next_scheduled_execution = models.DateTimeField(null=True, blank=True)
    consecutive_failure_count = models.PositiveIntegerField(default=0)
    maximum_retry_attempts = models.PositiveSmallIntegerField(default=3)
    retry_config = models.JSONField(default=dict, blank=True)
    incremental_config = models.JSONField(default=dict, blank=True)
    last_successful_cursor = models.CharField(max_length=255, blank=True)
    created_by = models.ForeignKey(settings.AUTH_USER_MODEL, on_delete=models.SET_NULL, null=True, blank=True)
    created_at = models.DateTimeField(auto_now_add=True)
    updated_at = models.DateTimeField(auto_now=True)

    class Meta:
        ordering = ('name',)
        constraints = [
            models.UniqueConstraint(fields=('application', 'collection'), name='unique_app_collection_schedule'),
        ]
        indexes = [
            models.Index(fields=('is_enabled', 'next_scheduled_execution'), name='sync_schedule_due_idx'),
        ]

    def interval_seconds(self):
        values = {
            self.Interval.MINUTE: 60,
            self.Interval.FIVE_MINUTES: 300,
            self.Interval.FIFTEEN_MINUTES: 900,
            self.Interval.THIRTY_MINUTES: 1800,
            self.Interval.HOUR: 3600,
            self.Interval.SIX_HOURS: 21600,
            self.Interval.TWELVE_HOURS: 43200,
            self.Interval.DAY: 86400,
        }
        if self.interval == self.Interval.CUSTOM:
            return self.custom_interval_seconds
        return values.get(self.interval)


class IngestionJob(models.Model):
    class Status(models.TextChoices):
        PENDING = 'PENDING', 'Pending'
        RUNNING = 'RUNNING', 'Running'
        RETRY_SCHEDULED = 'RETRY_SCHEDULED', 'Retry scheduled'
        SUCCEEDED = 'SUCCEEDED', 'Succeeded'
        FAILED = 'FAILED', 'Failed'
        BLOCKED = 'BLOCKED', 'Blocked'
        CANCELLED = 'CANCELLED', 'Cancelled'

    job_identifier = models.UUIDField(default=uuid.uuid4, editable=False, unique=True)
    application = models.ForeignKey(Application, on_delete=models.CASCADE, related_name='ingestion_jobs')
    collection = models.ForeignKey(DataCollection, on_delete=models.CASCADE, related_name='ingestion_jobs')
    schedule = models.ForeignKey(SynchronizationSchedule, on_delete=models.SET_NULL, null=True, blank=True, related_name='jobs')
    ingestion_run = models.ForeignKey(IngestionRun, on_delete=models.SET_NULL, null=True, blank=True, related_name='jobs')
    trigger_source = models.CharField(max_length=32)
    status = models.CharField(max_length=20, choices=Status.choices, default=Status.PENDING)
    priority = models.PositiveSmallIntegerField(default=5)
    attempt_count = models.PositiveSmallIntegerField(default=0)
    maximum_attempts = models.PositiveSmallIntegerField(default=3)
    next_retry_at = models.DateTimeField(null=True, blank=True)
    queued_at = models.DateTimeField(auto_now_add=True)
    started_at = models.DateTimeField(null=True, blank=True)
    completed_at = models.DateTimeField(null=True, blank=True)
    worker_identifier = models.CharField(max_length=128, blank=True)
    lease_expires_at = models.DateTimeField(null=True, blank=True)
    failure_category = models.CharField(max_length=64, blank=True)
    failure_message = models.TextField(blank=True)
    idempotency_identifier = models.CharField(max_length=255, unique=True)
    configuration_snapshot = models.JSONField(default=dict, blank=True)
    payload_records = models.JSONField(default=list, blank=True)
    created_at = models.DateTimeField(auto_now_add=True)
    updated_at = models.DateTimeField(auto_now=True)

    class Meta:
        ordering = ('-queued_at', '-pk')
        indexes = [
            models.Index(fields=('status', 'next_retry_at'), name='ingest_job_ready_idx'),
            models.Index(fields=('collection', 'status'), name='ingest_job_coll_status_idx'),
            models.Index(fields=('lease_expires_at', 'status'), name='ingest_job_lease_idx'),
        ]


class WorkerHeartbeat(models.Model):
    worker_identifier = models.CharField(max_length=128, unique=True)
    worker_type = models.CharField(max_length=32)
    heartbeat_at = models.DateTimeField()
    status = models.CharField(max_length=32, default='ACTIVE')
    processed_count = models.PositiveIntegerField(default=0)
    updated_at = models.DateTimeField(auto_now=True)

    class Meta:
        ordering = ('-heartbeat_at',)
