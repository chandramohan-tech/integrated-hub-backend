import uuid

from django.db import models

from integrations.credentials import decrypt_credential, encrypt_credential
from integrations.models import Application


class WebhookEndpoint(models.Model):
    class Method(models.TextChoices):
        POST = 'POST', 'POST'
        PUT = 'PUT', 'PUT'
        PATCH = 'PATCH', 'PATCH'

    source_application = models.ForeignKey(
        Application,
        on_delete=models.PROTECT,
        related_name='webhook_endpoints',
    )
    name = models.CharField(max_length=160)
    target_url = models.URLField(max_length=1000)
    method = models.CharField(max_length=5, choices=Method.choices, default=Method.POST)
    event_types = models.JSONField(default=list)
    token = models.UUIDField(default=uuid.uuid4, unique=True, editable=False)
    secret_encrypted = models.TextField(blank=True, default='')
    is_enabled = models.BooleanField(default=True)
    collection = models.ForeignKey(
        'data_explorer.DataCollection',
        on_delete=models.SET_NULL,
        null=True,
        blank=True,
        related_name='webhook_endpoints',
    )
    ingestion_strategy = models.CharField(max_length=24, default='EVENT_ONLY', blank=True)
    event_type_path = models.CharField(max_length=255, blank=True)
    event_id_path = models.CharField(max_length=255, blank=True)
    timestamp_path = models.CharField(max_length=255, blank=True)
    payload_record_path = models.CharField(max_length=255, blank=True)
    signature_header = models.CharField(max_length=100, default='X-Integration-Signature')
    timestamp_header = models.CharField(max_length=100, default='X-Integration-Timestamp')
    timestamp_tolerance_seconds = models.PositiveIntegerField(default=300)
    created_at = models.DateTimeField(auto_now_add=True)
    updated_at = models.DateTimeField(auto_now=True)

    class Meta:
        ordering = ('name',)

    @property
    def secret_configured(self):
        return bool(self.secret_encrypted)

    def set_signing_secret(self, secret):
        self.secret_encrypted = encrypt_credential(secret)

    def get_signing_secret(self):
        return decrypt_credential(self.secret_encrypted)

    def __str__(self):
        return self.name


class WebhookDelivery(models.Model):
    class Status(models.TextChoices):
        QUEUED = 'QUEUED', 'Queued'
        SUCCEEDED = 'SUCCEEDED', 'Succeeded'
        FAILED = 'FAILED', 'Failed'
        SIMULATED = 'SIMULATED', 'Simulated'

    class Category(models.TextChoices):
        ACCEPTED = 'ACCEPTED', 'Accepted'
        REJECTED = 'REJECTED', 'Rejected'
        DUPLICATE = 'DUPLICATE', 'Duplicate'
        INGESTION_SUCCEEDED = 'INGESTION_SUCCEEDED', 'Ingestion succeeded'
        INGESTION_FAILED = 'INGESTION_FAILED', 'Ingestion failed'

    endpoint = models.ForeignKey(
        WebhookEndpoint,
        on_delete=models.PROTECT,
        related_name='deliveries',
    )
    event = models.ForeignKey(
        'event_manager.IntegrationEvent',
        on_delete=models.SET_NULL,
        null=True,
        blank=True,
        related_name='webhook_deliveries',
    )
    ingestion_job = models.ForeignKey(
        'data_explorer.IngestionJob',
        on_delete=models.SET_NULL,
        null=True,
        blank=True,
        related_name='webhook_deliveries',
    )
    status = models.CharField(max_length=12, choices=Status.choices, default=Status.QUEUED)
    category = models.CharField(max_length=24, choices=Category.choices, blank=True)
    attempt_count = models.PositiveSmallIntegerField(default=0)
    response_status = models.PositiveSmallIntegerField(null=True, blank=True)
    duration_ms = models.PositiveIntegerField(null=True, blank=True)
    error_message = models.TextField(blank=True)
    created_at = models.DateTimeField(auto_now_add=True)
    completed_at = models.DateTimeField(null=True, blank=True)

    class Meta:
        ordering = ('-created_at',)
        indexes = [
            models.Index(fields=('endpoint', 'created_at'), name='hook_delivery_created_idx'),
            models.Index(fields=('status', 'created_at'), name='hook_deliv_status_created'),
        ]
