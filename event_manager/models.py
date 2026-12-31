import uuid
import re

from django.db import models
from django.core.exceptions import ValidationError

from integrations.models import ApiOperation, Application


class EventDefinition(models.Model):
    class Status(models.TextChoices):
        ACTIVE = 'ACTIVE', 'Active'
        PAUSED = 'PAUSED', 'Paused'

    source_application = models.ForeignKey(
        Application,
        on_delete=models.PROTECT,
        related_name='outgoing_event_definitions',
    )
    destination_application = models.ForeignKey(
        Application,
        on_delete=models.PROTECT,
        related_name='incoming_event_definitions',
    )
    source_operation = models.ForeignKey(
        ApiOperation,
        on_delete=models.PROTECT,
        null=True,
        blank=True,
        related_name='source_event_definitions',
    )
    destination_operation = models.ForeignKey(
        ApiOperation,
        on_delete=models.PROTECT,
        null=True,
        blank=True,
        related_name='destination_event_definitions',
    )
    entity_mapping = models.ForeignKey(
        'EntityMapping',
        on_delete=models.PROTECT,
        null=True,
        blank=True,
        related_name='event_definitions',
    )
    event_type = models.CharField(max_length=180)
    description = models.TextField(blank=True)
    required_fields = models.JSONField(default=list, blank=True)
    synchronization_enabled = models.BooleanField(default=False)
    synchronization_mode = models.CharField(
        max_length=16,
        choices=(
            ('CREATE_ONLY', 'Create only'),
            ('UPDATE_ONLY', 'Update only'),
        ),
        default='CREATE_ONLY',
    )
    source_input = models.JSONField(default=dict, blank=True)
    source_path_params = models.JSONField(default=dict, blank=True)
    source_query_params = models.JSONField(default=dict, blank=True)
    source_records_path = models.CharField(max_length=500, blank=True)
    source_identity_path = models.CharField(max_length=500, blank=True)
    destination_identity_path = models.CharField(max_length=500, blank=True)
    destination_path_parameter = models.CharField(max_length=100, blank=True)
    status = models.CharField(
        max_length=10,
        choices=Status.choices,
        default=Status.ACTIVE,
    )
    created_at = models.DateTimeField(auto_now_add=True)
    updated_at = models.DateTimeField(auto_now=True)

    class Meta:
        ordering = ('event_type',)
        constraints = [
            models.UniqueConstraint(
                fields=('source_application', 'event_type'),
                name='unique_event_route_type',
            ),
        ]

    def clean(self):
        super().clean()
        errors = {}
        if (
            self.source_operation_id
            and self.source_application_id
            and self.source_operation.application_id != self.source_application_id
        ):
            errors['source_operation'] = 'The source operation must belong to the source application.'
        if (
            self.destination_operation_id
            and self.destination_application_id
            and self.destination_operation.application_id != self.destination_application_id
        ):
            errors['destination_operation'] = 'The destination operation must belong to the destination application.'
        if self.entity_mapping_id and self.source_application_id and self.destination_application_id:
            mapping = self.entity_mapping
            if (
                mapping.source_application_id != self.source_application_id
                or mapping.destination_application_id != self.destination_application_id
            ):
                errors['entity_mapping'] = 'The entity mapping must match the event source and destination applications.'
        if self.synchronization_enabled:
            if (
                not self.source_operation_id
                or self.source_operation.method != ApiOperation.Method.GET
                or not self.source_operation.is_active
            ):
                errors['source_operation'] = 'Synchronization requires an active GET source operation.'
            if not self.destination_operation_id:
                errors['destination_operation'] = 'Synchronization requires a destination operation.'
            elif not self.destination_operation.is_active:
                errors['destination_operation'] = 'Synchronization requires an active destination operation.'
            elif self.synchronization_mode == 'CREATE_ONLY' and self.destination_operation.method != ApiOperation.Method.POST:
                errors['destination_operation'] = 'Create-only synchronization requires a POST destination operation.'
            elif self.synchronization_mode == 'UPDATE_ONLY' and self.destination_operation.method not in (
                ApiOperation.Method.PUT,
                ApiOperation.Method.PATCH,
            ):
                errors['destination_operation'] = 'Update-only synchronization requires a PUT or PATCH destination operation.'
            if not self.entity_mapping_id or not self.entity_mapping.is_active:
                errors['entity_mapping'] = 'Synchronization requires an active entity mapping.'
            if not self.source_identity_path or not self._valid_field_path(self.source_identity_path):
                errors['source_identity_path'] = 'A valid source identity path is required.'
            if self.synchronization_mode == 'UPDATE_ONLY':
                if not self.destination_identity_path or not self._valid_field_path(self.destination_identity_path):
                    errors['destination_identity_path'] = 'Update-only synchronization requires a destination identity path.'
                if not self.destination_path_parameter or not re.fullmatch(
                    r'[A-Za-z_][A-Za-z0-9_]*',
                    self.destination_path_parameter,
                ):
                    errors['destination_path_parameter'] = 'Update-only synchronization requires a valid destination path parameter.'
                elif self.destination_operation_id:
                    path_parameters = re.findall(r'\{([A-Za-z_][A-Za-z0-9_]*)\}', self.destination_operation.endpoint_path)
                    if self.destination_path_parameter not in path_parameters:
                        errors['destination_path_parameter'] = 'The destination path parameter must exist on the destination operation.'
            if self.source_records_path and not self._valid_field_path(self.source_records_path):
                errors['source_records_path'] = 'The source records path is invalid.'
            if (
                not isinstance(self.source_input, dict)
                or not isinstance(self.source_path_params, dict)
                or not isinstance(self.source_query_params, dict)
            ):
                errors['source_input'] = 'Synchronization source parameters must be JSON objects.'
        if self.entity_mapping_id and self.entity_mapping:
            mapping = self.entity_mapping
            if mapping.source_operation_id and mapping.source_operation_id != self.source_operation_id:
                errors['entity_mapping'] = 'The mapping source operation does not match this route.'
            if mapping.destination_operation_id and mapping.destination_operation_id != self.destination_operation_id:
                errors['entity_mapping'] = 'The mapping destination operation does not match this route.'
        if errors:
            raise ValidationError(errors)

    @staticmethod
    def _valid_field_path(value):
        return (
            isinstance(value, str)
            and len(value) <= 500
            and all(re.fullmatch(r'[A-Za-z_][A-Za-z0-9_-]*', part) for part in value.split('.'))
        )

    def __str__(self):
        return f'{self.event_type}: {self.source_application} -> {self.destination_application}'


class IntegrationEvent(models.Model):
    class Status(models.TextChoices):
        PENDING = 'PENDING', 'Pending'
        PROCESSING = 'PROCESSING', 'Processing'
        PROCESSED = 'PROCESSED', 'Processed'
        FAILED = 'FAILED', 'Failed'
        UNCERTAIN = 'UNCERTAIN', 'Outcome uncertain'

    definition = models.ForeignKey(
        EventDefinition,
        on_delete=models.SET_NULL,
        null=True,
        blank=True,
        related_name='events',
    )
    source_application = models.ForeignKey(
        Application,
        on_delete=models.PROTECT,
        related_name='source_events',
    )
    destination_application = models.ForeignKey(
        Application,
        on_delete=models.PROTECT,
        related_name='destination_events',
    )
    event_type = models.CharField(max_length=180)
    idempotency_key = models.CharField(max_length=180)
    payload = models.JSONField()
    configuration_snapshot = models.JSONField(null=True, blank=True)
    destination_path_params = models.JSONField(default=dict, blank=True)
    synchronization_run = models.ForeignKey(
        'SynchronizationRun',
        on_delete=models.SET_NULL,
        null=True,
        blank=True,
        related_name='events',
    )
    status = models.CharField(
        max_length=12,
        choices=Status.choices,
        default=Status.PENDING,
    )
    retry_count = models.PositiveSmallIntegerField(default=0)
    max_attempts = models.PositiveSmallIntegerField(default=5)
    delivery_attempts = models.PositiveSmallIntegerField(default=0)
    next_retry_at = models.DateTimeField(null=True, blank=True)
    processing_started_at = models.DateTimeField(null=True, blank=True)
    processing_token = models.UUIDField(null=True, blank=True)
    error_message = models.TextField(blank=True)
    created_at = models.DateTimeField(auto_now_add=True)
    updated_at = models.DateTimeField(auto_now=True)
    processed_at = models.DateTimeField(null=True, blank=True)

    class Meta:
        ordering = ('-created_at',)
        constraints = [
            models.UniqueConstraint(
                fields=('source_application', 'idempotency_key'),
                name='unique_source_event_idempotency',
            ),
        ]
        indexes = [
            models.Index(fields=('status', 'created_at'), name='event_status_created_idx'),
            models.Index(
                fields=('status', 'next_retry_at', 'created_at'),
                name='event_status_retry_created_idx',
            ),
            models.Index(fields=('source_application', 'created_at'), name='event_source_created_idx'),
        ]

    def __str__(self):
        return f'{self.event_type} ({self.status})'


class EntityMapping(models.Model):
    source_application = models.ForeignKey(
        Application,
        on_delete=models.PROTECT,
        related_name='source_mappings',
    )
    destination_application = models.ForeignKey(
        Application,
        on_delete=models.PROTECT,
        related_name='destination_mappings',
    )
    source_operation = models.ForeignKey(
        ApiOperation,
        on_delete=models.PROTECT,
        null=True,
        blank=True,
        related_name='source_entity_mappings',
    )
    destination_operation = models.ForeignKey(
        ApiOperation,
        on_delete=models.PROTECT,
        null=True,
        blank=True,
        related_name='destination_entity_mappings',
    )
    name = models.CharField(max_length=160)
    field_mappings = models.JSONField(default=list)
    is_active = models.BooleanField(default=True)
    created_at = models.DateTimeField(auto_now_add=True)
    updated_at = models.DateTimeField(auto_now=True)

    class Meta:
        ordering = ('name',)
        constraints = [
            models.UniqueConstraint(
                fields=('source_application', 'destination_application', 'name'),
                name='unique_entity_mapping_name',
            ),
        ]

    def clean(self):
        super().clean()
        errors = {}
        if self.source_operation_id and self.source_application_id:
            if self.source_operation.application_id != self.source_application_id:
                errors['source_operation'] = 'The source operation must belong to the source application.'
        if self.destination_operation_id and self.destination_application_id:
            if self.destination_operation.application_id != self.destination_application_id:
                errors['destination_operation'] = 'The destination operation must belong to the destination application.'
        if errors:
            raise ValidationError(errors)

    def __str__(self):
        return self.name


class SynchronizationRun(models.Model):
    class Status(models.TextChoices):
        QUEUED = 'QUEUED', 'Queued'
        RUNNING = 'RUNNING', 'Running'
        COMPLETED = 'COMPLETED', 'Completed'
        PARTIALLY_COMPLETED = 'PARTIALLY_COMPLETED', 'Partially completed'
        PENDING_DELIVERY = 'PENDING_DELIVERY', 'Pending delivery'
        PENDING_RECONCILIATION = 'PENDING_RECONCILIATION', 'Pending reconciliation'
        FAILED = 'FAILED', 'Failed'
        BLOCKED = 'BLOCKED', 'Blocked'

    definition = models.ForeignKey(
        EventDefinition,
        on_delete=models.PROTECT,
        related_name='synchronization_runs',
    )
    status = models.CharField(max_length=24, choices=Status.choices, default=Status.QUEUED)
    configuration_snapshot = models.JSONField()
    active_slot = models.PositiveSmallIntegerField(null=True, blank=True)
    source_outcome_uncertain = models.BooleanField(default=False)
    retrieved_records = models.PositiveIntegerField(default=0)
    validated_records = models.PositiveIntegerField(default=0)
    mapped_records = models.PositiveIntegerField(default=0)
    queued_events = models.PositiveIntegerField(default=0)
    source_failed_records = models.PositiveIntegerField(default=0)
    skipped_records = models.PositiveIntegerField(default=0)
    confirmed_deliveries = models.PositiveIntegerField(default=0)
    failed_deliveries = models.PositiveIntegerField(default=0)
    pending_deliveries = models.PositiveIntegerField(default=0)
    uncertain_outcomes = models.PositiveIntegerField(default=0)
    error_details = models.JSONField(default=list, blank=True)
    processing_token = models.UUIDField(null=True, blank=True)
    processing_started_at = models.DateTimeField(null=True, blank=True)
    created_at = models.DateTimeField(auto_now_add=True)
    updated_at = models.DateTimeField(auto_now=True)
    completed_at = models.DateTimeField(null=True, blank=True)

    class Meta:
        ordering = ('-created_at', '-pk')
        constraints = [
            models.UniqueConstraint(
                fields=('definition', 'active_slot'),
                name='one_active_sync_per_route',
            ),
        ]
        indexes = [
            models.Index(fields=('status', 'created_at'), name='sync_run_status_created_idx'),
            models.Index(fields=('definition', 'created_at'), name='sync_run_route_created_idx'),
        ]

    def __str__(self):
        return f'{self.definition.event_type} synchronization ({self.status})'
