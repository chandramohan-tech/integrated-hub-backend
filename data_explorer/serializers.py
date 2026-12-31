import re

from rest_framework import serializers

from integrations.models import ApiOperation

from .models import (
    CentralizedRecord,
    DataCollection,
    IngestionJob,
    IngestionRun,
    SynchronizationSchedule,
)


FIELD_PATH_RE = re.compile(r'^[A-Za-z_][A-Za-z0-9_-]*(?:\.[A-Za-z_][A-Za-z0-9_-]*)*$')
IDENTIFIER_RE = re.compile(r'^[-a-z0-9]+$')


class DataCollectionSerializer(serializers.ModelSerializer):
    class Meta:
        model = DataCollection
        fields = (
            'id', 'name', 'identifier', 'application', 'operation', 'description',
            'response_record_path', 'identity_fields', 'allowed_fields',
            'display_fields', 'field_types', 'searchable_fields',
            'filterable_fields', 'sortable_fields', 'is_active',
            'retention_days', 'last_successful_ingestion_at',
            'created_at', 'updated_at',
        )
        read_only_fields = ('id', 'last_successful_ingestion_at', 'created_at', 'updated_at')

    def validate_identifier(self, value):
        if not IDENTIFIER_RE.match(value):
            raise serializers.ValidationError('Identifier must contain lowercase letters, numbers and hyphens.')
        return value

    def validate(self, attrs):
        application = attrs.get('application', getattr(self.instance, 'application', None))
        operation = attrs.get('operation', getattr(self.instance, 'operation', None))
        if application is None or operation is None:
            raise serializers.ValidationError({'operation': 'Application and operation are required.'})
        if operation.application_id != application.pk:
            raise serializers.ValidationError({'operation': 'The operation must belong to the selected application.'})
        if operation.method != ApiOperation.Method.GET or not operation.is_active:
            raise serializers.ValidationError({'operation': 'Only active GET operations can be used for ingestion.'})
        for key in ('identity_fields', 'allowed_fields', 'display_fields', 'searchable_fields', 'filterable_fields', 'sortable_fields'):
            value = attrs.get(key, getattr(self.instance, key, []))
            if not isinstance(value, list):
                raise serializers.ValidationError({key: 'This setting must be a list.'})
            for field_name in value:
                if not isinstance(field_name, str) or not FIELD_PATH_RE.match(field_name):
                    raise serializers.ValidationError({key: 'Field names must be safe field paths.'})
        identity_fields = attrs.get('identity_fields', getattr(self.instance, 'identity_fields', []))
        allowed_fields = attrs.get('allowed_fields', getattr(self.instance, 'allowed_fields', []))
        if not identity_fields:
            raise serializers.ValidationError({'identity_fields': 'At least one identity field is required.'})
        if not allowed_fields:
            raise serializers.ValidationError({'allowed_fields': 'At least one allowed field is required.'})
        field_types = attrs.get('field_types', getattr(self.instance, 'field_types', {}))
        if not isinstance(field_types, dict):
            raise serializers.ValidationError({'field_types': 'Field types must be a JSON object.'})
        if set(field_types) - set(allowed_fields):
            raise serializers.ValidationError({'field_types': 'Field types may configure only allowed fields.'})
        if any(field_type not in {'string', 'integer', 'number', 'boolean', 'object', 'json'} for field_type in field_types.values()):
            raise serializers.ValidationError({'field_types': 'Unsupported field data type.'})
        response_path = attrs.get('response_record_path', getattr(self.instance, 'response_record_path', ''))
        if response_path and not FIELD_PATH_RE.match(response_path):
            raise serializers.ValidationError({'response_record_path': 'The response record path is invalid.'})
        retention_days = attrs.get('retention_days', getattr(self.instance, 'retention_days', 0))
        if not isinstance(retention_days, int) or retention_days < 0:
            raise serializers.ValidationError({'retention_days': 'Retention days must be zero or a positive integer.'})
        return attrs


class CentralizedRecordSerializer(serializers.ModelSerializer):
    class Meta:
        model = CentralizedRecord
        fields = (
            'id', 'application', 'collection', 'external_identity',
            'source_update_at', 'data', 'content_hash',
            'first_retrieved_at', 'last_retrieved_at',
            'created_at', 'updated_at',
        )
        read_only_fields = fields


class IngestionRunSerializer(serializers.ModelSerializer):
    collection_name = serializers.CharField(source='collection.name', read_only=True)
    application_name = serializers.CharField(source='application.name', read_only=True)

    class Meta:
        model = IngestionRun
        fields = (
            'id', 'run_identifier', 'application', 'application_name',
            'collection', 'collection_name', 'triggered_by',
            'started_at', 'completed_at', 'execution_duration_ms',
            'records_retrieved', 'records_created', 'records_updated',
            'records_unchanged', 'records_rejected', 'status',
            'error_details',
        )
        read_only_fields = fields


class SynchronizationScheduleSerializer(serializers.ModelSerializer):
    application_name = serializers.CharField(source='application.name', read_only=True)
    collection_name = serializers.CharField(source='collection.name', read_only=True)

    class Meta:
        model = SynchronizationSchedule
        fields = (
            'id', 'name', 'application', 'application_name', 'collection',
            'collection_name', 'mode', 'is_enabled', 'interval',
            'custom_interval_seconds', 'last_scheduled_execution',
            'last_execution_at', 'last_successful_execution',
            'next_scheduled_execution', 'consecutive_failure_count',
            'maximum_retry_attempts', 'retry_config', 'created_by',
            'incremental_config', 'last_successful_cursor',
            'created_at', 'updated_at',
        )
        read_only_fields = (
            'id', 'last_scheduled_execution', 'last_execution_at',
            'last_successful_execution', 'next_scheduled_execution',
            'consecutive_failure_count', 'created_by', 'created_at', 'updated_at',
            'last_successful_cursor',
        )

    def validate(self, attrs):
        application = attrs.get('application', getattr(self.instance, 'application', None))
        collection = attrs.get('collection', getattr(self.instance, 'collection', None))
        if application is None or collection is None:
            raise serializers.ValidationError('Application and collection are required.')
        if collection.application_id != application.pk:
            raise serializers.ValidationError({'collection': 'The collection must belong to the selected application.'})
        if not application.is_active or not collection.is_active:
            raise serializers.ValidationError('Inactive applications and collections cannot be scheduled.')
        if not application.provider_definition_id or not application.provider_definition.is_active:
            raise serializers.ValidationError('The associated provider is inactive.')
        if collection.operation.method != ApiOperation.Method.GET or not collection.operation.is_active:
            raise serializers.ValidationError('The collection must use an active GET operation.')
        interval = attrs.get('interval', getattr(self.instance, 'interval', None))
        custom = attrs.get('custom_interval_seconds', getattr(self.instance, 'custom_interval_seconds', None))
        if interval == SynchronizationSchedule.Interval.CUSTOM and (custom is None or custom < 60):
            raise serializers.ValidationError({'custom_interval_seconds': 'Custom intervals must be at least 60 seconds.'})
        if interval != SynchronizationSchedule.Interval.CUSTOM and custom is not None:
            attrs['custom_interval_seconds'] = None
        return attrs

    def create(self, validated_data):
        validated_data['created_by'] = self.context['request'].user
        return super().create(validated_data)


class IngestionJobSerializer(serializers.ModelSerializer):
    application_name = serializers.CharField(source='application.name', read_only=True)
    collection_name = serializers.CharField(source='collection.name', read_only=True)
    schedule_name = serializers.CharField(source='schedule.name', read_only=True, default='')

    class Meta:
        model = IngestionJob
        fields = (
            'id', 'job_identifier', 'application', 'application_name',
            'collection', 'collection_name', 'schedule', 'schedule_name',
            'ingestion_run', 'trigger_source', 'status', 'priority',
            'attempt_count', 'maximum_attempts', 'next_retry_at',
            'queued_at', 'started_at', 'completed_at', 'worker_identifier',
            'lease_expires_at', 'failure_category', 'failure_message',
            'idempotency_identifier', 'created_at', 'updated_at',
            'payload_records',
        )
        read_only_fields = fields
