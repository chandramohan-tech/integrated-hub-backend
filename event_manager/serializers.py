import re

from django.core.exceptions import ValidationError as DjangoValidationError
from rest_framework import serializers

from integrations.models import (
    ApiOperation,
    Application,
    validate_non_secret_configuration,
)

from .models import EntityMapping, EventDefinition, IntegrationEvent, SynchronizationRun


class EventDefinitionSerializer(serializers.ModelSerializer):
    source = serializers.SlugRelatedField(
        slug_field='name',
        source='source_application',
        queryset=Application.objects.all(),
        required=False,
    )
    destination = serializers.SlugRelatedField(
        slug_field='name',
        source='destination_application',
        queryset=Application.objects.all(),
        required=False,
    )
    source_application_id = serializers.PrimaryKeyRelatedField(
        source='source_application',
        queryset=Application.objects.all(),
        required=False,
    )
    destination_application_id = serializers.PrimaryKeyRelatedField(
        source='destination_application',
        queryset=Application.objects.all(),
        required=False,
    )
    source_operation = serializers.PrimaryKeyRelatedField(
        queryset=ApiOperation.objects.all(),
        required=False,
        allow_null=True,
    )
    destination_operation = serializers.PrimaryKeyRelatedField(
        queryset=ApiOperation.objects.all(),
        required=False,
        allow_null=True,
    )
    entity_mapping = serializers.PrimaryKeyRelatedField(
        queryset=EntityMapping.objects.all(),
        required=False,
        allow_null=True,
    )
    status_label = serializers.CharField(source='get_status_display', read_only=True)
    event_count = serializers.IntegerField(read_only=True)
    last_triggered = serializers.DateTimeField(read_only=True)

    class Meta:
        model = EventDefinition
        validators = ()
        fields = (
            'id',
            'event_type',
            'source',
            'destination',
            'source_application_id',
            'destination_application_id',
            'source_operation',
            'destination_operation',
            'entity_mapping',
            'description',
            'required_fields',
            'synchronization_enabled',
            'synchronization_mode',
            'source_input',
            'source_path_params',
            'source_query_params',
            'source_records_path',
            'source_identity_path',
            'destination_identity_path',
            'destination_path_parameter',
            'status',
            'status_label',
            'event_count',
            'last_triggered',
            'created_at',
            'updated_at',
        )
        read_only_fields = ('id', 'event_count', 'last_triggered', 'created_at', 'updated_at')

    def validate_event_type(self, value):
        value = value.strip()
        if not value:
            raise serializers.ValidationError('Event type is required.')
        return value

    def validate_required_fields(self, value):
        if not isinstance(value, list) or any(not isinstance(item, str) or not item.strip() for item in value):
            raise serializers.ValidationError('Required fields must be a list of non-empty strings.')
        if len(set(value)) != len(value):
            raise serializers.ValidationError('Required fields must be unique.')
        return [item.strip() for item in value]

    def validate(self, attrs):
        source = attrs.get('source_application', getattr(self.instance, 'source_application', None))
        destination = attrs.get('destination_application', getattr(self.instance, 'destination_application', None))
        source_operation = attrs.get('source_operation', getattr(self.instance, 'source_operation', None))
        destination_operation = attrs.get(
            'destination_operation',
            getattr(self.instance, 'destination_operation', None),
        )
        entity_mapping = attrs.get('entity_mapping', getattr(self.instance, 'entity_mapping', None))
        synchronization_enabled = attrs.get(
            'synchronization_enabled',
            getattr(self.instance, 'synchronization_enabled', False),
        )
        source_input = attrs.get('source_input', getattr(self.instance, 'source_input', {}))
        source_path_params = attrs.get('source_path_params', getattr(self.instance, 'source_path_params', {}))
        source_query_params = attrs.get('source_query_params', getattr(self.instance, 'source_query_params', {}))
        errors = {}
        if (
            'source' in self.initial_data
            and 'source_application_id' in self.initial_data
        ):
            errors['source'] = 'Provide either the application name or ID, not both.'
        if (
            'destination' in self.initial_data
            and 'destination_application_id' in self.initial_data
        ):
            errors['destination'] = 'Provide either the application name or ID, not both.'
        if source and destination and source.pk == destination.pk:
            errors['destination'] = 'Source and destination applications must be different.'
        if source_operation and source and source_operation.application_id != source.pk:
            errors['source_operation'] = 'The source operation must belong to the source application.'
        if destination_operation and destination and destination_operation.application_id != destination.pk:
            errors['destination_operation'] = 'The destination operation must belong to the destination application.'
        if (
            entity_mapping
            and source
            and destination
            and (
                entity_mapping.source_application_id != source.pk
                or entity_mapping.destination_application_id != destination.pk
            )
        ):
            errors['entity_mapping'] = 'The entity mapping must match the event source and destination applications.'
        if synchronization_enabled:
            if not source_operation or source_operation.method != ApiOperation.Method.GET:
                errors['source_operation'] = 'Synchronization requires a GET source operation.'
            if not destination_operation:
                errors['destination_operation'] = 'Synchronization requires a destination operation.'
            elif attrs.get(
                'synchronization_mode',
                getattr(self.instance, 'synchronization_mode', 'CREATE_ONLY'),
            ) == 'CREATE_ONLY' and destination_operation.method != ApiOperation.Method.POST:
                errors['destination_operation'] = 'Create-only synchronization requires a POST operation.'
            elif attrs.get(
                'synchronization_mode',
                getattr(self.instance, 'synchronization_mode', 'CREATE_ONLY'),
            ) == 'UPDATE_ONLY' and destination_operation.method not in (
                ApiOperation.Method.PUT,
                ApiOperation.Method.PATCH,
            ):
                errors['destination_operation'] = 'Update-only synchronization requires a PUT or PATCH operation.'
            if not entity_mapping or not entity_mapping.is_active:
                errors['entity_mapping'] = 'Synchronization requires an active mapping.'
            try:
                validate_non_secret_configuration(source_input, 'source_input')
                validate_non_secret_configuration(source_path_params, 'source_path_params')
                validate_non_secret_configuration(source_query_params, 'source_query_params')
            except DjangoValidationError as error:
                errors['source_input'] = str(error)
            if not isinstance(source_input, dict) or not isinstance(source_path_params, dict) or not isinstance(source_query_params, dict):
                errors['source_input'] = 'Synchronization source parameters must be JSON objects.'
            if source_operation and isinstance(source_input, dict) and isinstance(source_path_params, dict) and isinstance(source_query_params, dict):
                from integrations.services.rest_operations import (
                    OperationRequestBuilder,
                    OperationRequestValidationError,
                )

                try:
                    OperationRequestBuilder().build(
                        source_operation,
                        input_data=source_input,
                        path_params=source_path_params,
                        query_params=source_query_params,
                    )
                except OperationRequestValidationError as error:
                    errors['source_operation'] = str(error)
            if (
                attrs.get(
                    'synchronization_mode',
                    getattr(self.instance, 'synchronization_mode', 'CREATE_ONLY'),
                ) == 'UPDATE_ONLY'
                and not attrs.get('destination_identity_path', getattr(self.instance, 'destination_identity_path', ''))
            ):
                errors['destination_identity_path'] = 'Update-only synchronization requires a destination identity path.'
        if source is None:
            errors['source'] = 'A source application is required.'
        if destination is None:
            errors['destination'] = 'A destination application is required.'
        if errors:
            raise serializers.ValidationError(errors)
        return attrs

    def create(self, validated_data):
        instance = EventDefinition(**validated_data)
        try:
            instance.full_clean()
        except DjangoValidationError as error:
            raise serializers.ValidationError(error.message_dict) from error
        instance.save()
        return instance

    def update(self, instance, validated_data):
        for key, value in validated_data.items():
            setattr(instance, key, value)
        try:
            instance.full_clean()
        except DjangoValidationError as error:
            raise serializers.ValidationError(error.message_dict) from error
        instance.save()
        return instance


class EventIngestSerializer(serializers.Serializer):
    source = serializers.SlugRelatedField(slug_field='name', queryset=Application.objects.all())
    event_type = serializers.CharField(max_length=180)
    idempotency_key = serializers.CharField(max_length=180, trim_whitespace=True)
    payload = serializers.JSONField()

    def validate_event_type(self, value):
        if not value.strip():
            raise serializers.ValidationError('Event type is required.')
        return value.strip()

    def validate_idempotency_key(self, value):
        if not value:
            raise serializers.ValidationError('An idempotency key is required.')
        return value

    def validate_payload(self, value):
        if not isinstance(value, dict):
            raise serializers.ValidationError('Event payload must be a JSON object.')
        return value


class IntegrationEventSerializer(serializers.ModelSerializer):
    source = serializers.CharField(source='source_application.name', read_only=True)
    destination = serializers.CharField(source='destination_application.name', read_only=True)
    error = serializers.CharField(source='error_message', read_only=True)
    attempts = serializers.IntegerField(source='retry_count', read_only=True)
    max = serializers.IntegerField(source='max_attempts', read_only=True)
    payload = serializers.SerializerMethodField()

    class Meta:
        model = IntegrationEvent
        fields = (
            'id',
            'event_type',
            'source',
            'destination',
            'idempotency_key',
            'payload',
            'status',
            'attempts',
            'max',
            'delivery_attempts',
            'error',
            'next_retry_at',
            'processing_started_at',
            'created_at',
            'updated_at',
            'processed_at',
        )
        read_only_fields = fields

    def get_payload(self, instance):
        if not self.context.get('can_view_event_payload', False):
            return None
        return instance.payload


class SynchronizationRunSerializer(serializers.ModelSerializer):
    definition_name = serializers.CharField(source='definition.event_type', read_only=True)
    source = serializers.CharField(source='definition.source_application.name', read_only=True)
    destination = serializers.CharField(source='definition.destination_application.name', read_only=True)
    failed_records = serializers.SerializerMethodField()

    class Meta:
        model = SynchronizationRun
        fields = (
            'id',
            'definition',
            'definition_name',
            'source',
            'destination',
            'status',
            'retrieved_records',
            'validated_records',
            'mapped_records',
            'queued_events',
            'confirmed_deliveries',
            'failed_records',
            'skipped_records',
            'pending_deliveries',
            'uncertain_outcomes',
            'error_details',
            'created_at',
            'completed_at',
        )
        read_only_fields = fields

    def get_failed_records(self, instance):
        return instance.source_failed_records + instance.failed_deliveries


class EntityMappingSerializer(serializers.ModelSerializer):
    source = serializers.SlugRelatedField(
        slug_field='name',
        source='source_application',
        queryset=Application.objects.all(),
        required=False,
    )
    destination = serializers.SlugRelatedField(
        slug_field='name',
        source='destination_application',
        queryset=Application.objects.all(),
        required=False,
    )
    source_application_id = serializers.PrimaryKeyRelatedField(
        source='source_application',
        queryset=Application.objects.all(),
        required=False,
    )
    destination_application_id = serializers.PrimaryKeyRelatedField(
        source='destination_application',
        queryset=Application.objects.all(),
        required=False,
    )
    source_operation = serializers.PrimaryKeyRelatedField(
        queryset=ApiOperation.objects.all(),
        required=False,
        allow_null=True,
    )
    destination_operation = serializers.PrimaryKeyRelatedField(
        queryset=ApiOperation.objects.all(),
        required=False,
        allow_null=True,
    )

    class Meta:
        model = EntityMapping
        validators = ()
        fields = (
            'id',
            'name',
            'source',
            'destination',
            'source_application_id',
            'destination_application_id',
            'source_operation',
            'destination_operation',
            'field_mappings',
            'is_active',
            'created_at',
            'updated_at',
        )
        read_only_fields = ('id', 'created_at', 'updated_at')

    def validate_field_mappings(self, value):
        if not isinstance(value, list):
            raise serializers.ValidationError('Field mappings must be a list.')
        seen_sources = set()
        seen_destinations = set()
        allowed_transforms = {
            'None', 'Trim', 'Lowercase', 'Uppercase', 'Number', 'ISO Date',
            'Boolean', 'Integer', 'Decimal', 'Date', 'DateTime',
        }
        destination_paths = []
        for item in value:
            if not isinstance(item, dict):
                raise serializers.ValidationError('Each mapping must be an object.')
            if set(item) - {
                'src', 'source_field', 'dst', 'destination_field', 'transform',
                'required', 'default', 'null_policy',
            }:
                raise serializers.ValidationError('A field mapping contains unsupported configuration.')
            source_field = item.get('src') or item.get('source_field')
            destination_field = item.get('dst') or item.get('destination_field')
            transform = item.get('transform', 'None')
            if not isinstance(source_field, str) or not source_field.strip():
                raise serializers.ValidationError('Each mapping needs a source field name.')
            if not isinstance(destination_field, str) or not destination_field.strip():
                raise serializers.ValidationError('Each mapping needs a destination field name.')
            if any(
                not part or not re.fullmatch(r'[A-Za-z_][A-Za-z0-9_-]*', part)
                for part in source_field.split('.')
            ) or any(
                not part or not re.fullmatch(r'[A-Za-z_][A-Za-z0-9_-]*', part)
                for part in destination_field.split('.')
            ):
                raise serializers.ValidationError('Field paths must contain valid dot-separated names.')
            if not isinstance(transform, str) or transform not in allowed_transforms:
                raise serializers.ValidationError(f'Unsupported mapping transform: {transform}.')
            required = item.get('required', False)
            if not isinstance(required, bool):
                raise serializers.ValidationError('The required mapping flag must be a boolean.')
            null_policy = item.get('null_policy', 'pass')
            if null_policy not in ('pass', 'skip', 'default', 'error'):
                raise serializers.ValidationError('Choose a supported null policy.')
            if null_policy == 'default' and 'default' not in item:
                raise serializers.ValidationError('A default value is required for the default null policy.')
            try:
                validate_non_secret_configuration(item, 'field_mappings')
            except DjangoValidationError as error:
                raise serializers.ValidationError(str(error)) from error
            if source_field in seen_sources or destination_field in seen_destinations:
                raise serializers.ValidationError('Source and destination fields may appear only once per mapping set.')
            seen_sources.add(source_field)
            seen_destinations.add(destination_field)
            destination_paths.append(destination_field)
        for index, path in enumerate(destination_paths):
            if any(
                other != path and (other.startswith(path + '.') or path.startswith(other + '.'))
                for other in destination_paths[index + 1:]
            ):
                raise serializers.ValidationError('Destination field paths cannot conflict with nested paths.')
        return value

    def validate(self, attrs):
        source = attrs.get('source_application', getattr(self.instance, 'source_application', None))
        destination = attrs.get('destination_application', getattr(self.instance, 'destination_application', None))
        source_operation = attrs.get('source_operation', getattr(self.instance, 'source_operation', None))
        destination_operation = attrs.get('destination_operation', getattr(self.instance, 'destination_operation', None))
        if (
            'source' in self.initial_data
            and 'source_application_id' in self.initial_data
        ):
            raise serializers.ValidationError({'source': 'Provide either the application name or ID, not both.'})
        if (
            'destination' in self.initial_data
            and 'destination_application_id' in self.initial_data
        ):
            raise serializers.ValidationError({'destination': 'Provide either the application name or ID, not both.'})
        errors = {}
        if source and destination and source.pk == destination.pk:
            errors['destination'] = 'Source and destination applications must be different.'
        if source is None:
            errors['source'] = 'A source application is required.'
        if destination is None:
            errors['destination'] = 'A destination application is required.'
        if source_operation and source and source_operation.application_id != source.pk:
            errors['source_operation'] = 'The source operation must belong to the source application.'
        if destination_operation and destination and destination_operation.application_id != destination.pk:
            errors['destination_operation'] = 'The destination operation must belong to the destination application.'
        if errors:
            raise serializers.ValidationError(errors)
        return attrs

    def create(self, validated_data):
        instance = EntityMapping(**validated_data)
        try:
            instance.full_clean()
        except DjangoValidationError as error:
            raise serializers.ValidationError(error.message_dict) from error
        instance.save()
        return instance

    def update(self, instance, validated_data):
        for key, value in validated_data.items():
            setattr(instance, key, value)
        try:
            instance.full_clean()
        except DjangoValidationError as error:
            raise serializers.ValidationError(error.message_dict) from error
        instance.save()
        return instance
