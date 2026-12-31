from urllib.parse import urlparse
from datetime import timedelta

from django.core.exceptions import ImproperlyConfigured, ValidationError as DjangoValidationError
from django.db.models import Q
from django.utils import timezone
from rest_framework import serializers

from .credentials import _fernet
from .models import (
    ApiOperation,
    Application,
    ProviderDefinition,
    validate_non_secret_configuration,
    validate_operation_request_configuration,
    validate_oauth_configuration,
    validate_pagination_configuration,
    validate_response_configuration,
    validate_relative_endpoint_path,
)


class ProviderDefinitionSerializer(serializers.ModelSerializer):
    class Meta:
        model = ProviderDefinition
        fields = (
            'id',
            'connector_id',
            'display_name',
            'description',
            'capabilities',
            'is_active',
            'created_at',
            'updated_at',
        )
        read_only_fields = ('id', 'created_at', 'updated_at')

    def validate_capabilities(self, value):
        try:
            return validate_non_secret_configuration(value, 'capabilities')
        except DjangoValidationError as error:
            raise serializers.ValidationError(error.message_dict) from error


class ApiOperationSerializer(serializers.ModelSerializer):
    application = serializers.PrimaryKeyRelatedField(queryset=Application.objects.all())

    class Meta:
        model = ApiOperation
        fields = (
            'id',
            'application',
            'operation_key',
            'name',
            'method',
            'endpoint_path',
            'is_active',
            'request_config',
            'response_config',
            'pagination_strategy',
            'pagination_config',
            'created_at',
            'updated_at',
        )
        read_only_fields = ('id', 'created_at', 'updated_at')

    def validate_endpoint_path(self, value):
        try:
            return validate_relative_endpoint_path(value)
        except DjangoValidationError as error:
            raise serializers.ValidationError(error.messages) from error

    def _validate_configuration(self, value, field_name):
        try:
            return validate_non_secret_configuration(value, field_name)
        except DjangoValidationError as error:
            raise serializers.ValidationError(error.message_dict) from error

    def validate_request_config(self, value):
        try:
            return validate_operation_request_configuration(value)
        except DjangoValidationError as error:
            raise serializers.ValidationError(error.message_dict) from error

    def validate_response_config(self, value):
        try:
            return validate_response_configuration(value)
        except DjangoValidationError as error:
            raise serializers.ValidationError(error.message_dict) from error

    def validate_pagination_config(self, value):
        return self._validate_configuration(value, 'pagination_config')

    def validate(self, attrs):
        method = attrs.get('method', self.instance.method if self.instance else None)
        strategy = attrs.get(
            'pagination_strategy',
            self.instance.pagination_strategy if self.instance else ApiOperation.PaginationStrategy.NONE,
        )
        config = attrs.get(
            'pagination_config',
            self.instance.pagination_config if self.instance else {},
        )
        try:
            validate_pagination_configuration(strategy, config)
        except DjangoValidationError as error:
            raise serializers.ValidationError(error.message_dict) from error
        if strategy != ApiOperation.PaginationStrategy.NONE and method != ApiOperation.Method.GET:
            raise serializers.ValidationError({
                'pagination_strategy': 'Pagination is supported only for GET operations.'
            })
        return attrs


class OperationExecutionRequestSerializer(serializers.Serializer):
    dry_run = serializers.BooleanField(required=False, default=False)
    confirm_write = serializers.BooleanField(required=False, default=False)
    input = serializers.JSONField(required=False, default=dict)
    path_params = serializers.DictField(required=False, default=dict)
    query_params = serializers.DictField(required=False, default=dict)

    def validate_input(self, value):
        if not isinstance(value, dict):
            raise serializers.ValidationError('Operation input must be a JSON object.')
        return value


class ApplicationSerializer(serializers.ModelSerializer):
    application_type = serializers.ChoiceField(
        choices=Application.APPLICATION_TYPE_CHOICES,
    )
    provider_definition = serializers.PrimaryKeyRelatedField(
        queryset=ProviderDefinition.objects.all(),
        allow_null=True,
        required=False,
    )
    credential_presence = serializers.SerializerMethodField()
    access_token_expires_at = serializers.DateTimeField(
        required=False,
        allow_null=True,
        write_only=True,
    )
    configuration_state = serializers.SerializerMethodField()
    observed_health = serializers.SerializerMethodField()
    observed_latency_ms = serializers.SerializerMethodField()
    last_operation_success_at = serializers.SerializerMethodField()
    last_operation_failure_at = serializers.SerializerMethodField()
    last_synchronization_attempt_at = serializers.SerializerMethodField()
    last_successful_synchronization_at = serializers.SerializerMethodField()
    metrics_24h = serializers.SerializerMethodField()
    queue_metrics = serializers.SerializerMethodField()

    class Meta:
        model = Application
        fields = [
            'id',
            'name',
            'application_type',
            'provider_definition',
            'base_url',
            'auth_type',
            'auth_config',
            'status',
            'description',
            'request_timeout_ms',
            'api_key_header',
            'api_key_prefix',
            'test_endpoint',
            'test_method',
            'is_active',
            'last_test_at',
            'last_test_result',
            'credential_presence',
            'configuration_state',
            'observed_health',
            'observed_latency_ms',
            'last_operation_success_at',
            'last_operation_failure_at',
            'last_synchronization_attempt_at',
            'last_successful_synchronization_at',
            'metrics_24h',
            'queue_metrics',
            'api_key',
            'client_id',
            'client_secret',
            'access_token',
            'refresh_token',
            'access_token_expires_at',
            'basic_username',
            'basic_password',
            'created_at',
            'updated_at',
        ]
        read_only_fields = ['id', 'credential_presence', 'last_test_at', 'last_test_result', 'created_at', 'updated_at']
        extra_kwargs = {
            credential: {'write_only': True, 'required': False, 'allow_blank': True}
            for credential in Application.CREDENTIAL_FIELDS
        }
        extra_kwargs['name'] = {'required': True, 'max_length': 100}

    def get_credential_presence(self, instance):
        return {
            credential: bool(getattr(instance, credential))
            for credential in Application.CREDENTIAL_FIELDS
        }

    def _effective_status(self, instance):
        if not instance.is_active:
            return 'DISCONNECTED'
        if not instance.base_url or not instance.test_endpoint:
            return 'NOT_CONFIGURED'
        if instance.auth_type == 'API_KEY' and not instance.api_key:
            return 'NOT_CONFIGURED'
        if instance.auth_type == 'BASIC' and (
            not instance.basic_username or not instance.basic_password
        ):
            return 'NOT_CONFIGURED'
        if instance.auth_type == 'BEARER' and not instance.access_token:
            return 'NOT_CONFIGURED'
        if instance.auth_type == 'OAUTH2' and not (
            instance.access_token or instance.refresh_token
        ):
            return 'NOT_CONFIGURED'
        if (
            instance.auth_type == 'OAUTH2'
            and instance.access_token_expires_at
            and instance.access_token_expires_at <= timezone.now()
        ):
            return 'ERROR'
        if instance.status == 'ERROR':
            return 'ERROR'
        if instance.status == 'CONNECTION_FAILED':
            return 'CONNECTION_FAILED'
        if instance.status == 'CONNECTED' and instance.last_test_at:
            return 'CONNECTED'
        return 'PENDING'

    def get_configuration_state(self, instance):
        if not instance.base_url or not instance.test_endpoint:
            return 'NOT_CONFIGURED'
        return 'CONFIGURED'

    def get_observed_health(self, instance):
        if instance.status != 'CONNECTED' or not instance.last_test_at:
            return None
        return 'CONNECTED'

    def get_observed_latency_ms(self, instance):
        from monitoring.models import IntegrationLog

        log = IntegrationLog.objects.filter(
            application=instance,
            event_type='connection.test',
            status=IntegrationLog.Status.SUCCESS,
        ).exclude(duration_ms=None).order_by('-created_at').first()
        return log.duration_ms if log else None

    def get_last_operation_success_at(self, instance):
        from monitoring.models import IntegrationLog

        log = IntegrationLog.objects.filter(
            application=instance,
            event_type__startswith='operation.execute:',
            status=IntegrationLog.Status.SUCCESS,
        ).order_by('-created_at').first()
        return log.created_at if log else None

    def get_last_operation_failure_at(self, instance):
        from monitoring.models import IntegrationLog

        log = IntegrationLog.objects.filter(
            application=instance,
            event_type__startswith='operation.execute:',
            status=IntegrationLog.Status.FAILED,
        ).order_by('-created_at').first()
        return log.created_at if log else None

    def get_last_synchronization_attempt_at(self, instance):
        from event_manager.models import SynchronizationRun
        from django.db.models import Q

        run = SynchronizationRun.objects.filter(
            Q(definition__source_application=instance)
            | Q(definition__destination_application=instance)
        ).order_by('-created_at').first()
        return run.created_at if run else None

    def get_last_successful_synchronization_at(self, instance):
        from event_manager.models import SynchronizationRun

        run = SynchronizationRun.objects.filter(
            Q(definition__source_application=instance)
            | Q(definition__destination_application=instance),
            status=SynchronizationRun.Status.COMPLETED,
        ).order_by('-completed_at').first()
        return run.completed_at if run else None

    def get_metrics_24h(self, instance):
        from event_manager.models import IntegrationEvent

        since = timezone.now() - timedelta(hours=24)
        events = IntegrationEvent.objects.filter(
            Q(source_application=instance) | Q(destination_application=instance),
            created_at__gte=since,
        ).distinct()
        return {
            'events_received': events.filter(definition__isnull=False).count(),
            'processed': events.filter(status=IntegrationEvent.Status.PROCESSED).count(),
            'failed': events.filter(status=IntegrationEvent.Status.FAILED).count(),
        }

    def get_queue_metrics(self, instance):
        from event_manager.models import IntegrationEvent

        events = IntegrationEvent.objects.filter(
            Q(source_application=instance) | Q(destination_application=instance)
        )
        return {
            'pending': events.filter(status=IntegrationEvent.Status.PENDING).count(),
            'retryable': events.filter(
                status=IntegrationEvent.Status.PENDING,
                next_retry_at__isnull=False,
            ).count(),
            'awaiting_delivery_confirmation': events.filter(
                status=IntegrationEvent.Status.PROCESSING
            ).count(),
            'manual_reconciliation': events.filter(
                status=IntegrationEvent.Status.UNCERTAIN
            ).count(),
        }

    def to_representation(self, instance):
        data = super().to_representation(instance)
        data['status'] = self._effective_status(instance)
        data['administrative_active'] = instance.is_active
        data['health_observation'] = {
            'observed_health': data['observed_health'],
            'tested_at': instance.last_test_at,
            'latency_ms': data['observed_latency_ms'],
            'is_stale': not (
                instance.status == 'CONNECTED'
                and instance.last_test_at
                and instance.is_active
            ),
        }
        return data

    def validate_base_url(self, value):
        if value:
            parsed = urlparse(value)
            if parsed.scheme not in ('http', 'https') or not parsed.hostname:
                raise serializers.ValidationError('Use an absolute HTTP or HTTPS base URL.')
            if parsed.username or parsed.password:
                raise serializers.ValidationError('Do not include credentials in the API base URL.')
            try:
                parsed.port
            except ValueError as error:
                raise serializers.ValidationError('The API base URL contains an invalid port.') from error
        return value

    def validate_name(self, value):
        value = value.strip()
        if not value:
            raise serializers.ValidationError('Application name is required.')
        duplicates = Application.objects.filter(name__iexact=value)
        if self.instance is not None:
            duplicates = duplicates.exclude(pk=self.instance.pk)
        if duplicates.exists():
            raise serializers.ValidationError('An application with this name is already registered.')
        return value

    def validate_request_timeout_ms(self, value):
        if not 500 <= value <= 30000:
            raise serializers.ValidationError('Timeout must be between 500 and 30000 milliseconds.')
        return value

    def validate_test_endpoint(self, value):
        if not value:
            return value
        parsed = urlparse(value)
        if parsed.scheme or parsed.netloc or value.startswith('//'):
            raise serializers.ValidationError('The test endpoint must be relative to the API base URL.')
        if '?' in value or '#' in value:
            raise serializers.ValidationError('The test endpoint must not contain a query string or fragment.')
        return value

    def validate_auth_config(self, value):
        try:
            return validate_oauth_configuration(value)
        except DjangoValidationError as error:
            raise serializers.ValidationError(error.message_dict) from error

    def validate(self, attrs):
        if any(attrs.get(field) for field in Application.CREDENTIAL_FIELDS):
            try:
                _fernet()
            except ImproperlyConfigured as error:
                raise serializers.ValidationError({'credentials': str(error)}) from error

        auth_type = attrs.get(
            'auth_type',
            self.instance.auth_type if self.instance is not None else '',
        )
        auth_config = attrs.get(
            'auth_config',
            self.instance.auth_config if self.instance is not None else {},
        )
        try:
            validate_oauth_configuration(auth_config)
        except DjangoValidationError as error:
            raise serializers.ValidationError(error.message_dict) from error
        if auth_type != 'OAUTH2' and auth_config:
            raise serializers.ValidationError({
                'auth_config': 'OAuth configuration is available only for OAuth 2.0 authentication.'
            })
        credentials_submitted = any(field in attrs for field in Application.CREDENTIAL_FIELDS)
        must_validate_auth = (
            self.instance is None
            or 'auth_type' in attrs
            or 'auth_config' in attrs
            or credentials_submitted
        )

        if self.instance is None:
            if not attrs.get('base_url'):
                raise serializers.ValidationError({'base_url': 'API base URL is required.'})

        if must_validate_auth:
            required_credentials = {
                'API_KEY': ('api_key',),
                'BASIC': ('basic_username', 'basic_password'),
                'BEARER': ('access_token',),
                'OAUTH2': ('access_token',),
            }.get(auth_type, ())
            if auth_type == 'OAUTH2' and auth_config:
                required_credentials = ('client_id', 'client_secret')
            missing = [
                field for field in required_credentials
                if not attrs.get(field, getattr(self.instance, field, '') if self.instance else '')
            ]
            if missing:
                raise serializers.ValidationError({
                    'credentials': f'Provide the required credential(s): {", ".join(missing)}.'
                })
        return attrs