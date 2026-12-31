
import hashlib

from django.db import DatabaseError, transaction
from django.db.models import Q
from django.db.models.deletion import ProtectedError
from django.shortcuts import get_object_or_404
from django.urls import reverse
from rest_framework import generics, viewsets
from rest_framework.decorators import action, api_view, permission_classes
from rest_framework.exceptions import ValidationError
from rest_framework.permissions import AllowAny, BasePermission
from rest_framework.response import Response
from rest_framework.throttling import ScopedRateThrottle
from rest_framework.views import APIView

from authentication.audit import audit_instance, record_admin_audit
from authentication.permissions import (
    ApplicationConfigurationPermission,
    ApplicationRegistrationPermission,
    has_application_permission,
)
from django.utils.decorators import method_decorator
from django.views.decorators.csrf import csrf_protect
from django.utils import timezone
from event_manager.models import (
    EntityMapping,
    EventDefinition,
    IntegrationEvent,
    SynchronizationRun,
)
from monitoring.models import IntegrationLog
from webhooks.models import WebhookDelivery, WebhookEndpoint
from .models import (
    ApiOperation,
    Application,
    DeletedApplication,
    OAuthAuthorizationState,
    ProviderDefinition,
)
from .services.oauth import (
    OAuthAuthorizationError,
    begin_oauth_authorization,
    complete_oauth_authorization,
)
from .serializers import (
    ApiOperationSerializer,
    ApplicationSerializer,
    OperationExecutionRequestSerializer,
    ProviderDefinitionSerializer,
)
from .services.connection_test import ConnectionTestService
from .services.rest_operations import (
    OperationExecutionService,
    OperationNotExecutable,
    OperationRequestValidationError,
    OperationWriteConfirmationRequired,
)
from event_manager.adapters import DestinationNotConfigured, destination_adapter_registry


class PublicReadAdminWriteMixin:
    def get_permissions(self):
        return [ApplicationConfigurationPermission()]


class AuditedConfigurationViewSet(viewsets.ModelViewSet):
    permission_classes = (ApplicationConfigurationPermission,)

    def perform_create(self, serializer):
        with transaction.atomic():
            instance = serializer.save()
            audit_instance(
                actor=self.request.user,
                action=f'{instance._meta.model_name}.created',
                instance=instance,
                metadata={'changed_fields': sorted(serializer.validated_data)},
            )

    def perform_update(self, serializer):
        with transaction.atomic():
            instance = serializer.save()
            audit_instance(
                actor=self.request.user,
                action=f'{instance._meta.model_name}.updated',
                instance=instance,
                metadata={'changed_fields': sorted(serializer.validated_data)},
            )

    def destroy(self, request, *args, **kwargs):
        instance = self.get_object()
        try:
            with transaction.atomic():
                instance = self.get_queryset().select_for_update().get(pk=instance.pk)
                instance_id = instance.pk
                object_type = instance._meta.label_lower
                instance.delete()
                record_admin_audit(
                    actor=request.user,
                    action=f'{instance._meta.model_name}.deleted',
                    object_type=object_type,
                    object_id=instance_id,
                    metadata={'changed_fields': ['deleted']},
                )
        except ProtectedError:
            return Response(
                {'detail': 'Cannot delete configuration referenced by an application or event definition.'},
                status=409,
            )
        return Response(status=204)


class ProviderDefinitionViewSet(AuditedConfigurationViewSet):
    queryset = ProviderDefinition.objects.all()
    serializer_class = ProviderDefinitionSerializer


class ApiOperationViewSet(AuditedConfigurationViewSet):
    queryset = ApiOperation.objects.select_related('application', 'application__provider_definition')
    serializer_class = ApiOperationSerializer
    throttle_classes = (ScopedRateThrottle,)
    throttle_scope = 'operation_execution'

    def get_throttles(self):
        if getattr(self, 'action', None) == 'execute':
            return super().get_throttles()
        return []

    @action(detail=True, methods=('post',), url_path='execute')
    def execute(self, request, *args, **kwargs):
        operation = self.get_object()
        serializer = OperationExecutionRequestSerializer(data=request.data)
        serializer.is_valid(raise_exception=True)
        try:
            result = OperationExecutionService().execute(
                operation,
                input_data=serializer.validated_data['input'],
                path_params=serializer.validated_data['path_params'],
                query_params=serializer.validated_data['query_params'],
                dry_run=serializer.validated_data['dry_run'],
                confirm_write=serializer.validated_data['confirm_write'],
            )
        except OperationRequestValidationError as error:
            raise ValidationError({'request': str(error)}) from error
        except OperationWriteConfirmationRequired as error:
            return Response({'detail': str(error)}, status=400)
        except (OperationNotExecutable, DestinationNotConfigured) as error:
            return Response({'detail': str(error)}, status=409)

        if result.execution_status == 'FAILED':
            log_status = IntegrationLog.Status.FAILED
        elif result.execution_status in {'PREVIEW', 'ACCEPTED', 'BLOCKED'}:
            log_status = IntegrationLog.Status.WARNING
        else:
            log_status = IntegrationLog.Status.SUCCESS
        event_prefix = 'operation.preview' if result.preview else 'operation.execute'
        category = result.error_category or result.execution_status.lower()
        IntegrationLog.objects.create(
            application=operation.application,
            event_type=f'{event_prefix}:{operation.operation_key}',
            destination=operation.application.name,
            status=log_status,
            message=f'Operation {result.execution_status.lower()}; category={category}.',
            http_status=result.http_status_code,
            duration_ms=result.execution_duration_ms,
        )
        return Response(
            result.as_dict(
                include_response_data=has_application_permission(request.user, 'users.manage'),
            ),
        )


class IntegrationRuntimeCapabilitiesView(APIView):
    permission_classes = (ApplicationConfigurationPermission,)

    def get(self, request):
        from django.conf import settings

        return Response({
            'external_api_execution_enabled': settings.EXTERNAL_APPLICATION_APIS_ENABLED,
            'event_delivery_enabled': bool(
                settings.EVENT_DELIVERY_ENABLED
                and settings.EXTERNAL_APPLICATION_APIS_ENABLED
            ),
            'synchronization_enabled': bool(
                settings.SYNCHRONIZATION_ENABLED
                and settings.EXTERNAL_APPLICATION_APIS_ENABLED
            ),
        })


class OperationConnectorCatalogView(APIView):
    permission_classes = (ApplicationConfigurationPermission,)

    def get(self, request):
        return Response({
            'connector_ids': sorted(
                destination_adapter_registry.verified_operation_connector_ids()
            ),
        })


# Integration Hub Status API
@api_view(['GET'])
@permission_classes([AllowAny])
def integration_status(request):
    applications = [
        {
            'id': application.pk,
            'name': application.get_name_display(),
            'status': 'UNKNOWN',
            'verified': False,
        }
        for application in Application.objects.order_by('pk')
    ]
    return Response({
        "success": True,
        "project": "Aminoid Integration Hub",
        "message": "Backend API is working. Application connection status is unverified.",
        "connected_applications": [],
        "applications": applications,
    })


# List all applications and create new applications
class ApplicationListCreateView(PublicReadAdminWriteMixin, generics.ListCreateAPIView):
    queryset = Application.objects.all()
    serializer_class = ApplicationSerializer

    def get_permissions(self):
        return [ApplicationRegistrationPermission()]

    def perform_create(self, serializer):
        with transaction.atomic():
            application = serializer.save()
            audit_instance(
                actor=self.request.user,
                action='application.created',
                instance=application,
                metadata={'changed_fields': sorted(serializer.validated_data)},
            )


def application_deletion_impact(application):
    routes = EventDefinition.objects.filter(
        Q(source_application=application) | Q(destination_application=application)
    )
    mappings = EntityMapping.objects.filter(
        Q(source_application=application) | Q(destination_application=application)
    )
    events = IntegrationEvent.objects.filter(
        Q(source_application=application) | Q(destination_application=application)
    )
    synchronizations = SynchronizationRun.objects.filter(definition__in=routes)
    endpoints = WebhookEndpoint.objects.filter(source_application=application)
    webhook_deliveries = WebhookDelivery.objects.filter(endpoint__in=endpoints)
    from data_explorer.models import DataCollection, CentralizedRecord, IngestionRun as DataIngestionRun, IngestionJob, SynchronizationSchedule
    data_collections = DataCollection.objects.filter(application=application)
    centralized_records = CentralizedRecord.objects.filter(application=application)
    data_ingestion_runs = DataIngestionRun.objects.filter(application=application)
    synchronization_schedules = SynchronizationSchedule.objects.filter(application=application)
    ingestion_jobs = IngestionJob.objects.filter(application=application)
    active_data_ingestions = data_ingestion_runs.filter(
        status__in=(DataIngestionRun.Status.PENDING, DataIngestionRun.Status.RUNNING),
    ).count()
    active_ingestion_jobs = ingestion_jobs.filter(status=IngestionJob.Status.RUNNING).count()
    pending_ingestion_jobs = ingestion_jobs.filter(status=IngestionJob.Status.PENDING).count()
    pending_retries = ingestion_jobs.filter(status=IngestionJob.Status.RETRY_SCHEDULED).count()

    active_event_statuses = (
        IntegrationEvent.Status.PENDING,
        IntegrationEvent.Status.PROCESSING,
        IntegrationEvent.Status.UNCERTAIN,
    )
    active_sync_statuses = (
        SynchronizationRun.Status.QUEUED,
        SynchronizationRun.Status.RUNNING,
        SynchronizationRun.Status.PENDING_DELIVERY,
        SynchronizationRun.Status.PENDING_RECONCILIATION,
    )
    active_events = events.filter(status__in=active_event_statuses).count()
    active_sync_runs = synchronizations.filter(status__in=active_sync_statuses).count()
    blocking_dependencies = []
    if active_events:
        blocking_dependencies.append({'label': 'Active or uncertain integration events', 'count': active_events})
    if active_sync_runs:
        blocking_dependencies.append({'label': 'Active synchronization jobs', 'count': active_sync_runs})
    if active_data_ingestions:
        blocking_dependencies.append({'label': 'Active data ingestion runs', 'count': active_data_ingestions})
    if active_ingestion_jobs:
        blocking_dependencies.append({'label': 'Running ingestion jobs with uncertain execution state', 'count': active_ingestion_jobs})

    impacted = {
        'application_configuration': 1,
        'api_credentials': sum(
            bool(getattr(application, field_name))
            for field_name in Application.CREDENTIAL_FIELDS
        ),
        'oauth_authorization_sessions': OAuthAuthorizationState.objects.filter(application=application).count(),
        'api_operations': ApiOperation.objects.filter(application=application).count(),
        'entity_mappings': mappings.count(),
        'webhook_endpoints': endpoints.count(),
        'webhook_deliveries': webhook_deliveries.count(),
        'event_routes': routes.count(),
        'integration_events': events.count(),
        'synchronization_runs': synchronizations.count(),
        'data_collections': data_collections.count(),
        'centralized_data_records': centralized_records.count(),
        'data_ingestion_runs': data_ingestion_runs.count(),
        'synchronization_schedules': synchronization_schedules.count(),
        'ingestion_jobs': ingestion_jobs.count(),
        'active_ingestion_jobs': active_ingestion_jobs,
        'pending_ingestion_jobs': pending_ingestion_jobs,
        'pending_retries': pending_retries,
        'webhook_ingestion_associations': WebhookEndpoint.objects.filter(collection__application=application).count(),
        'cancellation_policy': 'Pending and retry-scheduled jobs are cancelled transactionally; running jobs block deletion.',
        'integration_logs_preserved': IntegrationLog.objects.filter(application=application).count(),
        'shared_provider_definitions_preserved': 1 if application.provider_definition_id else 0,
    }
    return {
        'application': {
            'id': application.pk,
            'name': application.name,
        },
        'impacted_records': impacted,
        'blocking_dependencies': blocking_dependencies,
        'deletion_allowed': not blocking_dependencies,
    }


class ApplicationDeletionImpactView(APIView):
    permission_classes = (ApplicationConfigurationPermission,)

    def get(self, request, pk):
        application = get_object_or_404(Application, pk=pk)
        return Response(application_deletion_impact(application))


# Retrieve, update and delete an application
class ApplicationDetailView(PublicReadAdminWriteMixin, generics.RetrieveUpdateDestroyAPIView):
    queryset = Application.objects.all()
    serializer_class = ApplicationSerializer

    def perform_update(self, serializer):
        with transaction.atomic():
            application = serializer.save()
            configuration_fields = {
                'base_url', 'auth_type', 'api_key', 'client_id', 'client_secret',
                'access_token', 'refresh_token', 'basic_username', 'basic_password',
                'auth_config', 'api_key_header', 'api_key_prefix', 'test_endpoint', 'test_method',
                'request_timeout_ms', 'is_active',
            }
            if configuration_fields.intersection(serializer.validated_data):
                application.status = 'PENDING'
                application.last_test_at = None
                application.last_test_result = ''
                application.save(update_fields=['status', 'last_test_at', 'last_test_result', 'updated_at'])
            audit_instance(
                actor=self.request.user,
                action='application.updated',
                instance=application,
                metadata={'changed_fields': sorted(serializer.validated_data)},
            )

    def destroy(self, request, *args, **kwargs):
        application = self.get_object()
        confirmation_name = request.data.get('confirmation_name') if isinstance(request.data, dict) else None
        if not isinstance(confirmation_name, str) or confirmation_name.strip() != application.name:
            return Response(
                {
                    'detail': 'Type the exact application name to confirm permanent deletion.',
                    'field': 'confirmation_name',
                },
                status=400,
            )
        try:
            with transaction.atomic():
                application = Application.objects.select_for_update().get(pk=application.pk)
                impact = application_deletion_impact(application)
                blocking_dependencies = impact['blocking_dependencies']
                if blocking_dependencies:
                    dependency_summary = ', '.join(
                        f"{dependency['label']} ({dependency['count']})"
                        for dependency in blocking_dependencies
                    )
                    return Response(
                        {
                            'detail': (
                                'Cannot delete this application because it is referenced by: '
                                f'{dependency_summary}. Resolve these active dependencies first.'
                            ),
                            'blocking_dependencies': blocking_dependencies,
                        },
                        status=409,
                    )
                application_id = application.pk
                application_name = application.name

                routes = EventDefinition.objects.filter(
                    Q(source_application=application) | Q(destination_application=application)
                )
                mappings = EntityMapping.objects.filter(
                    Q(source_application=application) | Q(destination_application=application)
                )
                events = IntegrationEvent.objects.filter(
                    Q(source_application=application) | Q(destination_application=application)
                )
                endpoints = WebhookEndpoint.objects.filter(source_application=application)

                from data_explorer.models import DataCollection
                from data_explorer.models import IngestionJob
                IngestionJob.objects.filter(
                    application=application,
                    status__in=(IngestionJob.Status.PENDING, IngestionJob.Status.RETRY_SCHEDULED),
                ).update(status=IngestionJob.Status.CANCELLED, completed_at=timezone.now())
                DataCollection.objects.filter(application=application).delete()

                WebhookDelivery.objects.filter(endpoint__in=endpoints).delete()
                endpoints.delete()
                events.delete()
                SynchronizationRun.objects.filter(definition__in=routes).delete()
                routes.delete()
                mappings.delete()
                OAuthAuthorizationState.objects.filter(application=application).delete()
                ApiOperation.objects.filter(application=application).delete()
                DeletedApplication.objects.update_or_create(
                    name=application_name,
                    defaults={'application_id': application_id},
                )
                application.delete()
                record_admin_audit(
                    actor=request.user,
                    action='application.deleted',
                    object_type='integrations.application',
                    object_id=application_id,
                    metadata={
                        'changed_fields': ['deleted'],
                        'application_name': application_name,
                        'deleted_at': timezone.now().isoformat(),
                    },
                )
        except ProtectedError:
            return Response(
                {
                    'detail': (
                        'Cannot delete this application because protected records still reference it. '
                        'Refresh the application and try again.'
                    ),
                    'blocking_dependencies': [{'label': 'Other protected records', 'count': 1}],
                },
                status=409,
            )
        except (DatabaseError, RuntimeError):
            return Response(
                {'detail': 'Application deletion failed and was rolled back. No records were changed.'},
                status=500,
            )
        return Response({'detail': f'{application_name} was deleted.'}, status=200)


class OAuthConfigurationPermission(BasePermission):
    def has_permission(self, request, view):
        return has_application_permission(request.user, 'applications.manage')


class OAuthAuthorizationStartView(APIView):
    permission_classes = (OAuthConfigurationPermission,)
    throttle_classes = (ScopedRateThrottle,)
    throttle_scope = 'oauth_authorize'

    @method_decorator(csrf_protect)
    def post(self, request, pk):
        application = get_object_or_404(Application, pk=pk)
        callback_uri = request.build_absolute_uri(reverse('oauth-callback'))
        try:
            authorization_url = begin_oauth_authorization(
                application,
                request.user,
                callback_uri=callback_uri,
            )
        except OAuthAuthorizationError as error:
            return Response({'detail': str(error)}, status=400)
        audit_instance(
            actor=request.user,
            action='oauth.authorization.started',
            instance=application,
            metadata={'grant_type': 'authorization_code'},
        )
        return Response({'authorization_url': authorization_url})


class OAuthAuthorizationCallbackView(APIView):
    permission_classes = (OAuthConfigurationPermission,)
    throttle_classes = (ScopedRateThrottle,)
    throttle_scope = 'oauth_callback'

    def get(self, request):
        state = request.query_params.get('state')
        code = request.query_params.get('code')
        authorization_error = 'error' in request.query_params
        try:
            if not isinstance(state, str) or not state or len(state) > 256:
                raise OAuthAuthorizationError('The OAuth authorization response is invalid.')
            digest = hashlib.sha256(state.encode('utf-8')).hexdigest()
            authorization_state = OAuthAuthorizationState.objects.select_related(
                'application',
            ).filter(state_digest=digest).first()
            if authorization_state is None:
                raise OAuthAuthorizationError('The OAuth authorization response is invalid or expired.')
            application = authorization_state.application
            if application.auth_config.get('redirect_uri') != request.build_absolute_uri(
                reverse('oauth-callback')
            ):
                raise OAuthAuthorizationError('The OAuth callback URL does not match its configuration.')
            complete_oauth_authorization(
                application,
                request.user,
                state=state,
                code=code,
                authorization_error=authorization_error,
            )
        except OAuthAuthorizationError as error:
            return Response({'detail': str(error)}, status=400)
        audit_instance(
            actor=request.user,
            action='oauth.authorization.completed',
            instance=application,
            metadata={'grant_type': 'authorization_code'},
        )
        return Response({'detail': 'OAuth authorization completed.'})


@api_view(['POST'])
@permission_classes([ApplicationConfigurationPermission])
def test_application_connection(request, pk):
    application = get_object_or_404(Application, pk=pk)
    result = ConnectionTestService().test(application)
    status_code = 200 if result['success'] else (
        400 if result['status'] in ('NOT_CONFIGURED', 'ERROR', 'CONNECTION_FAILED', 'DISCONNECTED') else 500
    )
    return Response(result, status=status_code)


@api_view(['POST'])
@permission_classes([ApplicationConfigurationPermission])
@method_decorator(csrf_protect)
def disconnect_application(request, pk):
    application = get_object_or_404(Application, pk=pk)
    if not application.is_active:
        return Response({
            'detail': 'The application is already disconnected.',
            'is_active': False,
            'status': 'DISCONNECTED',
        })
    application.is_active = False
    application.status = 'DISCONNECTED'
    application.save(update_fields=['is_active', 'status', 'updated_at'])
    audit_instance(
        actor=request.user,
        action='application.disconnected',
        instance=application,
        metadata={'changed_fields': ['is_active', 'status']},
    )
    IntegrationLog.objects.create(
        application=application,
        event_type='application.disconnect',
        destination=application.name,
        status=IntegrationLog.Status.WARNING,
        message='External execution was administratively disabled.',
    )
    return Response({
        'detail': 'Application disconnected.',
        'is_active': False,
        'status': 'DISCONNECTED',
    })


@api_view(['POST'])
@permission_classes([ApplicationConfigurationPermission])
@method_decorator(csrf_protect)
def reconnect_application(request, pk):
    application = get_object_or_404(Application, pk=pk)
    result = ConnectionTestService().test(application)
    if not result['success']:
        application.is_active = False
        application.save(update_fields=['is_active', 'updated_at'])
        audit_instance(
            actor=request.user,
            action='application.reconnect_failed',
            instance=application,
            metadata={'error_category': result.get('error_category')},
        )
        return Response({
            'detail': result['message'],
            'is_active': False,
            'status': result['status'],
            'connection_test': result,
        }, status=400)
    application.is_active = True
    application.status = 'CONNECTED'
    application.save(update_fields=['is_active', 'status', 'updated_at'])
    audit_instance(
        actor=request.user,
        action='application.reconnected',
        instance=application,
        metadata={'changed_fields': ['is_active', 'status']},
    )
    IntegrationLog.objects.create(
        application=application,
        event_type='application.reconnect',
        destination=application.name,
        status=IntegrationLog.Status.SUCCESS,
        message='Application reconnected after a successful read-only connection test.',
        http_status=result.get('http_status'),
        duration_ms=result.get('latency_ms'),
    )
    return Response({
        'detail': 'Application reconnected successfully.',
        'is_active': True,
        'status': 'CONNECTED',
        'connection_test': result,
    })
