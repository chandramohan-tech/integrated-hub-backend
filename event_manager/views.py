from django.db import transaction
from django.db.models import Count, Max
from django.db.models.deletion import ProtectedError
from rest_framework import status, viewsets
from rest_framework.decorators import action
from rest_framework.exceptions import ValidationError
from rest_framework.response import Response
from rest_framework.views import APIView
from rest_framework.throttling import ScopedRateThrottle

from authentication.audit import audit_instance, record_admin_audit
from authentication.permissions import (
    EntityMappingPermission,
    EventDefinitionPermission,
    IntegrationEventPermission,
    has_application_permission,
)
from .models import EntityMapping, EventDefinition, IntegrationEvent, SynchronizationRun
from .serializers import (
    EntityMappingSerializer,
    EventDefinitionSerializer,
    EventIngestSerializer,
    IntegrationEventSerializer,
    SynchronizationRunSerializer,
)
from .services import RetryLimitReached, apply_mapping, ingest_event, reconcile_event, retry_event
from .synchronization import (
    SynchronizationDisabled,
    queue_synchronization_run,
)


class EventDefinitionViewSet(viewsets.ModelViewSet):
    serializer_class = EventDefinitionSerializer
    permission_classes = (EventDefinitionPermission,)

    def get_throttles(self):
        if getattr(self, 'action', None) == 'sync':
            self.throttle_scope = 'synchronization_run'
            return (ScopedRateThrottle(),)
        return super().get_throttles()

    def perform_create(self, serializer):
        with transaction.atomic():
            definition = serializer.save()
            audit_instance(
                actor=self.request.user,
                action='event_route.created',
                instance=definition,
                metadata={'changed_fields': sorted(serializer.validated_data)},
            )

    def perform_update(self, serializer):
        with transaction.atomic():
            definition = serializer.save()
            audit_instance(
                actor=self.request.user,
                action='event_route.updated',
                instance=definition,
                metadata={'changed_fields': sorted(serializer.validated_data)},
            )

    def perform_destroy(self, instance):
        with transaction.atomic():
            definition_id = instance.pk
            instance.delete()
            record_admin_audit(
                actor=self.request.user,
                action='event_route.deleted',
                object_type='event_manager.eventdefinition',
                object_id=definition_id,
                metadata={'changed_fields': ['deleted']},
            )

    def destroy(self, request, *args, **kwargs):
        try:
            return super().destroy(request, *args, **kwargs)
        except ProtectedError:
            return Response(
                {'detail': 'Cannot delete an event route referenced by queued events or synchronization runs.'},
                status=status.HTTP_409_CONFLICT,
            )

    def get_queryset(self):
        return EventDefinition.objects.select_related(
            'source_application',
            'destination_application',
            'source_operation',
            'destination_operation',
            'entity_mapping',
        ).annotate(
            event_count=Count('events'),
            last_triggered=Max('events__created_at'),
        )

    @action(detail=True, methods=('post',))
    def sync(self, request, pk=None):
        definition = self.get_object()
        try:
            with transaction.atomic():
                run = queue_synchronization_run(definition, actor=request.user)
                audit_instance(
                    actor=request.user,
                    action='synchronization_run.queued',
                    instance=definition,
                    metadata={'run_id': run.pk},
                )
        except SynchronizationDisabled as error:
            return Response({'detail': str(error)}, status=status.HTTP_409_CONFLICT)
        return Response(SynchronizationRunSerializer(run).data, status=status.HTTP_202_ACCEPTED)


class IntegrationEventViewSet(viewsets.ReadOnlyModelViewSet):
    serializer_class = IntegrationEventSerializer
    permission_classes = (IntegrationEventPermission,)
    queryset = IntegrationEvent.objects.select_related(
        'source_application',
        'destination_application',
    )

    def get_serializer_context(self):
        context = super().get_serializer_context()
        context['can_view_event_payload'] = has_application_permission(
            self.request.user,
            'users.manage',
        )
        return context

    @action(detail=True, methods=('post',))
    def retry(self, request, pk=None):
        try:
            event = retry_event(pk)
        except IntegrationEvent.DoesNotExist as error:
            raise ValidationError({'detail': 'Event was not found.'}) from error
        except RetryLimitReached as error:
            return Response({'detail': str(error)}, status=status.HTTP_409_CONFLICT)
        return Response(self.get_serializer(event).data, status=status.HTTP_202_ACCEPTED)

    @action(detail=True, methods=('post',))
    def reconcile(self, request, pk=None):
        outcome = request.data.get('outcome') if hasattr(request.data, 'get') else None
        try:
            with transaction.atomic():
                event = reconcile_event(pk, outcome=outcome)
                audit_instance(
                    actor=request.user,
                    action='event.reconciled',
                    instance=event,
                    metadata={'outcome': outcome},
                )
        except IntegrationEvent.DoesNotExist as error:
            raise ValidationError({'detail': 'Event was not found.'}) from error
        return Response(self.get_serializer(event).data)


class EventIngestView(APIView):
    permission_classes = (EventDefinitionPermission,)

    def post(self, request):
        serializer = EventIngestSerializer(data=request.data)
        serializer.is_valid(raise_exception=True)
        data = serializer.validated_data
        event, created = ingest_event(
            source_application=data['source'],
            event_type=data['event_type'],
            idempotency_key=data['idempotency_key'],
            payload=data['payload'],
        )
        return Response(
            {
                **IntegrationEventSerializer(
                    event,
                    context={
                        'request': request,
                        'can_view_event_payload': has_application_permission(
                            request.user,
                            'users.manage',
                        ),
                    },
                ).data,
                'duplicate': not created,
            },
            status=status.HTTP_202_ACCEPTED if created else status.HTTP_200_OK,
        )


class EntityMappingViewSet(viewsets.ModelViewSet):
    serializer_class = EntityMappingSerializer
    permission_classes = (EntityMappingPermission,)
    queryset = EntityMapping.objects.select_related('source_application', 'destination_application')

    def perform_create(self, serializer):
        with transaction.atomic():
            mapping = serializer.save()
            audit_instance(
                actor=self.request.user,
                action='entity_mapping.created',
                instance=mapping,
                metadata={'changed_fields': sorted(serializer.validated_data)},
            )

    def perform_update(self, serializer):
        with transaction.atomic():
            mapping = serializer.save()
            audit_instance(
                actor=self.request.user,
                action='entity_mapping.updated',
                instance=mapping,
                metadata={'changed_fields': sorted(serializer.validated_data)},
            )

    def perform_destroy(self, instance):
        with transaction.atomic():
            mapping_id = instance.pk
            instance.delete()
            record_admin_audit(
                actor=self.request.user,
                action='entity_mapping.deleted',
                object_type='event_manager.entitymapping',
                object_id=mapping_id,
                metadata={'changed_fields': ['deleted']},
            )

    def destroy(self, request, *args, **kwargs):
        try:
            return super().destroy(request, *args, **kwargs)
        except ProtectedError:
            return Response(
                {'detail': 'Cannot delete a mapping referenced by an event route.'},
                status=status.HTTP_409_CONFLICT,
            )

    @action(detail=True, methods=('post',))
    def apply(self, request, pk=None):
        mapping = self.get_object()
        if not mapping.is_active:
            return Response({'detail': 'This mapping is inactive.'}, status=status.HTTP_409_CONFLICT)
        result = apply_mapping(mapping, request.data.get('payload'))
        return Response({'mapped_payload': result})

    @action(detail=True, methods=('post',))
    def preview(self, request, pk=None):
        mapping = self.get_object()
        if not mapping.is_active:
            return Response({'detail': 'This mapping is inactive.'}, status=status.HTTP_409_CONFLICT)
        result = apply_mapping(mapping, request.data.get('payload'))
        return Response({'preview': True, 'mapped_payload': result})


class SynchronizationRunViewSet(viewsets.ReadOnlyModelViewSet):
    serializer_class = SynchronizationRunSerializer
    permission_classes = (EventDefinitionPermission,)
    queryset = SynchronizationRun.objects.select_related(
        'definition',
        'definition__source_application',
        'definition__destination_application',
    )

    def get_queryset(self):
        queryset = super().get_queryset()
        definition_id = self.request.query_params.get('definition')
        if definition_id:
            if not definition_id.isdecimal():
                return queryset.none()
            queryset = queryset.filter(definition_id=int(definition_id))
        return queryset
