import json
from datetime import timedelta

from django.db import transaction
from django.utils import timezone
from django.utils import timezone
from rest_framework import status, viewsets
from rest_framework.decorators import action
from rest_framework.response import Response
from rest_framework.views import APIView
from rest_framework.permissions import IsAuthenticated

from authentication.audit import record_admin_audit

from .models import CentralizedRecord, DataCollection, IngestionJob, IngestionRun, SynchronizationSchedule
from webhooks.models import WebhookEndpoint
from .permissions import (
    DataCollectionsManagePermission,
    DataCollectionsViewPermission,
    DataIngestionExecutePermission,
    DataIngestionHistoryViewPermission,
    SyncSchedulesViewPermission,
    SyncSchedulesViewOrManagePermission,
    SyncSchedulesManagePermission,
    SyncExecutePermission,
    SyncPauseResumePermission,
    IngestionJobsViewPermission,
    IngestionJobsRetryPermission,
    IngestionJobsCancelPermission,
    RetentionManagePermission,
    DataRecordsDeletePermission,
    DataRecordsViewPermission,
)
from .serializers import (
    CentralizedRecordSerializer,
    DataCollectionSerializer,
    IngestionRunSerializer,
    IngestionJobSerializer,
    SynchronizationScheduleSerializer,
)
from .services import create_ingestion_job, ingest_collection, preview_collection


class DataCollectionViewSet(viewsets.ModelViewSet):
    queryset = DataCollection.objects.select_related('application', 'operation').all()
    serializer_class = DataCollectionSerializer

    def get_permissions(self):
        if self.action in ('list', 'retrieve'):
            return [DataCollectionsViewPermission()]
        if self.action in ('retention_preview', 'retention_execute'):
            return [RetentionManagePermission()]
        return [DataCollectionsManagePermission()]

    def perform_create(self, serializer):
        collection = serializer.save()
        record_admin_audit(
            actor=self.request.user,
            action='data_collection.created',
            object_type='data_explorer.datacollection',
            object_id=collection.pk,
            metadata={'collection_name': collection.name},
        )

    def perform_update(self, serializer):
        collection = serializer.save()
        record_admin_audit(
            actor=self.request.user,
            action='data_collection.updated',
            object_type='data_explorer.datacollection',
            object_id=collection.pk,
            metadata={'changed_fields': sorted(serializer.validated_data)},
        )

    def destroy(self, request, *args, **kwargs):
        collection = self.get_object()
        active = IngestionRun.objects.filter(
            collection=collection,
            status__in=(IngestionRun.Status.PENDING, IngestionRun.Status.RUNNING),
        ).exists()
        active_job = IngestionJob.objects.filter(
            collection=collection,
            status=IngestionJob.Status.RUNNING,
        ).exists()
        if active or active_job:
            return Response(
                {'detail': 'Cannot delete a collection during an active ingestion run.'},
                status=status.HTTP_409_CONFLICT,
            )
        confirmation = request.data.get('confirmation_name') if isinstance(request.data, dict) else None
        if confirmation != collection.name:
            return Response(
                {'detail': 'Type the exact collection name to confirm deletion.', 'field': 'confirmation_name'},
                status=status.HTTP_400_BAD_REQUEST,
            )
        record_count = collection.records.count()
        run_count = collection.ingestion_runs.count()
        try:
            with transaction.atomic():
                collection = DataCollection.objects.select_for_update().get(pk=collection.pk)
                if IngestionRun.objects.filter(
                    collection=collection,
                    status__in=(IngestionRun.Status.PENDING, IngestionRun.Status.RUNNING),
                ).exists():
                    return Response(
                        {'detail': 'Cannot delete a collection during an active ingestion run.'},
                        status=status.HTTP_409_CONFLICT,
                    )
                running_job = IngestionJob.objects.filter(
                    collection=collection,
                    status=IngestionJob.Status.RUNNING,
                ).exists()
                if running_job:
                    return Response({'detail': 'Cannot delete a collection during an active ingestion job or pending retry.'}, status=status.HTTP_409_CONFLICT)
                IngestionJob.objects.filter(
                    collection=collection,
                    status__in=(IngestionJob.Status.PENDING, IngestionJob.Status.RETRY_SCHEDULED),
                ).update(status=IngestionJob.Status.CANCELLED, completed_at=timezone.now())
                WebhookEndpoint.objects.filter(collection=collection).update(collection=None)
                collection_id = collection.pk
                collection_name = collection.name
                collection.delete()
                record_admin_audit(
                    actor=request.user,
                    action='data_collection.deleted',
                    object_type='data_explorer.datacollection',
                    object_id=collection_id,
                    metadata={
                        'collection_name': collection_name,
                        'stored_records_deleted': record_count,
                        'ingestion_runs_deleted': run_count,
                    },
                )
        except Exception:
            return Response(
                {'detail': 'Collection deletion failed and was rolled back.'},
                status=status.HTTP_500_INTERNAL_SERVER_ERROR,
            )
        return Response({
            'detail': f'{collection_name} was deleted.',
            'stored_records_deleted': record_count,
            'ingestion_runs_deleted': run_count,
        })

    @action(detail=True, methods=('get',), url_path='deletion-impact')
    def deletion_impact(self, request, pk=None):
        collection = self.get_object()
        active_count = IngestionRun.objects.filter(
            collection=collection,
            status__in=(IngestionRun.Status.PENDING, IngestionRun.Status.RUNNING),
        ).count()
        active_job_count = IngestionJob.objects.filter(
            collection=collection,
            status=IngestionJob.Status.RUNNING,
        ).count()
        return Response({
            'collection': {'id': collection.pk, 'name': collection.name},
            'stored_records': collection.records.count(),
            'ingestion_runs': collection.ingestion_runs.count(),
            'active_ingestion_runs': active_count,
            'synchronization_schedules': collection.synchronization_schedules.count(),
            'ingestion_jobs': collection.ingestion_jobs.count(),
            'active_ingestion_jobs': active_job_count,
            'pending_retries': collection.ingestion_jobs.filter(status=IngestionJob.Status.RETRY_SCHEDULED).count(),
            'pending_jobs': collection.ingestion_jobs.filter(status=IngestionJob.Status.PENDING).count(),
            'cancellation_policy': 'Pending and retry-scheduled jobs are cancelled transactionally; running jobs block deletion.',
            'webhook_associations': WebhookEndpoint.objects.filter(collection=collection).count(),
            'deletion_allowed': active_count == 0 and active_job_count == 0,
        })

    @action(detail=True, methods=('post',), url_path='preview')
    def preview(self, request, pk=None):
        collection = self.get_object()
        return Response(preview_collection(collection))

    @action(detail=True, methods=('post',), url_path='retention-preview')
    def retention_preview(self, request, pk=None):
        collection = self.get_object()
        if collection.retention_days <= 0:
            return Response({'enabled': False, 'eligible_records': 0, 'cutoff': None})
        cutoff = timezone.now() - timedelta(days=collection.retention_days)
        eligible = collection.records.filter(updated_at__lt=cutoff).count()
        return Response({
            'enabled': True,
            'eligible_records': eligible,
            'cutoff': cutoff,
            'retention_days': collection.retention_days,
            'destructive': True,
        })

    @action(detail=True, methods=('post',), url_path='retention-execute')
    def retention_execute(self, request, pk=None):
        collection = self.get_object()
        if collection.retention_days <= 0:
            return Response({'deleted': 0, 'enabled': False})
        cutoff = timezone.now() - timedelta(days=collection.retention_days)
        ids = list(CentralizedRecord.objects.filter(
            collection=collection,
            updated_at__lt=cutoff,
        ).order_by('pk').values_list('pk', flat=True)[:500])
        deleted = CentralizedRecord.objects.filter(pk__in=ids).delete()[0]
        return Response({'deleted': deleted, 'enabled': True, 'cutoff': cutoff})

    @action(detail=True, methods=('post',), url_path='ingest')
    def ingest(self, request, pk=None):
        if not hasattr(request, 'user') or not request.user.is_authenticated:
            return Response({'detail': 'Authentication is required.'}, status=status.HTTP_401_UNAUTHORIZED)
        if not request.user.groups.filter(
            permissions__codename='app_data_ingestion_execute',
        ).exists():
            return Response({'detail': 'You do not have permission to execute ingestion.'}, status=status.HTTP_403_FORBIDDEN)
        collection = self.get_object()
        background = bool(request.data.get('background', False)) if isinstance(request.data, dict) else False
        if background:
            try:
                job = create_ingestion_job(collection, trigger_source='MANUAL')
            except ValueError as error:
                return Response({'detail': str(error)}, status=status.HTTP_400_BAD_REQUEST)
            return Response(IngestionJobSerializer(job).data, status=status.HTTP_202_ACCEPTED)
        run = ingest_collection(collection, request.user)
        return Response(
            IngestionRunSerializer(run).data,
            status=status.HTTP_202_ACCEPTED if run.status == IngestionRun.Status.RUNNING else
            (status.HTTP_409_CONFLICT if run.status == IngestionRun.Status.FAILED else status.HTTP_200_OK),
        )

    @action(detail=True, methods=('get',), url_path='records')
    def records(self, request, pk=None):
        collection = self.get_object()
        return record_list_response(request, collection)


class CentralizedRecordDetailView(APIView):
    permission_classes = (DataRecordsViewPermission,)

    def get(self, request, pk):
        try:
            record = CentralizedRecord.objects.select_related('application', 'collection').get(pk=pk)
        except CentralizedRecord.DoesNotExist:
            return Response({'detail': 'Stored record not found.'}, status=status.HTTP_404_NOT_FOUND)
        return Response(CentralizedRecordSerializer(record).data)


class IngestionRunViewSet(viewsets.ReadOnlyModelViewSet):
    queryset = IngestionRun.objects.select_related('application', 'collection', 'triggered_by').all()
    serializer_class = IngestionRunSerializer
    permission_classes = (DataIngestionHistoryViewPermission,)


class SynchronizationScheduleViewSet(viewsets.ModelViewSet):
    queryset = SynchronizationSchedule.objects.select_related('application', 'collection', 'created_by').all()
    serializer_class = SynchronizationScheduleSerializer

    def get_permissions(self):
        if self.action in ('list', 'retrieve'):
            return [SyncSchedulesViewOrManagePermission()]
        if self.action in ('enable', 'disable'):
            return [SyncPauseResumePermission()]
        if self.action == 'run_now':
            return [SyncExecutePermission()]
        return [SyncSchedulesManagePermission()]

    def perform_create(self, serializer):
        serializer.save(created_by=self.request.user)

    @action(detail=True, methods=('post',), url_path='enable')
    def enable(self, request, pk=None):
        schedule = self.get_object()
        schedule.is_enabled = True
        schedule.next_scheduled_execution = schedule.next_scheduled_execution or timezone.now()
        schedule.save(update_fields=('is_enabled', 'next_scheduled_execution', 'updated_at'))
        return Response(SynchronizationScheduleSerializer(schedule).data)

    @action(detail=True, methods=('post',), url_path='disable')
    def disable(self, request, pk=None):
        schedule = self.get_object()
        schedule.is_enabled = False
        schedule.save(update_fields=('is_enabled', 'updated_at'))
        return Response(SynchronizationScheduleSerializer(schedule).data)

    @action(detail=True, methods=('post',), url_path='run-now')
    def run_now(self, request, pk=None):
        schedule = self.get_object()
        job = create_ingestion_job(schedule.collection, trigger_source='MANUAL', schedule=schedule)
        return Response(IngestionJobSerializer(job).data, status=status.HTTP_202_ACCEPTED)


class IngestionJobViewSet(viewsets.ReadOnlyModelViewSet):
    queryset = IngestionJob.objects.select_related('application', 'collection', 'schedule', 'ingestion_run').all()
    serializer_class = IngestionJobSerializer
    permission_classes = (IngestionJobsViewPermission,)

    def get_permissions(self):
        if self.action == 'retry':
            return [IngestionJobsRetryPermission()]
        if self.action == 'cancel':
            return [IngestionJobsCancelPermission()]
        return [IngestionJobsViewPermission()]

    @action(detail=True, methods=('post',), url_path='retry')
    def retry(self, request, pk=None):
        job = self.get_object()
        if job.status not in (IngestionJob.Status.FAILED, IngestionJob.Status.BLOCKED):
            return Response({'detail': 'Only failed or blocked jobs can be retried.'}, status=status.HTTP_409_CONFLICT)
        job.status = IngestionJob.Status.PENDING
        job.next_retry_at = None
        job.failure_category = ''
        job.failure_message = ''
        job.save(update_fields=('status', 'next_retry_at', 'failure_category', 'failure_message', 'updated_at'))
        return Response(IngestionJobSerializer(job).data)

    @action(detail=True, methods=('post',), url_path='cancel')
    def cancel(self, request, pk=None):
        job = self.get_object()
        if job.status == IngestionJob.Status.RUNNING:
            return Response({'detail': 'A running external operation cannot be stopped; cancellation is recorded only when the job is not running.'}, status=status.HTTP_409_CONFLICT)
        if job.status in (IngestionJob.Status.SUCCEEDED, IngestionJob.Status.CANCELLED):
            return Response({'detail': 'This job cannot be cancelled.'}, status=status.HTTP_409_CONFLICT)
        job.status = IngestionJob.Status.CANCELLED
        job.completed_at = timezone.now()
        job.save(update_fields=('status', 'completed_at', 'updated_at'))
        return Response(IngestionJobSerializer(job).data)


class DataExplorerSummaryView(APIView):
    permission_classes = (DataRecordsViewPermission,)

    def get(self, request):
        from django.db.models import Count
        collections = DataCollection.objects.filter(is_active=True)
        latest = IngestionRun.objects.order_by('-started_at').first()
        return Response({
            'connected_applications_with_stored_data': collections.filter(
                records__isnull=False,
                application__is_active=True,
            ).values('application_id').distinct().count(),
            'configured_collections': DataCollection.objects.count(),
            'total_stored_records': CentralizedRecord.objects.count(),
            'successful_ingestion_runs': IngestionRun.objects.filter(status=IngestionRun.Status.SUCCEEDED).count(),
            'failed_ingestion_runs': IngestionRun.objects.filter(status=IngestionRun.Status.FAILED).count(),
            'last_successful_ingestion': (
                IngestionRun.objects.filter(status=IngestionRun.Status.SUCCEEDED)
                .order_by('-completed_at')
                .values_list('completed_at', flat=True)
                .first()
            ),
            'latest_run_status': latest.status if latest else None,
        })


def record_list_response(request, collection):
    qs = CentralizedRecord.objects.filter(collection=collection)

    search = request.query_params.get('search', '').strip()
    if search:
        searchable = collection.searchable_fields or collection.allowed_fields
        clauses = []
        params = []
        for field_name in searchable:
            clauses.append("LOWER(JSON_UNQUOTE(JSON_EXTRACT(data, %s))) LIKE LOWER(%s)")
            params.extend((_json_path(field_name), f'%{search}%'))
        if clauses:
            qs = qs.extra(where=[' OR '.join(f'({clause})' for clause in clauses)], params=params)

    for field_name in collection.filterable_fields:
        value = request.query_params.get(field_name)
        if value is not None:
            qs = qs.extra(
                where=["LOWER(JSON_UNQUOTE(JSON_EXTRACT(data, %s))) = LOWER(%s)"],
                params=[_json_path(field_name), value],
            )

    sort_field = request.query_params.get('sort')
    sort_direction = request.query_params.get('direction', 'asc')
    if sort_field in collection.sortable_fields:
        qs = qs.extra(
            select={'phase8_sort_value': "JSON_UNQUOTE(JSON_EXTRACT(data, %s))"},
            select_params=[_json_path(sort_field)],
        )
        qs = qs.order_by('-phase8_sort_value' if sort_direction == 'desc' else 'phase8_sort_value')
    else:
        qs = qs.order_by('-updated_at', '-pk')

    try:
        page = max(1, int(request.query_params.get('page', '1')))
        page_size = min(100, max(1, int(request.query_params.get('page_size', '25'))))
    except ValueError:
        return Response({'detail': 'Invalid pagination parameters.'}, status=status.HTTP_400_BAD_REQUEST)
    start = (page - 1) * page_size
    count = qs.count()
    page_items = list(qs.only(
        'id', 'application', 'collection', 'external_identity', 'source_update_at',
        'data', 'first_retrieved_at', 'last_retrieved_at', 'created_at', 'updated_at'
    )[start:start + page_size])
    return Response({
        'count': count,
        'page': page,
        'page_size': page_size,
        'results': CentralizedRecordSerializer(page_items, many=True).data,
        'display_fields': collection.display_fields or collection.allowed_fields,
        'searchable_fields': collection.searchable_fields,
        'filterable_fields': collection.filterable_fields,
        'sortable_fields': collection.sortable_fields,
        'field_types': collection.field_types,
    })


def _json_path(field_path):
    return '$.' + '.'.join(json.dumps(component) for component in field_path.split('.'))
