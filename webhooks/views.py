import hashlib
import hmac
import json
import logging
from datetime import datetime

from django.core.exceptions import RequestDataTooBig
from django.core.cache import cache
from django.conf import settings
from django.db import transaction
from django.db.models.deletion import ProtectedError
from django.shortcuts import get_object_or_404
from django.utils import timezone
from authentication.audit import audit_instance, record_admin_audit
from rest_framework import status, viewsets
from rest_framework.decorators import action
from rest_framework.parsers import JSONParser
from rest_framework.permissions import AllowAny
from rest_framework.response import Response
from rest_framework.throttling import ScopedRateThrottle
from rest_framework.views import APIView

from event_manager.services import ingest_event
from data_explorer.models import IngestionJob
from data_explorer.services import create_ingestion_job, extract_approved_records
from data_explorer.services import persist_records
from authentication.permissions import WebhookIngestionPermission, WebhookPermission
from monitoring.models import IntegrationLog

from .models import WebhookDelivery, WebhookEndpoint
from .serializers import WebhookDeliverySerializer, WebhookEndpointSerializer


logger = logging.getLogger(__name__)


class WebhookEndpointViewSet(viewsets.ModelViewSet):
    queryset = WebhookEndpoint.objects.select_related('source_application').prefetch_related('deliveries')
    serializer_class = WebhookEndpointSerializer
    permission_classes = (WebhookIngestionPermission,)

    def create(self, request, *args, **kwargs):
        serializer = self.get_serializer(data=request.data)
        serializer.is_valid(raise_exception=True)
        with transaction.atomic():
            endpoint = serializer.save()
            audit_instance(
                actor=request.user,
                action='webhook.created',
                instance=endpoint,
                metadata={'changed_fields': sorted(serializer.validated_data)},
            )
        data = self.get_serializer(endpoint).data
        data['signing_secret_once'] = getattr(endpoint, '_one_time_signing_secret', None)
        return Response(data, status=status.HTTP_201_CREATED)

    def update(self, request, *args, **kwargs):
        partial = kwargs.pop('partial', False)
        endpoint = self.get_object()
        serializer = self.get_serializer(endpoint, data=request.data, partial=partial)
        serializer.is_valid(raise_exception=True)
        with transaction.atomic():
            changed_fields = sorted(serializer.validated_data)
            endpoint = serializer.save()
            audit_instance(
                actor=request.user,
                action='webhook.updated',
                instance=endpoint,
                metadata={'changed_fields': changed_fields},
            )
        data = self.get_serializer(endpoint).data
        rotated_secret = getattr(endpoint, '_one_time_signing_secret', None)
        if rotated_secret:
            data['signing_secret_once'] = rotated_secret
        return Response(data)

    def destroy(self, request, *args, **kwargs):
        endpoint = self.get_object()
        try:
            with transaction.atomic():
                endpoint = WebhookEndpoint.objects.select_for_update().get(pk=endpoint.pk)
                if endpoint.deliveries.exists():
                    return Response(
                        {'detail': 'Cannot delete a webhook endpoint while delivery history references it.'},
                        status=status.HTTP_409_CONFLICT,
                    )
                endpoint_id = endpoint.pk
                endpoint.delete()
                record_admin_audit(
                    actor=request.user,
                    action='webhook.deleted',
                    object_type='webhooks.webhookendpoint',
                    object_id=endpoint_id,
                    metadata={'changed_fields': ['deleted']},
                )
        except ProtectedError:
            return Response(
                {'detail': 'Cannot delete a webhook endpoint while delivery history references it.'},
                status=status.HTTP_409_CONFLICT,
            )
        return Response(status=status.HTTP_204_NO_CONTENT)

    @action(detail=True, methods=('post',))
    def test(self, request, pk=None):
        endpoint = self.get_object()
        delivery = WebhookDelivery.objects.create(
            endpoint=endpoint,
            status=WebhookDelivery.Status.SIMULATED,
            attempt_count=0,
            error_message='Not sent: outbound webhook delivery is not enabled.',
            completed_at=timezone.now(),
        )
        IntegrationLog.objects.create(
            application=endpoint.source_application,
            event_type='webhook.test',
            destination=endpoint.name,
            status=IntegrationLog.Status.WARNING,
            message='Webhook test recorded as simulation; no network request was made.',
        )
        return Response(
            {
                **WebhookDeliverySerializer(delivery).data,
                'detail': 'Simulation only. No request was sent to the destination.',
            },
            status=status.HTTP_200_OK,
        )


class WebhookDeliveryViewSet(viewsets.ReadOnlyModelViewSet):
    queryset = WebhookDelivery.objects.select_related('endpoint', 'event')
    serializer_class = WebhookDeliverySerializer
    permission_classes = (WebhookPermission,)


class WebhookDeliverySummaryView(APIView):
    permission_classes = (WebhookPermission,)

    def get(self, request):
        endpoint_id = request.query_params.get('endpoint_id')
        base = WebhookDelivery.objects.all()
        if endpoint_id:
            try:
                endpoint_id = int(endpoint_id)
            except (TypeError, ValueError):
                return Response({'detail': 'endpoint_id must be an integer.'}, status=status.HTTP_400_BAD_REQUEST)
            base = base.filter(endpoint_id=endpoint_id)
        per_endpoint = []
        endpoint_ids = base.values_list('endpoint_id', flat=True).distinct()
        for item in WebhookEndpoint.objects.filter(pk__in=endpoint_ids):
            endpoint_deliveries = base.filter(endpoint=item)
            per_endpoint.append({
                'endpoint_id': item.pk,
                'endpoint_name': item.name,
                'accepted': endpoint_deliveries.filter(category=WebhookDelivery.Category.ACCEPTED).count(),
                'rejected': endpoint_deliveries.filter(category=WebhookDelivery.Category.REJECTED).count(),
                'duplicate': endpoint_deliveries.filter(category=WebhookDelivery.Category.DUPLICATE).count(),
                'ingestion_succeeded': endpoint_deliveries.filter(category=WebhookDelivery.Category.INGESTION_SUCCEEDED).count(),
                'ingestion_failed': endpoint_deliveries.filter(category=WebhookDelivery.Category.INGESTION_FAILED).count(),
            })
        return Response({
            'accepted': base.filter(category=WebhookDelivery.Category.ACCEPTED).count(),
            'rejected': base.filter(category=WebhookDelivery.Category.REJECTED).count(),
            'duplicate': base.filter(category=WebhookDelivery.Category.DUPLICATE).count(),
            'ingestion_succeeded': base.filter(category=WebhookDelivery.Category.INGESTION_SUCCEEDED).count(),
            'ingestion_failed': base.filter(category=WebhookDelivery.Category.INGESTION_FAILED).count(),
            'per_endpoint': per_endpoint,
        })


class InboundWebhookView(APIView):
    authentication_classes = ()
    permission_classes = (AllowAny,)
    parser_classes = (JSONParser,)
    throttle_classes = (ScopedRateThrottle,)
    throttle_scope = 'public_webhook'

    def post(self, request, token):
        if request.content_type != 'application/json':
            return Response(
                {'detail': 'Webhook requests must use application/json.'},
                status=status.HTTP_415_UNSUPPORTED_MEDIA_TYPE,
            )
        content_length = request.META.get('CONTENT_LENGTH')
        if content_length:
            try:
                declared_length = int(content_length)
            except ValueError:
                return Response(
                    {'detail': 'Invalid Content-Length header.'},
                    status=status.HTTP_400_BAD_REQUEST,
                )
            if declared_length < 0:
                return Response(
                    {'detail': 'Invalid Content-Length header.'},
                    status=status.HTTP_400_BAD_REQUEST,
                )
            if declared_length > settings.WEBHOOK_MAX_BODY_BYTES:
                return Response(
                    {'detail': 'Webhook request body exceeds the configured size limit.'},
                    status=status.HTTP_413_REQUEST_ENTITY_TOO_LARGE,
                )

        try:
            body = request.body
        except RequestDataTooBig:
            return Response(
                {'detail': 'Webhook request body exceeds the configured size limit.'},
                status=status.HTTP_413_REQUEST_ENTITY_TOO_LARGE,
            )
        if len(body) > settings.WEBHOOK_MAX_BODY_BYTES:
            return Response(
                {'detail': 'Webhook request body exceeds the configured size limit.'},
                status=status.HTTP_413_REQUEST_ENTITY_TOO_LARGE,
            )

        endpoint = get_object_or_404(WebhookEndpoint, token=token, is_enabled=True)
        if not endpoint.source_application.is_active:
            return Response({'detail': 'The configured application is inactive.'}, status=status.HTTP_409_CONFLICT)
        supplied = request.headers.get(endpoint.signature_header or 'X-Integration-Signature', '')
        if not supplied.startswith('sha256='):
            WebhookDelivery.objects.create(endpoint=endpoint, category=WebhookDelivery.Category.REJECTED, status=WebhookDelivery.Status.FAILED, response_status=401)
            return Response({'detail': 'A valid webhook signature is required.'}, status=status.HTTP_401_UNAUTHORIZED)

        expected = hmac.new(
            endpoint.get_signing_secret().encode('utf-8'),
            body,
            hashlib.sha256,
        ).hexdigest()
        if not hmac.compare_digest(supplied[7:], expected):
            WebhookDelivery.objects.create(endpoint=endpoint, category=WebhookDelivery.Category.REJECTED, status=WebhookDelivery.Status.FAILED, response_status=401)
            IntegrationLog.objects.create(
                application=endpoint.source_application,
                event_type='webhook.rejected',
                destination=endpoint.name,
                status=IntegrationLog.Status.FAILED,
                message='Inbound webhook rejected because its signature was invalid.',
                http_status=status.HTTP_401_UNAUTHORIZED,
            )
            return Response({'detail': 'A valid webhook signature is required.'}, status=status.HTTP_401_UNAUTHORIZED)

        try:
            payload = json.loads(body)
        except (json.JSONDecodeError, UnicodeDecodeError):
            WebhookDelivery.objects.create(endpoint=endpoint, category=WebhookDelivery.Category.REJECTED, status=WebhookDelivery.Status.FAILED, response_status=400)
            return Response({'detail': 'Webhook body must be valid JSON.'}, status=status.HTTP_400_BAD_REQUEST)
        if not isinstance(payload, dict):
            WebhookDelivery.objects.create(endpoint=endpoint, category=WebhookDelivery.Category.REJECTED, status=WebhookDelivery.Status.FAILED, response_status=400)
            return Response({'detail': 'Webhook body must be a JSON object.'}, status=status.HTTP_400_BAD_REQUEST)

        event_type = payload.get('event_type')
        idempotency_key = request.headers.get('Idempotency-Key', '')
        if endpoint.collection and endpoint.ingestion_strategy in ('API_RETRIEVE', 'DIRECT_PAYLOAD'):
            try:
                if endpoint.event_type_path:
                    event_type = _read_webhook_path(payload, endpoint.event_type_path)
                if endpoint.event_id_path:
                    idempotency_key = str(_read_webhook_path(payload, endpoint.event_id_path))
            except KeyError:
                return Response({'detail': 'The configured webhook event fields were not found.'}, status=status.HTTP_400_BAD_REQUEST)
            timestamp_value = request.headers.get(endpoint.timestamp_header or 'X-Integration-Timestamp', '')
            if not timestamp_value and endpoint.timestamp_path:
                try:
                    timestamp_value = str(_read_webhook_path(payload, endpoint.timestamp_path))
                except KeyError:
                    WebhookDelivery.objects.create(endpoint=endpoint, category=WebhookDelivery.Category.REJECTED, status=WebhookDelivery.Status.FAILED, response_status=400)
                    return Response({'detail': 'The configured webhook timestamp path was not found.'}, status=status.HTTP_400_BAD_REQUEST)
            if timestamp_value:
                try:
                    timestamp = datetime.fromisoformat(timestamp_value.replace('Z', '+00:00'))
                    if timestamp.tzinfo is None:
                        timestamp = timezone.make_aware(timestamp)
                    if abs((timezone.now() - timestamp).total_seconds()) > endpoint.timestamp_tolerance_seconds:
                        WebhookDelivery.objects.create(endpoint=endpoint, category=WebhookDelivery.Category.REJECTED, status=WebhookDelivery.Status.FAILED, response_status=401)
                        return Response({'detail': 'Webhook timestamp is outside the allowed tolerance.'}, status=status.HTTP_401_UNAUTHORIZED)
                except (TypeError, ValueError):
                    WebhookDelivery.objects.create(endpoint=endpoint, category=WebhookDelivery.Category.REJECTED, status=WebhookDelivery.Status.FAILED, response_status=400)
                    return Response({'detail': 'Webhook timestamp is invalid.'}, status=status.HTTP_400_BAD_REQUEST)
                replay_key = 'phase8.webhook.replay:%s:%s' % (endpoint.pk, timestamp_value)
                if cache.get(replay_key):
                    return Response({'detail': 'Webhook event was already received.'}, status=status.HTTP_409_CONFLICT)
                cache.set(replay_key, True, timeout=max(300, endpoint.timestamp_tolerance_seconds * 2))
            if not isinstance(event_type, str) or event_type not in endpoint.event_types:
                WebhookDelivery.objects.create(endpoint=endpoint, category=WebhookDelivery.Category.REJECTED, status=WebhookDelivery.Status.FAILED, response_status=400)
                return Response({'detail': 'The event type is not subscribed on this webhook.'}, status=status.HTTP_400_BAD_REQUEST)
            if not idempotency_key:
                WebhookDelivery.objects.create(endpoint=endpoint, category=WebhookDelivery.Category.REJECTED, status=WebhookDelivery.Status.FAILED, response_status=400)
                return Response({'detail': 'A stable event identifier is required.'}, status=status.HTTP_400_BAD_REQUEST)
            identifier = f'webhook:{endpoint.pk}:{idempotency_key}'
            if endpoint.ingestion_strategy == 'DIRECT_PAYLOAD':
                try:
                    records = _read_webhook_path(payload, endpoint.payload_record_path) if endpoint.payload_record_path else payload
                    if isinstance(records, dict):
                        records = [records]
                    if not isinstance(records, list):
                        raise ValueError
                except (KeyError, ValueError, TypeError):
                    return Response({'detail': 'The configured webhook record path did not produce a record collection.'}, status=status.HTTP_400_BAD_REQUEST)
                existing = IngestionJob.objects.filter(idempotency_identifier=identifier).first()
                job = existing or create_ingestion_job(endpoint.collection, trigger_source='WEBHOOK', idempotency_identifier=identifier)
                if not existing:
                    job.payload_records = extract_approved_records(endpoint.collection, records)
                    job.save(update_fields=('payload_records', 'updated_at'))
                WebhookDelivery.objects.create(
                    endpoint=endpoint,
                    ingestion_job=job,
                    status=WebhookDelivery.Status.QUEUED,
                    category=WebhookDelivery.Category.DUPLICATE if existing else WebhookDelivery.Category.ACCEPTED,
                    response_status=202,
                )
                return Response({'job_id': job.pk, 'status': job.status, 'duplicate': bool(existing)}, status=status.HTTP_200_OK if existing else status.HTTP_202_ACCEPTED)
            existing = IngestionJob.objects.filter(idempotency_identifier=identifier).first()
            job = create_ingestion_job(
                endpoint.collection,
                trigger_source='WEBHOOK',
                idempotency_identifier=identifier,
            )
            WebhookDelivery.objects.create(
                endpoint=endpoint,
                ingestion_job=job,
                status=WebhookDelivery.Status.QUEUED,
                category=WebhookDelivery.Category.DUPLICATE if existing else WebhookDelivery.Category.ACCEPTED,
                response_status=status.HTTP_202_ACCEPTED,
            )
            return Response(
                {'job_id': job.pk, 'status': job.status, 'duplicate': bool(existing)},
                status=status.HTTP_200_OK if existing else status.HTTP_202_ACCEPTED,
            )
        if not isinstance(event_type, str) or event_type not in endpoint.event_types:
            WebhookDelivery.objects.create(endpoint=endpoint, category=WebhookDelivery.Category.REJECTED, status=WebhookDelivery.Status.FAILED, response_status=400)
            return Response({'detail': 'The event type is not subscribed on this webhook.'}, status=status.HTTP_400_BAD_REQUEST)
        if not idempotency_key:
            WebhookDelivery.objects.create(endpoint=endpoint, category=WebhookDelivery.Category.REJECTED, status=WebhookDelivery.Status.FAILED, response_status=400)
            return Response({'detail': 'The Idempotency-Key header is required.'}, status=status.HTTP_400_BAD_REQUEST)

        event, created = ingest_event(
            source_application=endpoint.source_application,
            event_type=event_type,
            idempotency_key=idempotency_key,
            payload=payload,
        )
        WebhookDelivery.objects.create(
            endpoint=endpoint,
            event=event,
            status=WebhookDelivery.Status.SUCCEEDED,
            category=WebhookDelivery.Category.DUPLICATE if not created else WebhookDelivery.Category.ACCEPTED,
            response_status=200 if not created else 202,
        )
        return Response(
            {'event_id': event.pk, 'status': event.status, 'duplicate': not created},
            status=status.HTTP_202_ACCEPTED if created else status.HTTP_200_OK,
        )


def _read_webhook_path(payload, path):
    current = payload
    for component in path.split('.'):
        if isinstance(current, dict) and component in current:
            current = current[component]
        elif isinstance(current, list) and component.isdecimal() and int(component) < len(current):
            current = current[int(component)]
        else:
            raise KeyError(path)
    return current
