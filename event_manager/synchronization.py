import hashlib
import json
import logging
import math
import time
import uuid
from datetime import timedelta

from django.conf import settings
from django.core.exceptions import ValidationError as DjangoValidationError
from django.db import IntegrityError, connection, transaction
from django.db.models import Count, Q
from django.utils import timezone
from rest_framework.exceptions import ValidationError

from integrations.models import ApiOperation
from integrations.services.rest_operations import OperationNotExecutable
from .adapters import DestinationNotConfigured
from integrations.services.rest_operations import (
    OperationExecutionService,
    OperationRequestBuilder,
    OperationRequestValidationError,
)

from .configuration_snapshot import build_event_configuration_snapshot
from .models import EventDefinition, IntegrationEvent, SynchronizationRun
from .services import apply_mapping, ingest_event


logger = logging.getLogger(__name__)
MAX_SYNC_BATCH_SIZE = 100
MAX_RUN_ERROR_DETAILS = 50
_DELIVERY_PENDING_STATES = (
    IntegrationEvent.Status.PENDING,
    IntegrationEvent.Status.PROCESSING,
)


class SynchronizationDisabled(Exception):
    pass


def synchronization_enabled():
    return bool(
        settings.SYNCHRONIZATION_ENABLED
        and settings.EXTERNAL_APPLICATION_APIS_ENABLED
    )


def queue_synchronization_run(definition, *, actor=None):
    if not synchronization_enabled():
        raise SynchronizationDisabled('Synchronization is disabled by configuration.')
    with transaction.atomic():
        definition = EventDefinition.objects.select_for_update().select_related(
            'source_application__provider_definition',
            'destination_application__provider_definition',
            'source_operation',
            'destination_operation',
            'entity_mapping',
        ).get(pk=definition.pk)
        if definition.status != EventDefinition.Status.ACTIVE or not definition.synchronization_enabled:
            raise ValidationError({'detail': 'An active synchronization configuration is required.'})
        if (
            not definition.source_application.is_active
            or not definition.destination_application.is_active
            or not definition.source_application.provider_definition_id
            or not definition.source_application.provider_definition.is_active
            or not definition.destination_application.provider_definition_id
            or not definition.destination_application.provider_definition.is_active
        ):
            raise ValidationError({
                'detail': 'Both applications and their provider configurations must be active.',
            })
        try:
            definition.full_clean()
        except DjangoValidationError as error:
            raise ValidationError(error.message_dict) from error
        if SynchronizationRun.objects.filter(
            definition=definition,
            status__in=(
                SynchronizationRun.Status.QUEUED,
                SynchronizationRun.Status.RUNNING,
            ),
        ).exists():
            raise ValidationError({'detail': 'A synchronization run is already queued or running.'})
        try:
            with transaction.atomic():
                run = SynchronizationRun.objects.create(
                    definition=definition,
                    status=SynchronizationRun.Status.QUEUED,
                    active_slot=1,
                    configuration_snapshot=build_event_configuration_snapshot(definition, version=3),
                )
        except IntegrityError as error:
            raise ValidationError({'detail': 'A synchronization run is already queued or running.'}) from error
    logger.info(
        'Synchronization run queued',
        extra={
            'synchronization_run_id': run.pk,
            'event_definition_id': definition.pk,
            'actor_id': getattr(actor, 'pk', None),
        },
    )
    return run


@transaction.atomic
def _claim_next_synchronization():
    runs = SynchronizationRun.objects.filter(
        status=SynchronizationRun.Status.QUEUED,
    ).select_related(
        'definition',
        'definition__source_application__provider_definition',
        'definition__destination_application__provider_definition',
        'definition__source_operation',
        'definition__destination_operation',
        'definition__entity_mapping',
        'definition__entity_mapping__source_operation',
        'definition__entity_mapping__destination_operation',
    ).order_by('created_at', 'pk')
    lock_options = {
        'skip_locked': connection.features.has_select_for_update_skip_locked,
    }
    if connection.features.has_select_for_update_of:
        lock_options['of'] = ('self',)
    run = runs.select_for_update(**lock_options).first()
    if run is None:
        return None
    token = uuid.uuid4()
    run.status = SynchronizationRun.Status.RUNNING
    run.processing_token = token
    run.processing_started_at = timezone.now()
    run.save(update_fields=('status', 'processing_token', 'processing_started_at', 'updated_at'))
    return run.pk, token


def _canonical_json(value):
    return json.dumps(
        value,
        sort_keys=True,
        separators=(',', ':'),
        ensure_ascii=False,
        allow_nan=False,
    ).encode('utf-8')


def _read_path(value, path):
    current = value
    if not isinstance(path, str) or not path or any(not part for part in path.split('.')):
        raise KeyError(path)
    for part in path.split('.'):
        if isinstance(current, dict) and part in current:
            current = current[part]
        elif isinstance(current, list) and part.isdecimal() and int(part) < len(current):
            current = current[int(part)]
        else:
            raise KeyError(path)
    return current


def _stable_identity(value):
    if (
        value is None
        or isinstance(value, bool)
        or not isinstance(value, (str, int, float))
        or isinstance(value, float) and not math.isfinite(value)
        or not str(value)
    ):
        raise ValueError('The configured source identity is invalid.')
    return hashlib.sha256(str(value).encode('utf-8')).hexdigest()


def _records_from_result(response_data, records_path):
    records = _read_path(response_data, records_path) if records_path else response_data
    if not isinstance(records, list):
        raise ValueError('The source operation did not return a record collection.')
    return records


def _record_error(run, index, category):
    if len(run.error_details) < MAX_RUN_ERROR_DETAILS:
        run.error_details.append({'record': index, 'category': category})


def _record_values(run, record, index, configuration_fingerprint):
    if not isinstance(record, dict):
        raise ValueError('invalid_record')
    identity = _stable_identity(_read_path(record, run.definition.source_identity_path))
    mapped = apply_mapping(run.definition.entity_mapping, record)
    destination_path_params = {}
    if run.definition.synchronization_mode == 'UPDATE_ONLY':
        try:
            destination_id = _read_path(mapped, run.definition.destination_identity_path)
            destination_id = OperationRequestBuilder._path_value(destination_id)
        except (KeyError, OperationRequestValidationError) as error:
            raise ValueError('destination_identity') from error
        destination_path_params[run.definition.destination_path_parameter] = destination_id
    record_fingerprint = hashlib.sha256(_canonical_json(record)).hexdigest()
    idempotency_key = hashlib.sha256(
        f'{run.definition_id}:{identity}:{record_fingerprint}:{configuration_fingerprint}'.encode('utf-8')
    ).hexdigest()
    return mapped, destination_path_params, idempotency_key


def _update_run(run_id, token, **changes):
    with transaction.atomic():
        run = SynchronizationRun.objects.select_for_update().get(pk=run_id)
        if run.status != SynchronizationRun.Status.RUNNING or run.processing_token != token:
            return None
        for key, value in changes.items():
            setattr(run, key, value)
        run.save(update_fields=(*changes.keys(), 'updated_at'))
        return run


def _update_delivery_counts(run):
    events = run.events.all()
    counts = events.values('status').annotate(total=Count('pk'))
    by_status = {item['status']: item['total'] for item in counts}
    run.confirmed_deliveries = by_status.get(IntegrationEvent.Status.PROCESSED, 0)
    run.failed_deliveries = by_status.get(IntegrationEvent.Status.FAILED, 0)
    run.pending_deliveries = sum(by_status.get(state, 0) for state in _DELIVERY_PENDING_STATES)
    run.uncertain_outcomes = by_status.get(IntegrationEvent.Status.UNCERTAIN, 0)


def _final_status(run):
    _update_delivery_counts(run)
    if run.uncertain_outcomes:
        return SynchronizationRun.Status.PENDING_RECONCILIATION
    if run.pending_deliveries:
        return SynchronizationRun.Status.PENDING_DELIVERY
    failures = run.source_failed_records + run.failed_deliveries
    if failures:
        if run.queued_events or run.confirmed_deliveries or run.skipped_records:
            return SynchronizationRun.Status.PARTIALLY_COMPLETED
        return SynchronizationRun.Status.FAILED
    return SynchronizationRun.Status.COMPLETED


def _finish_run(run_id, token, *, status=None, error_category=None):
    with transaction.atomic():
        run = SynchronizationRun.objects.select_for_update().get(pk=run_id)
        if run.status != SynchronizationRun.Status.RUNNING or run.processing_token != token:
            return run
        if error_category:
            _record_error(run, 0, error_category)
        run.status = status or _final_status(run)
        run.processing_token = None
        run.processing_started_at = None
        run.active_slot = None
        run.completed_at = timezone.now()
        run.save(update_fields=(
            'status',
            'error_details',
            'confirmed_deliveries',
            'failed_deliveries',
            'pending_deliveries',
            'uncertain_outcomes',
            'processing_token',
            'processing_started_at',
            'active_slot',
            'completed_at',
            'updated_at',
        ))
        return run


def _process_synchronization(run_id, token, *, execution_service=None):
    started = time.monotonic()
    run = SynchronizationRun.objects.select_related(
        'definition',
        'definition__source_application__provider_definition',
        'definition__destination_application__provider_definition',
        'definition__source_operation',
        'definition__destination_operation',
        'definition__entity_mapping',
        'definition__entity_mapping__source_operation',
        'definition__entity_mapping__destination_operation',
    ).get(pk=run_id)
    definition = run.definition
    try:
        if not synchronization_enabled():
            return _finish_run(run_id, token, status=SynchronizationRun.Status.BLOCKED, error_category='feature_disabled')
        current_snapshot = build_event_configuration_snapshot(definition, version=3)
        if current_snapshot != run.configuration_snapshot:
            return _finish_run(run_id, token, status=SynchronizationRun.Status.BLOCKED, error_category='configuration_changed')
        if definition.status != EventDefinition.Status.ACTIVE or not definition.synchronization_enabled:
            return _finish_run(run_id, token, status=SynchronizationRun.Status.BLOCKED, error_category='configuration_inactive')
        service = execution_service or OperationExecutionService()
        try:
            result = service.execute(
                definition.source_operation,
                input_data=definition.source_input,
                path_params=definition.source_path_params,
                query_params=definition.source_query_params,
            )
        except (DestinationNotConfigured, OperationNotExecutable):
            return _finish_run(
                run_id,
                token,
                status=SynchronizationRun.Status.BLOCKED,
                error_category='source_connector_unavailable',
            )
        except OperationRequestValidationError:
            return _finish_run(
                run_id,
                token,
                status=SynchronizationRun.Status.FAILED,
                error_category='source_request_invalid',
            )
        if result.execution_status != 'SUCCEEDED':
            category = result.error_category or 'source_operation_failed'
            if result.execution_status == 'BLOCKED':
                return _finish_run(
                    run_id,
                    token,
                    status=SynchronizationRun.Status.BLOCKED,
                    error_category=category,
                )
            return _finish_run(run_id, token, status=SynchronizationRun.Status.FAILED, error_category=category)
        records = _records_from_result(result.response_data, definition.source_records_path)
        run = _update_run(run_id, token, retrieved_records=len(records))
        if run is None:
            return SynchronizationRun.objects.get(pk=run_id)
        max_records = min(
            settings.SYNCHRONIZATION_MAX_RECORDS,
            definition.source_operation.pagination_config.get('max_records', settings.SYNCHRONIZATION_MAX_RECORDS)
            if definition.source_operation.pagination_strategy != ApiOperation.PaginationStrategy.NONE
            else settings.SYNCHRONIZATION_MAX_RECORDS,
        )
        if len(records) > max_records:
            return _finish_run(run_id, token, status=SynchronizationRun.Status.FAILED, error_category='record_limit')
        if len(records) > 10000:
            return _finish_run(run_id, token, status=SynchronizationRun.Status.FAILED, error_category='record_limit')
        snapshot_fingerprint = hashlib.sha256(_canonical_json(run.configuration_snapshot)).hexdigest()
        prepared = []
        for index, record in enumerate(records, start=1):
            if (time.monotonic() - started) * 1000 > settings.SYNCHRONIZATION_MAX_DURATION_MS:
                run = _update_run(run_id, token)
                if run is not None:
                    _record_error(run, index, 'execution_limit')
                    run.source_failed_records += len(records) - index + 1
                    run.save(update_fields=('source_failed_records', 'error_details', 'updated_at'))
                break
            try:
                if not isinstance(record, dict):
                    raise ValueError('invalid_record')
                _stable_identity(_read_path(record, definition.source_identity_path))
                run.validated_records += 1
                mapped, path_params, key = _record_values(run, record, index, snapshot_fingerprint)
                run.mapped_records += 1
                prepared.append((record, mapped, path_params, key, index))
            except (KeyError, ValueError, TypeError, OverflowError, ValidationError):
                _record_error(run, index, 'mapping_or_identity_validation')
                run.source_failed_records += 1
            if index % 100 == 0:
                run = _update_run(
                    run_id,
                    token,
                    validated_records=run.validated_records,
                    mapped_records=run.mapped_records,
                    source_failed_records=run.source_failed_records,
                    error_details=run.error_details,
                )
                if run is None:
                    return SynchronizationRun.objects.get(pk=run_id)
        run = _update_run(
            run_id,
            token,
            validated_records=run.validated_records,
            mapped_records=run.mapped_records,
            source_failed_records=run.source_failed_records,
            error_details=run.error_details,
        )
        if run is None:
            return SynchronizationRun.objects.get(pk=run_id)
        for position, (record, mapped, path_params, key, index) in enumerate(prepared):
            if (time.monotonic() - started) * 1000 > settings.SYNCHRONIZATION_MAX_DURATION_MS:
                run = _update_run(run_id, token)
                if run is not None:
                    _record_error(run, index, 'execution_limit')
                    run.source_failed_records += len(prepared) - position
                    run.save(update_fields=('source_failed_records', 'error_details', 'updated_at'))
                break
            try:
                _, created = ingest_event(
                    source_application=definition.source_application,
                    event_type=definition.event_type,
                    idempotency_key=key,
                    payload=record,
                    synchronization_run=run,
                    expected_configuration_snapshot=run.configuration_snapshot,
                    destination_path_params=path_params,
                )
            except ValidationError:
                run = _update_run(run_id, token)
                if run is None:
                    return SynchronizationRun.objects.get(pk=run_id)
                _record_error(run, index, 'event_enqueue_validation')
                run.source_failed_records += 1
                run.save(update_fields=('source_failed_records', 'error_details', 'updated_at'))
                continue
            run = _update_run(run_id, token)
            if run is None:
                return SynchronizationRun.objects.get(pk=run_id)
            if created:
                run.queued_events += 1
            else:
                run.skipped_records += 1
            run.save(update_fields=('queued_events', 'skipped_records', 'updated_at'))
    except (KeyError, TypeError, ValueError, OperationRequestValidationError):
        return _finish_run(run_id, token, status=SynchronizationRun.Status.FAILED, error_category='source_response_invalid')
    finished = _finish_run(run_id, token)
    logger.info(
        'Synchronization run finished',
        extra={
            'synchronization_run_id': run_id,
            'status': finished.status,
            'queued_events': finished.queued_events,
            'duration_ms': round((time.monotonic() - started) * 1000),
        },
    )
    return finished


def process_queued_synchronizations(*, batch_size=10, execution_service=None):
    if not 1 <= batch_size <= MAX_SYNC_BATCH_SIZE:
        raise ValueError(f'batch_size must be between 1 and {MAX_SYNC_BATCH_SIZE}.')
    if not synchronization_enabled():
        return []
    results = []
    for _ in range(batch_size):
        claim = _claim_next_synchronization()
        if claim is None:
            break
        run_id, token = claim
        results.append(
            _process_synchronization(
                run_id,
                token,
                execution_service=execution_service,
            ),
        )
    return results


@transaction.atomic
def recover_stale_synchronizations(*, lease_seconds=None):
    if lease_seconds is None:
        lease_seconds = settings.EVENT_PROCESSING_LEASE_SECONDS
    if lease_seconds < 1:
        raise ValueError('lease_seconds must be positive.')
    cutoff = timezone.now() - timedelta(seconds=lease_seconds)
    stale_runs = SynchronizationRun.objects.select_for_update().filter(
        status=SynchronizationRun.Status.RUNNING,
    ).filter(
        Q(processing_started_at__isnull=True)
        | Q(processing_started_at__lte=cutoff),
    )
    count = 0
    for run in stale_runs:
        run.status = SynchronizationRun.Status.PENDING_RECONCILIATION
        run.processing_token = None
        run.processing_started_at = None
        run.active_slot = None
        run.source_outcome_uncertain = True
        run.completed_at = timezone.now()
        run.error_details = (run.error_details + [{'record': 0, 'category': 'worker_lease_expired'}])[
            :MAX_RUN_ERROR_DETAILS
        ]
        run.save(update_fields=(
            'status',
            'processing_token',
            'processing_started_at',
            'active_slot',
            'source_outcome_uncertain',
            'completed_at',
            'error_details',
            'updated_at',
        ))
        count += 1
    return count


@transaction.atomic
def refresh_synchronization_run(run_id):
    run = SynchronizationRun.objects.select_for_update().get(pk=run_id)
    _update_delivery_counts(run)
    if (
        run.status not in (
            SynchronizationRun.Status.QUEUED,
            SynchronizationRun.Status.RUNNING,
            SynchronizationRun.Status.BLOCKED,
            SynchronizationRun.Status.FAILED,
        )
        and not run.source_outcome_uncertain
    ):
        run.status = _final_status(run)
    run.save(update_fields=(
        'status',
        'confirmed_deliveries',
        'failed_deliveries',
        'pending_deliveries',
        'uncertain_outcomes',
        'updated_at',
    ))
    return run
