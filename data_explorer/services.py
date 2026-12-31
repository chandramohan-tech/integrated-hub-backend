import hashlib
import json
import math
import re
import time
import uuid
from datetime import datetime

from django.db import transaction
from django.utils import timezone

from integrations.models import ApiOperation, Application
from integrations.services.rest_operations import OperationExecutionService

from .models import CentralizedRecord, DataCollection, IngestionJob, IngestionRun


SENSITIVE_FIELD_PARTS = (
    'password', 'secret', 'token', 'credential', 'authorization',
    'cookie', 'api_key', 'apikey', 'client_secret', 'access_token',
    'refresh_token',
)


def _read_path(value, path):
    current = value
    if not path:
        return current
    for component in path.split('.'):
        if isinstance(current, dict) and component in current:
            current = current[component]
        elif isinstance(current, list) and component.isdecimal() and int(component) < len(current):
            current = int(component) if False else current[int(component)]
        else:
            raise KeyError(path)
    return current


def canonical_record(value):
    return json.dumps(
        value,
        sort_keys=True,
        separators=(',', ':'),
        ensure_ascii=False,
        allow_nan=False,
    ).encode('utf-8')


def is_sensitive_field(field_name):
    normalized = str(field_name).lower().replace('-', '_')
    return any(part in normalized for part in SENSITIVE_FIELD_PARTS)


def normalize_field(field_name, value, field_type):
    if is_sensitive_field(field_name):
        raise ValueError('sensitive_field')
    field_type = str(field_type or 'string').lower()
    if field_type == 'integer':
        if isinstance(value, bool):
            raise ValueError('invalid_type')
        return int(value)
    if field_type == 'number':
        if isinstance(value, bool):
            raise ValueError('invalid_type')
        result = float(value)
        if not math.isfinite(result):
            raise ValueError('invalid_type')
        return result
    if field_type == 'boolean':
        if isinstance(value, bool):
            return value
        if isinstance(value, str) and value.lower() in {'true', 'false'}:
            return value.lower() == 'true'
        raise ValueError('invalid_type')
    if field_type in {'object', 'json'}:
        if not isinstance(value, (dict, list)):
            raise ValueError('invalid_type')
        return value
    if not isinstance(value, (str, int, float, bool)) or value is None:
        raise ValueError('invalid_type')
    return str(value)


def validate_collection(collection):
    if not collection.is_active:
        return 'Collection is inactive.'
    if not collection.application.is_active:
        return 'The associated application is inactive.'
    if not collection.application.provider_definition_id or not collection.application.provider_definition.is_active:
        return 'The associated provider configuration is inactive.'
    operation = collection.operation
    if operation.application_id != collection.application_id:
        return 'The collection operation belongs to another application.'
    if operation.method != ApiOperation.Method.GET:
        return 'Only explicitly read-only GET operations support data ingestion.'
    if not operation.is_active:
        return 'The associated API operation is inactive.'
    if not collection.allowed_fields:
        return 'The collection has no approved storage fields.'
    if not collection.identity_fields:
        return 'The collection has no source identity fields.'
    for field_name in collection.identity_fields + collection.allowed_fields:
        if is_sensitive_field(field_name):
            return 'Sensitive fields cannot be ingested.'
    return None


def preview_collection(collection):
    error = validate_collection(collection)
    return {
        'valid': error is None,
        'error': error,
        'application': collection.application.name,
        'operation': {
            'id': collection.operation_id,
            'name': collection.operation.name,
            'method': collection.operation.method,
        },
        'identity_fields': collection.identity_fields,
        'allowed_fields': collection.allowed_fields,
        'display_fields': collection.display_fields,
        'network_request': False,
    }


def create_ingestion_job(collection, trigger_source='MANUAL', schedule=None, idempotency_identifier=None):
    error = validate_collection(collection)
    if error:
        raise ValueError(error)
    identifier = idempotency_identifier or f'{trigger_source}:{uuid.uuid4()}'
    existing = IngestionJob.objects.filter(idempotency_identifier=identifier).first()
    if existing:
        return existing
    snapshot = {
        'application_active': collection.application.is_active,
        'provider_active': bool(collection.application.provider_definition_id and collection.application.provider_definition.is_active),
        'operation_id': collection.operation_id,
        'operation_method': collection.operation.method,
        'operation_active': collection.operation.is_active,
        'identity_fields': collection.identity_fields,
        'allowed_fields': collection.allowed_fields,
        'field_types': collection.field_types,
        'response_record_path': collection.response_record_path,
    }
    return IngestionJob.objects.create(
        application=collection.application,
        collection=collection,
        schedule=schedule,
        trigger_source=trigger_source,
        idempotency_identifier=identifier,
        configuration_snapshot=snapshot,
        maximum_attempts=schedule.maximum_retry_attempts if schedule else 3,
    )


def extract_approved_records(collection, records):
    approved_records = []
    for record in records:
        if not isinstance(record, dict):
            continue
        approved = {}
        try:
            for field_name in collection.identity_fields:
                value = _read_path(record, field_name)
                if value is None or isinstance(value, (dict, list)) or not str(value):
                    raise ValueError
                _write_path(approved, field_name, value)
            for field_name in collection.allowed_fields:
                if is_sensitive_field(field_name):
                    raise ValueError
                value = _read_path(record, field_name)
                _write_path(approved, field_name, normalize_field(
                    field_name, value, collection.field_types.get(field_name, 'string')
                ))
            approved_records.append(approved)
        except (KeyError, ValueError, TypeError, OverflowError):
            continue
    return approved_records


def validate_job_snapshot(job):
    snapshot = job.configuration_snapshot or {}
    collection = job.collection
    current = {
        'application_active': collection.application.is_active,
        'provider_active': bool(collection.application.provider_definition_id and collection.application.provider_definition.is_active),
        'operation_id': collection.operation_id,
        'operation_method': collection.operation.method,
        'operation_active': collection.operation.is_active,
        'identity_fields': collection.identity_fields,
        'allowed_fields': collection.allowed_fields,
        'field_types': collection.field_types,
        'response_record_path': collection.response_record_path,
    }
    return snapshot == current


def _write_path(value, path, new_value):
    current = value
    components = path.split('.')
    for component in components[:-1]:
        current = current.setdefault(component, {})
    current[components[-1]] = new_value


def persist_records(collection, user, records, run=None, source_update_path=''):
    started = time.monotonic()
    if run is None:
        with transaction.atomic():
            collection = DataCollection.objects.select_for_update().select_related(
                'application__provider_definition', 'operation',
            ).get(pk=collection.pk)
            if IngestionRun.objects.filter(collection=collection, status=IngestionRun.Status.RUNNING).exists():
                return IngestionRun.objects.create(
                    application=collection.application,
                    collection=collection,
                    triggered_by=user,
                    status=IngestionRun.Status.FAILED,
                    error_details={'category': 'overlapping_run', 'message': 'An ingestion run is already in progress.'},
                    completed_at=timezone.now(),
                )
            run = IngestionRun.objects.create(
                application=collection.application,
                collection=collection,
                triggered_by=user,
                status=IngestionRun.Status.RUNNING,
            )
    records_retrieved = len(records)
    created = updated = unchanged = rejected = 0
    max_records = min(
        10000,
        collection.operation.pagination_config.get('max_records', 10000)
        if collection.operation.pagination_strategy != ApiOperation.PaginationStrategy.NONE else 10000,
    )
    if records_retrieved > max_records:
        rejected = records_retrieved - max_records
        records_retrieved = max_records
        records = records[:max_records]
    with transaction.atomic():
        run = IngestionRun.objects.select_for_update().get(pk=run.pk)
        for record in records:
            if not isinstance(record, dict):
                rejected += 1
                continue
            try:
                identity_values = []
                for field_name in collection.identity_fields:
                    value = _read_path(record, field_name)
                    if value is None or isinstance(value, (dict, list)) or not str(value):
                        raise ValueError('invalid_identity')
                    identity_values.append(str(value))
                external_identity = hashlib.sha256('\x1f'.join(identity_values).encode()).hexdigest()
                approved = {}
                for field_name in collection.allowed_fields:
                    if is_sensitive_field(field_name):
                        raise ValueError('sensitive_field')
                    value = _read_path(record, field_name)
                    approved[field_name] = normalize_field(
                        field_name, value, collection.field_types.get(field_name, 'string')
                    )
                content_hash = hashlib.sha256(canonical_record(approved)).hexdigest()
                source_update_at = None
                candidates = (source_update_path,) if source_update_path else ('updated_at', 'updatedAt', 'source_updated_at')
                for candidate in candidates:
                    if candidate:
                        try:
                            raw = _read_path(record, candidate) if source_update_path else record[candidate]
                            source_update_at = datetime.fromisoformat(str(raw).replace('Z', '+00:00'))
                        except (TypeError, ValueError):
                            source_update_at = None
                        except KeyError:
                            continue
                        break
                centralized, was_created = CentralizedRecord.objects.select_for_update().get_or_create(
                    application=collection.application,
                    collection=collection,
                    external_identity=external_identity,
                    defaults={'data': approved, 'content_hash': content_hash, 'source_update_at': source_update_at},
                )
                if was_created:
                    created += 1
                elif centralized.content_hash == content_hash:
                    centralized.last_retrieved_at = timezone.now()
                    centralized.save(update_fields=('last_retrieved_at',))
                    unchanged += 1
                else:
                    centralized.data = approved
                    centralized.content_hash = content_hash
                    centralized.source_update_at = source_update_at
                    centralized.save(update_fields=('data', 'content_hash', 'source_update_at', 'updated_at'))
                    updated += 1
            except (KeyError, ValueError, TypeError, OverflowError):
                rejected += 1
        run.records_retrieved = records_retrieved
        run.records_created = created
        run.records_updated = updated
        run.records_unchanged = unchanged
        run.records_rejected = rejected
        run.status = IngestionRun.Status.SUCCEEDED if rejected == 0 else IngestionRun.Status.PARTIAL
        run.completed_at = timezone.now()
        run.execution_duration_ms = round((time.monotonic() - started) * 1000)
        run.error_details = {} if rejected == 0 else {'category': 'partial_ingestion', 'message': f'{rejected} record(s) rejected.'}
        run.save(update_fields=('records_retrieved', 'records_created', 'records_updated', 'records_unchanged', 'records_rejected', 'status', 'completed_at', 'execution_duration_ms', 'error_details'))
        if run.status == IngestionRun.Status.SUCCEEDED:
            collection.last_successful_ingestion_at = timezone.now()
            collection.save(update_fields=('last_successful_ingestion_at', 'updated_at'))
    return run


def ingest_collection(collection, user, execution_service=None, query_params=None, source_update_path=''):
    error = validate_collection(collection)
    if error:
        return IngestionRun.objects.create(
            application=collection.application,
            collection=collection,
            triggered_by=user,
            status=IngestionRun.Status.BLOCKED,
            error_details={'category': 'collection_blocked', 'message': error},
            completed_at=timezone.now(),
        )

    started = time.monotonic()
    with transaction.atomic():
        collection = DataCollection.objects.select_for_update().select_related(
            'application__provider_definition',
            'operation',
        ).get(pk=collection.pk)
        overlap = IngestionRun.objects.filter(
            collection=collection,
            status=IngestionRun.Status.RUNNING,
        ).exists()
        if overlap:
            run = IngestionRun.objects.create(
                application=collection.application,
                collection=collection,
                triggered_by=user,
                status=IngestionRun.Status.FAILED,
                error_details={'category': 'overlapping_run', 'message': 'An ingestion run is already in progress.'},
                completed_at=timezone.now(),
            )
            return run
        run = IngestionRun.objects.create(
            application=collection.application,
            collection=collection,
            triggered_by=user,
            status=IngestionRun.Status.RUNNING,
        )

    service = execution_service or OperationExecutionService()
    result = service.execute(
        collection.operation,
        input_data={},
        path_params={},
        query_params=query_params or {},
        confirm_write=False,
        dry_run=False,
    )

    if result.execution_status not in {'SUCCEEDED', 'ACCEPTED'}:
        with transaction.atomic():
            run = IngestionRun.objects.select_for_update().get(pk=run.pk)
            run.status = IngestionRun.Status.BLOCKED if result.execution_status == 'BLOCKED' else IngestionRun.Status.FAILED
            run.completed_at = timezone.now()
            run.execution_duration_ms = round((time.monotonic() - started) * 1000)
            run.error_details = {
                'category': result.error_category or 'execution_failed',
                'message': result.error_message or 'External data retrieval failed.',
                'retry_after_seconds': result.retry_after_seconds,
                'http_status_code': result.http_status_code,
            }
            run.save(update_fields=('status', 'completed_at', 'execution_duration_ms', 'error_details'))
        return run

    try:
        response_records = result.response_data
        if collection.response_record_path:
            response_records = _read_path(response_records, collection.response_record_path)
        if not isinstance(response_records, list):
            raise ValueError('The configured response did not contain a record collection.')
    except (KeyError, ValueError, TypeError) as error:
        with transaction.atomic():
            run = IngestionRun.objects.select_for_update().get(pk=run.pk)
            run.status = IngestionRun.Status.FAILED
            run.completed_at = timezone.now()
            run.execution_duration_ms = round((time.monotonic() - started) * 1000)
            run.error_details = {
                'category': 'invalid_response',
                'message': 'The configured response record path did not produce a record collection.',
            }
            run.save(update_fields=('status', 'completed_at', 'execution_duration_ms', 'error_details'))
        return run

    return persist_records(collection, user, response_records, run=run, source_update_path=source_update_path)
