import hashlib
import json

from .models import EntityMapping


def _fingerprint(configuration):
    serialized = json.dumps(
        configuration,
        sort_keys=True,
        separators=(',', ':'),
        ensure_ascii=False,
        allow_nan=False,
    ).encode('utf-8')
    return hashlib.sha256(serialized).hexdigest()


def _operation_snapshot(operation):
    if operation is None:
        return None
    return {
        'id': operation.pk,
        'fingerprint': _fingerprint({
            'application_id': operation.application_id,
            'operation_key': operation.operation_key,
            'name': operation.name,
            'method': operation.method,
            'endpoint_path': operation.endpoint_path,
            'is_active': operation.is_active,
            'request_config': operation.request_config,
            'response_config': operation.response_config,
            'pagination_strategy': operation.pagination_strategy,
            'pagination_config': operation.pagination_config,
            'updated_at': operation.updated_at.isoformat(),
        }),
    }


def _mapping_snapshots(route, *, version):
    if route.entity_mapping_id:
        mappings = [route.entity_mapping]
    else:
        mappings = EntityMapping.objects.filter(
            source_application_id=route.source_application_id,
            destination_application_id=route.destination_application_id,
            is_active=True,
        ).order_by('pk')
    return [
        {
            'id': mapping.pk,
            'fingerprint': _fingerprint({
                'source_application_id': mapping.source_application_id,
                'destination_application_id': mapping.destination_application_id,
                'name': mapping.name,
                'field_mappings': mapping.field_mappings,
                'is_active': mapping.is_active,
                'updated_at': mapping.updated_at.isoformat(),
                **({
                    'source_operation_id': mapping.source_operation_id,
                    'destination_operation_id': mapping.destination_operation_id,
                    'source_operation': _operation_snapshot(mapping.source_operation),
                    'destination_operation': _operation_snapshot(mapping.destination_operation),
                } if version == 3 else {}),
            }),
        }
        for mapping in mappings
    ]


def _application_fingerprint(application, *, version):
    provider = application.provider_definition
    configuration = {
        'id': application.pk,
        'base_url': application.base_url,
        'auth_type': application.auth_type,
        'is_active': application.is_active,
        'request_timeout_ms': application.request_timeout_ms,
        'api_key_header': application.api_key_header,
        'api_key_prefix': application.api_key_prefix,
        'provider_id': application.provider_definition_id,
        'provider_connector_id': provider.connector_id if provider else None,
        'provider_is_active': provider.is_active if provider else None,
    }
    if version == 1:
        configuration.update({
            'access_token_type': application.access_token_type,
            'updated_at': application.updated_at.isoformat(),
        })
    else:
        configuration.update({
            'auth_config': application.auth_config,
            'static_credential_fingerprint': _fingerprint({
                field: getattr(application, field)
                for field in (
                    'api_key',
                    'client_id',
                    'client_secret',
                    'basic_username',
                    'basic_password',
                )
            }),
            'provider_capabilities': provider.capabilities if provider else None,
        })
    return _fingerprint(configuration)


def build_event_configuration_snapshot(route, *, version=2):
    if version not in (1, 2, 3):
        raise ValueError('Unsupported event configuration snapshot version.')
    definition_configuration = {
        'source_application_id': route.source_application_id,
        'destination_application_id': route.destination_application_id,
        'event_type': route.event_type,
        'required_fields': route.required_fields,
        'status': route.status,
        'source_operation_id': route.source_operation_id,
        'destination_operation_id': route.destination_operation_id,
        'entity_mapping_id': route.entity_mapping_id,
        'updated_at': route.updated_at.isoformat(),
    }
    if version == 3:
        definition_configuration.update({
            'synchronization_enabled': route.synchronization_enabled,
            'synchronization_mode': route.synchronization_mode,
            'source_input': route.source_input,
            'source_path_params': route.source_path_params,
            'source_query_params': route.source_query_params,
            'source_records_path': route.source_records_path,
            'source_identity_path': route.source_identity_path,
            'destination_identity_path': route.destination_identity_path,
            'destination_path_parameter': route.destination_path_parameter,
        })
    return {
        'version': version,
        'definition': {
            'id': route.pk,
            'fingerprint': _fingerprint(definition_configuration),
        },
        'source_application': _application_fingerprint(route.source_application, version=version),
        'destination_application': _application_fingerprint(route.destination_application, version=version),
        'source_operation': _operation_snapshot(route.source_operation),
        'destination_operation': _operation_snapshot(route.destination_operation),
        'entity_mappings': _mapping_snapshots(route, version=version),
    }
