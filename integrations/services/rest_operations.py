import json
import re
import time
from collections.abc import Mapping
from dataclasses import dataclass, replace
from urllib.parse import quote

from django.conf import settings
from django.core.exceptions import ValidationError as DjangoValidationError

from event_manager.adapters import DestinationNotConfigured
from integrations.models import (
    ApiOperation,
    is_sensitive_configuration_key,
    validate_operation_request_configuration,
    validate_non_secret_configuration,
)

from .connection_test import authentication_provider_for
from .http_client import (
    ApplicationConfigurationError,
    ApplicationHTTPClient,
    AuthenticationProviderUnavailable,
    ExternalAPIError,
    ExternalAPIHTTPError,
    ExternalAPINetworkError,
    ExternalAPIResponseTooLarge,
    ExternalAPITimeout,
    ExternalAPIsDisabled,
    InvalidExternalAPIResponse,
)
from .pagination import PaginationEngine, PaginationError


GENERIC_REST_CONNECTOR_ID = 'generic-rest'
_PATH_PARAMETER = re.compile(r'\{([A-Za-z_][A-Za-z0-9_]*)\}')
_INPUT_TEMPLATE = re.compile(
    r'\{\{\s*input\.([A-Za-z_][A-Za-z0-9_]*(?:\.[A-Za-z_][A-Za-z0-9_]*)*)\s*\}\}'
)
_HEADER_NAME = re.compile(r"^[!#$%&'*+.^_`|~0-9A-Za-z-]+$")
_REQUEST_CONFIG_KEYS = {'headers', 'query', 'body'}
_WRITE_METHODS = {'POST', 'PUT', 'PATCH', 'DELETE'}


class OperationRequestValidationError(ValueError):
    pass


class OperationNotExecutable(Exception):
    pass


class OperationWriteConfirmationRequired(Exception):
    pass


_SENSITIVE_PREVIEW_KEY_PARTS = (
    'authorization',
    'password',
    'secret',
    'token',
    'credential',
    'api_key',
    'apikey',
    'cookie',
)


def _preview_key_is_sensitive(key):
    normalized = str(key).lower().replace('-', '_')
    return any(part in normalized for part in _SENSITIVE_PREVIEW_KEY_PARTS)


def _sanitize_preview_value(value):
    if isinstance(value, dict):
        return {
            key: '[REDACTED]' if _preview_key_is_sensitive(key) else _sanitize_preview_value(item)
            for key, item in value.items()
        }
    if isinstance(value, list):
        return [_sanitize_preview_value(item) for item in value]
    return value


@dataclass(frozen=True)
class PreparedOperationRequest:
    method: str
    endpoint: str
    preview_endpoint: str
    path_template: str
    headers: dict
    query_params: dict
    body: object
    body_size: int

    def preview(self):
        return {
            'method': self.method,
            'endpoint': self.preview_endpoint,
            'configured_path': self.path_template,
            'query_parameter_names': sorted(self.query_params),
            'query_params': _sanitize_preview_value(self.query_params),
            'header_names': sorted(self.headers, key=str.lower),
            'body_size_bytes': self.body_size,
            'body': (
                _sanitize_preview_value(self.body)
                if isinstance(self.body, (dict, list))
                else ('[REDACTED]' if self.body is not None else None)
            ),
        }


class OperationRequestBuilder:
    def __init__(self, max_body_bytes=None):
        self.max_body_bytes = (
            settings.MAX_REQUEST_BODY_BYTES if max_body_bytes is None else max_body_bytes
        )

    def build(self, operation, *, input_data=None, path_params=None, query_params=None):
        input_data = {} if input_data is None else input_data
        path_params = {} if path_params is None else path_params
        query_params = {} if query_params is None else query_params
        if not isinstance(input_data, dict):
            raise OperationRequestValidationError('Operation input must be a JSON object.')
        if not isinstance(path_params, Mapping) or not isinstance(query_params, Mapping):
            raise OperationRequestValidationError('Path and query parameters must be JSON objects.')

        request_config = operation.request_config
        if not isinstance(request_config, dict) or set(request_config) - _REQUEST_CONFIG_KEYS:
            raise OperationRequestValidationError('The operation request configuration is invalid.')
        try:
            validate_operation_request_configuration(request_config)
        except DjangoValidationError as error:
            raise OperationRequestValidationError(
                'The operation request configuration contains unsupported sensitive fields.'
            ) from error

        configured_path = operation.endpoint_path
        if not isinstance(configured_path, str):
            raise OperationRequestValidationError('The operation endpoint path is invalid.')
        path_names = _PATH_PARAMETER.findall(configured_path)
        if len(path_names) != len(set(path_names)):
            raise OperationRequestValidationError('The operation path contains a duplicate parameter.')
        if set(path_params) != set(path_names):
            raise OperationRequestValidationError(
                'Provide exactly the path parameters declared by the operation.'
            )
        endpoint = _PATH_PARAMETER.sub(
            lambda match: quote(
                self._path_value(path_params[match.group(1)]),
                safe='-._~',
            ),
            configured_path,
        )
        if '{' in endpoint or '}' in endpoint:
            raise OperationRequestValidationError('The operation path contains an invalid placeholder.')
        preview_endpoint = _PATH_PARAMETER.sub(
            lambda match: (
                '[REDACTED]'
                if _preview_key_is_sensitive(match.group(1))
                else quote(self._path_value(path_params[match.group(1)]), safe='-._~')
            ),
            configured_path,
        )

        configured_headers = request_config.get('headers', {})
        configured_query = request_config.get('query', {})
        if not isinstance(configured_headers, dict) or not isinstance(configured_query, dict):
            raise OperationRequestValidationError('Configured headers and query parameters must be objects.')
        headers = self._build_headers(configured_headers, input_data)
        query = self._build_query(configured_query, query_params, input_data)

        if 'body' in request_config:
            body = self._render_value(request_config['body'], input_data)
        elif operation.method.upper() in _WRITE_METHODS:
            body = input_data or None
        else:
            body = None
        body_size = self._body_size(body)
        if body_size > self.max_body_bytes:
            raise OperationRequestValidationError('The operation request body exceeds the size limit.')

        return PreparedOperationRequest(
            method=operation.method.upper(),
            endpoint=endpoint,
            preview_endpoint=preview_endpoint,
            path_template=configured_path,
            headers=headers,
            query_params=query,
            body=body,
            body_size=body_size,
        )

    @staticmethod
    def _path_value(value):
        if (
            value is None
            or isinstance(value, bool)
            or not isinstance(value, (str, int, float))
            or not str(value)
            or '\\' in str(value)
            or any(part in {'.', '..'} for part in str(value).split('/'))
            or any(ord(char) < 0x20 or ord(char) == 0x7F for char in str(value))
        ):
            raise OperationRequestValidationError('A path parameter value is invalid.')
        return str(value)

    def _render_value(self, value, input_data):
        if isinstance(value, dict):
            return {key: self._render_value(item, input_data) for key, item in value.items()}
        if isinstance(value, list):
            return [self._render_value(item, input_data) for item in value]
        if not isinstance(value, str):
            return value

        matches = list(_INPUT_TEMPLATE.finditer(value))
        if not matches:
            if '{{' in value or '}}' in value:
                raise OperationRequestValidationError('An operation template is malformed or unsupported.')
            return value

        if len(matches) == 1 and matches[0].span() == (0, len(value)):
            return self._input_value(input_data, matches[0].group(1))

        result = []
        cursor = 0
        for match in matches:
            result.append(value[cursor:match.start()])
            replacement = self._input_value(input_data, match.group(1))
            if replacement is None or isinstance(replacement, (dict, list)):
                raise OperationRequestValidationError(
                    'Embedded operation templates must resolve to scalar values.'
                )
            result.append(str(replacement))
            cursor = match.end()
        result.append(value[cursor:])
        rendered = ''.join(result)
        if '{{' in rendered or '}}' in rendered:
            raise OperationRequestValidationError('An operation template is malformed or unsupported.')
        return rendered

    @staticmethod
    def _input_value(input_data, path):
        value = input_data
        for component in path.split('.'):
            if not isinstance(value, dict) or component not in value:
                raise OperationRequestValidationError('An operation template references missing input.')
            value = value[component]
        return value

    def _build_headers(self, configured_headers, input_data):
        headers = {}
        seen = set()
        for name, value in configured_headers.items():
            if not isinstance(name, str) or not _HEADER_NAME.fullmatch(name):
                raise OperationRequestValidationError('A configured request header name is invalid.')
            if name.lower() in seen:
                raise OperationRequestValidationError('Configured request headers cannot be duplicated.')
            seen.add(name.lower())
            value = self._render_value(value, input_data)
            if not isinstance(value, (str, int, float, bool)):
                raise OperationRequestValidationError('Configured request header values must be scalar.')
            headers[name] = str(value)
        return headers

    def _build_query(self, configured_query, query_params, input_data):
        result = {}
        for name, value in configured_query.items():
            if not isinstance(name, str) or not name:
                raise OperationRequestValidationError('A configured query parameter name is invalid.')
            result[name] = self._render_value(value, input_data)
        for name, value in query_params.items():
            if not isinstance(name, str) or not name or is_sensitive_configuration_key(name):
                raise OperationRequestValidationError('A query parameter name is invalid.')
            result[name] = value
        for name, value in result.items():
            values = value if isinstance(value, list) else [value]
            if any(
                item is not None and (
                    isinstance(item, (dict, list))
                    or not isinstance(item, (str, int, float, bool))
                )
                for item in values
            ):
                raise OperationRequestValidationError('Query parameter values must be scalar.')
        return result

    @staticmethod
    def _body_size(body):
        if body is None:
            return 0
        try:
            return len(json.dumps(body, separators=(',', ':'), allow_nan=False).encode('utf-8'))
        except (TypeError, ValueError) as error:
            raise OperationRequestValidationError('The operation request body is not valid JSON.') from error


@dataclass(frozen=True)
class OperationExecutionResult:
    operation_id: int
    operation_identifier: str
    application_id: int
    operation_method: str
    execution_status: str
    http_status_code: int | None
    execution_duration_ms: int
    response_data: object = None
    error_category: str | None = None
    error_message: str | None = None
    retry_eligible: bool = False
    retry_after_seconds: int | None = None
    delivery_confirmed: bool = False
    business_completion_observed: bool = False
    preview: bool = False
    request_preview: dict | None = None

    def as_dict(self, *, include_response_data=False):
        response_data = self.response_data
        if include_response_data and response_data is not None:
            response_data = _sanitize_preview_value(response_data)
            try:
                serialized = json.dumps(response_data, separators=(',', ':'), ensure_ascii=False)
            except (TypeError, ValueError):
                serialized = str(response_data)
            if len(serialized.encode('utf-8')) > 1024 * 1024:
                response_data = {'truncated': True, 'preview': serialized[:1024 * 1024]}
        return {
            'operation_id': self.operation_id,
            'operation_identifier': self.operation_identifier,
            'application_id': self.application_id,
            'execution_status': self.execution_status,
            'http_status_code': self.http_status_code,
            'execution_duration_ms': self.execution_duration_ms,
            'response_data': response_data if include_response_data else None,
            'error': (
                {'category': self.error_category, 'message': self.error_message}
                if self.error_category
                else None
            ),
            'retry_eligible': self.retry_eligible,
            'delivery_confirmed': self.delivery_confirmed,
            'business_completion_observed': self.business_completion_observed,
            'delivery_confirmation_state': (
                'NOT_APPLICABLE'
                if self.preview or self.operation_method == 'GET'
                else 'VERIFIED'
                if self.delivery_confirmed
                else 'UNCONFIRMED'
            ),
            'preview': self.preview,
            'request_preview': self.request_preview,
        }


class GenericRESTConnector:
    def __init__(self, application, *, client_factory=None):
        self.application = application
        self.client_factory = client_factory or ApplicationHTTPClient
        self.request_builder = OperationRequestBuilder()

    def deliver(self, *, event, payload, idempotency_key):
        raise DestinationNotConfigured(
            'The generic REST connector is registered for explicit operation execution only.'
        )

    def execute_operation(
        self,
        operation,
        *,
        input_data=None,
        path_params=None,
        query_params=None,
        dry_run=False,
        confirm_write=False,
    ):
        if operation.application_id != self.application.pk:
            raise OperationNotExecutable('The operation does not belong to this application.')
        if not self.application.is_active:
            raise OperationNotExecutable(
                'The application is disconnected. Reconnect it before executing external operations.'
            )
        provider = self.application.provider_definition
        if (
            not self.application.is_active
            or provider is None
            or not provider.is_active
            or not operation.is_active
        ):
            raise OperationNotExecutable('The application, provider, and operation must all be active.')

        prepared = self.request_builder.build(
            operation,
            input_data=input_data,
            path_params=path_params,
            query_params=query_params,
        )
        pagination = PaginationEngine()
        try:
            prepared = replace(
                prepared,
                query_params=pagination.initial_params(operation, prepared.query_params),
            )
        except PaginationError as error:
            raise OperationRequestValidationError(str(error)) from error
        validator = ApplicationHTTPClient(self.application)
        try:
            validator.validate_endpoint(prepared.endpoint, params=prepared.query_params)
            validator.validate_headers(prepared.headers)
        except ApplicationConfigurationError as error:
            raise OperationRequestValidationError(
                'The configured API base URL or operation path is invalid.'
            ) from error
        started = time.monotonic()
        if dry_run:
            return self._result(
                operation,
                'PREVIEW',
                started,
                preview=True,
                request_preview=prepared.preview(),
            )

        if operation.method.upper() in _WRITE_METHODS and confirm_write is not True:
            raise OperationWriteConfirmationRequired(
                'Write operations require confirm_write=true.'
            )
        if not settings.EXTERNAL_APPLICATION_APIS_ENABLED:
            return self._result(
                operation,
                'BLOCKED',
                started,
                error_category='external_api_disabled',
                error_message='External API execution is disabled.',
            )

        try:
            auth_provider = authentication_provider_for(self.application)
            if auth_provider is None:
                raise AuthenticationProviderUnavailable(
                    'The configured authentication type is unsupported.'
                )
            client = self.client_factory(self.application, auth_provider=auth_provider)
            request_kwargs = {
                'headers': prepared.headers,
                'params': prepared.query_params,
            }
            if prepared.body is not None:
                request_kwargs['json'] = prepared.body
            response_data = client.request(
                prepared.method,
                prepared.endpoint,
                **request_kwargs,
            )
            status_code = client.last_http_status
            retry_after = getattr(client, 'last_response_headers', {}).get('Retry-After')
            try:
                retry_after_seconds = max(0, min(3600, int(retry_after))) if retry_after else None
            except (TypeError, ValueError):
                retry_after_seconds = None
            response_config = operation.response_config
            expected_status_codes = response_config.get('success_status_codes', [])
            if expected_status_codes and status_code not in expected_status_codes:
                return self._result(
                    operation,
                    'FAILED',
                    started,
                    http_status_code=status_code,
                    error_category='response_status',
                    error_message='The external service returned an unexpected success status.',
                    retry_after_seconds=retry_after_seconds,
                )
            if status_code != 202 and any(
                not self._path_exists(response_data, path)
                for path in response_config.get('expected_structure', [])
            ):
                return self._result(
                    operation,
                    'FAILED',
                    started,
                    http_status_code=status_code,
                    error_category='invalid_response',
                    error_message='The external service response did not match the configured structure.',
                )
            completion_condition = response_config.get('completion_condition')
            completion_observed = bool(
                completion_condition
                and self._path_exists(response_data, completion_condition['path'])
                and PaginationEngine._extract(response_data, completion_condition['path'])
                == completion_condition['equals']
            )
            response_data = pagination.execute(
                client,
                operation,
                endpoint=prepared.endpoint,
                initial_params=prepared.query_params,
                first_response=response_data,
                started_at=started,
            )
            if operation.pagination_strategy == ApiOperation.PaginationStrategy.NONE:
                data_path = response_config.get('data_path', '')
                if data_path:
                    if not self._path_exists(response_data, data_path):
                        return self._result(
                            operation,
                            'FAILED',
                            started,
                            http_status_code=status_code,
                            error_category='invalid_response',
                            error_message='The configured response data path was not present.',
                        )
                    response_data = PaginationEngine._extract(response_data, data_path)
        except PaginationError:
            return self._result(
                operation,
                'FAILED',
                started,
                http_status_code=getattr(locals().get('client'), 'last_http_status', None),
                error_category='pagination',
                error_message='The paginated response could not be completed within the configured limits.',
            )
        except AuthenticationProviderUnavailable:
            return self._result(
                operation,
                'FAILED',
                started,
                error_category='authentication',
                error_message='Application authentication is unavailable.',
                retry_eligible=False,
            )
        except ExternalAPIsDisabled:
            return self._result(
                operation,
                'BLOCKED',
                started,
                error_category='external_api_disabled',
                error_message='External API execution is disabled.',
            )
        except ApplicationConfigurationError:
            return self._result(
                operation,
                'FAILED',
                started,
                http_status_code=getattr(locals().get('client'), 'last_http_status', None),
                error_category='configuration',
                error_message='External request configuration was rejected.',
            )
        except ExternalAPIHTTPError as error:
            return self._result(
                operation,
                'FAILED',
                started,
                http_status_code=error.status_code,
                error_category='http_error',
                error_message='The external service returned an HTTP error.',
                retry_eligible=(
                    operation.method.upper() == ApiOperation.Method.GET
                    and error.status_code is not None
                    and 500 <= error.status_code <= 599
                ),
            )
        except ExternalAPITimeout:
            return self._result(
                operation,
                'FAILED',
                started,
                http_status_code=getattr(locals().get('client'), 'last_http_status', None),
                error_category='timeout',
                error_message='The external request timed out.',
                retry_eligible=operation.method.upper() == ApiOperation.Method.GET,
            )
        except ExternalAPIResponseTooLarge:
            return self._result(
                operation,
                'FAILED',
                started,
                http_status_code=getattr(locals().get('client'), 'last_http_status', None),
                error_category='response_too_large',
                error_message='The external response exceeded the size limit.',
            )
        except InvalidExternalAPIResponse:
            return self._result(
                operation,
                'FAILED',
                started,
                http_status_code=getattr(locals().get('client'), 'last_http_status', None),
                error_category='invalid_response',
                error_message='The external service returned an invalid response.',
            )
        except ExternalAPINetworkError:
            return self._result(
                operation,
                'FAILED',
                started,
                http_status_code=getattr(locals().get('client'), 'last_http_status', None),
                error_category='network_error',
                error_message='The external request failed.',
                retry_eligible=operation.method.upper() == ApiOperation.Method.GET,
            )
        except ExternalAPIError:
            return self._result(
                operation,
                'FAILED',
                started,
                http_status_code=getattr(locals().get('client'), 'last_http_status', None),
                error_category='external_api_error',
                error_message='The external request could not be completed safely.',
            )

        status_code = client.last_http_status
        return self._result(
            operation,
            'ACCEPTED' if status_code == 202 else 'SUCCEEDED',
            started,
            http_status_code=status_code,
            response_data=response_data,
            business_completion_observed=completion_observed,
        )

    @staticmethod
    def _path_exists(value, path):
        current = value
        for component in path.split('.'):
            if isinstance(current, dict) and component in current:
                current = current[component]
            elif isinstance(current, list) and component.isdecimal() and int(component) < len(current):
                current = current[int(component)]
            else:
                return False
        return True

    @staticmethod
    def _result(
        operation,
        status,
        started,
        *,
        http_status_code=None,
        response_data=None,
        error_category=None,
        error_message=None,
        retry_eligible=False,
        business_completion_observed=False,
        preview=False,
        request_preview=None,
        retry_after_seconds=None,
    ):
        return OperationExecutionResult(
            operation_id=operation.pk,
            operation_identifier=operation.operation_key,
            application_id=operation.application_id,
            operation_method=operation.method.upper(),
            execution_status=status,
            http_status_code=http_status_code,
            execution_duration_ms=round((time.monotonic() - started) * 1000),
            response_data=response_data,
            error_category=error_category,
            error_message=error_message,
            retry_eligible=retry_eligible,
            retry_after_seconds=retry_after_seconds,
            business_completion_observed=business_completion_observed,
            preview=preview,
            request_preview=request_preview,
        )


class OperationExecutionService:
    def __init__(self, connector_registry=None):
        if connector_registry is None:
            from event_manager.adapters import destination_adapter_registry

            connector_registry = destination_adapter_registry
        self.connector_registry = connector_registry

    def execute(self, operation, **options):
        connector = self.connector_registry.resolve_operation(operation.application)
        execute_operation = getattr(connector, 'execute_operation', None)
        if not callable(execute_operation):
            raise DestinationNotConfigured(
                'The configured connector does not support explicit API operation execution.'
            )
        return execute_operation(operation, **options)
