

# Create your models here.
import re
from urllib.parse import unquote, urlsplit

from django.conf import settings
from django.core.exceptions import ValidationError
from django.db import models
from django.core.validators import MaxValueValidator, MinValueValidator

from .credentials import decrypt_credential, encrypt_credential, is_encrypted_credential


_SENSITIVE_CONFIGURATION_KEY_PARTS = (
    'authorization',
    'password',
    'secret',
    'token',
    'credential',
    'api_key',
    'apikey',
    'cookie',
)
_ENDPOINT_PARAMETER = re.compile(r'\{([A-Za-z_][A-Za-z0-9_]*)\}')


def is_sensitive_configuration_key(key):
    normalized = str(key).lower().replace('-', '_')
    return any(part in normalized for part in _SENSITIVE_CONFIGURATION_KEY_PARTS)


def validate_non_secret_configuration(value, field_name):
    if not isinstance(value, dict):
        raise ValidationError({field_name: 'Configuration must be a JSON object.'})

    def validate_keys(item):
        if isinstance(item, dict):
            for key, nested in item.items():
                if is_sensitive_configuration_key(key):
                    raise ValidationError({
                        field_name: 'Credentials must use the encrypted application credential fields.'
                    })
                validate_keys(nested)
        elif isinstance(item, list):
            for nested in item:
                validate_keys(nested)

    validate_keys(value)
    return value


def validate_provider_capabilities(value):
    return validate_non_secret_configuration(value, 'capabilities')


def validate_operation_configuration(value):
    return validate_non_secret_configuration(value, 'configuration')


def validate_relative_endpoint_path(value):
    if not isinstance(value, str) or not value.strip():
        raise ValidationError('An endpoint path is required.')

    try:
        parsed = urlsplit(value)
    except ValueError as error:
        raise ValidationError('The endpoint path is invalid.') from error
    decoded_path = unquote(parsed.path)
    segments = decoded_path.split('/')
    endpoint_parameters = _ENDPOINT_PARAMETER.findall(value)
    unmatched_braces = _ENDPOINT_PARAMETER.sub('', value)
    if (
        parsed.scheme
        or parsed.netloc
        or parsed.query
        or parsed.fragment
        or '?' in value
        or '#' in value
        or value.startswith(('/', '\\'))
        or '\\' in value
        or '\\' in decoded_path
        or any(segment in {'.', '..'} for segment in segments)
        or any(ord(char) < 0x20 or ord(char) == 0x7F for char in value)
        or any(ord(char) < 0x20 or ord(char) == 0x7F for char in decoded_path)
        or '{' in unmatched_braces
        or '}' in unmatched_braces
        or len(endpoint_parameters) != len(set(endpoint_parameters))
        or any(is_sensitive_configuration_key(name) for name in endpoint_parameters)
    ):
        raise ValidationError(
            'The endpoint path must be a relative path without a host, query, fragment, or traversal segments.'
        )
    return value


_OAUTH_CONFIGURATION_KEYS = {
    'grant_type',
    'authorization_url',
    'token_url',
    'redirect_uri',
    'scopes',
    'token_expiry_buffer_seconds',
    'client_auth_method',
}
_PAGINATION_COMMON_KEYS = {
    'enabled',
    'data_path',
    'page_size',
    'max_pages',
    'max_records',
    'max_duration_ms',
}
_PAGINATION_STRATEGY_KEYS = {
    'PAGE': {'page_parameter', 'page_size_parameter', 'initial_page'},
    'OFFSET': {'offset_parameter', 'page_size_parameter', 'initial_offset'},
    'CURSOR': {'cursor_parameter', 'next_cursor_path', 'initial_cursor'},
    'LINK': {'next_url_path'},
}
_RESPONSE_CONFIGURATION_KEYS = {
    'data_path',
    'items_path',
    'record_id_path',
    'expected_structure',
    'success_status_codes',
    'completion_condition',
}
_REQUEST_CONFIGURATION_KEYS = {'headers', 'query', 'body'}
_INPUT_PLACEHOLDER = re.compile(
    r'\{\{\s*input\.([A-Za-z_][A-Za-z0-9_]*(?:\.[A-Za-z_][A-Za-z0-9_]*)*)\s*\}\}'
)


def validate_response_configuration(value):
    validate_non_secret_configuration(value, 'response_config')
    if set(value) - _RESPONSE_CONFIGURATION_KEYS:
        raise ValidationError({
            'response_config': 'Response configuration contains unsupported fields.'
        })

    for path_key in ('data_path', 'items_path', 'record_id_path'):
        path = value.get(path_key, '')
        if (
            not isinstance(path, str)
            or len(path) > 500
            or (path and any(not part for part in path.split('.')))
        ):
            raise ValidationError({'response_config': f'The {path_key} response path is invalid.'})

    expected_structure = value.get('expected_structure', [])
    if (
        not isinstance(expected_structure, list)
        or len(expected_structure) > 50
        or any(
            not isinstance(path, str)
            or not path
            or len(path) > 500
            or any(not part for part in path.split('.'))
            for path in expected_structure
        )
        or len(set(expected_structure)) != len(expected_structure)
    ):
        raise ValidationError({
            'response_config': 'Expected response structure must be a list of unique response paths.'
        })

    success_status_codes = value.get('success_status_codes', [])
    if (
        not isinstance(success_status_codes, list)
        or len(success_status_codes) > 20
        or any(
            isinstance(status, bool)
            or not isinstance(status, int)
            or not 200 <= status <= 299
            for status in success_status_codes
        )
        or len(set(success_status_codes)) != len(success_status_codes)
    ):
        raise ValidationError({
            'response_config': 'Success status codes must be unique HTTP 2xx status codes.'
        })

    completion_condition = value.get('completion_condition')
    if completion_condition is not None:
        if (
            not isinstance(completion_condition, dict)
            or set(completion_condition) != {'path', 'equals'}
            or not isinstance(completion_condition.get('path'), str)
            or not completion_condition['path']
            or len(completion_condition['path']) > 500
            or any(not part for part in completion_condition['path'].split('.'))
            or isinstance(completion_condition.get('equals'), (dict, list))
        ):
            raise ValidationError({
                'response_config': 'Completion condition requires a response path and scalar expected value.'
            })
    return value


def validate_operation_request_configuration(value):
    validate_non_secret_configuration(value, 'request_config')
    if set(value) - _REQUEST_CONFIGURATION_KEYS:
        raise ValidationError({
            'request_config': 'Request configuration contains unsupported fields.'
        })
    headers = value.get('headers', {})
    query = value.get('query', {})
    if not isinstance(headers, dict) or not isinstance(query, dict):
        raise ValidationError({
            'request_config': 'Configured headers and query parameters must be JSON objects.'
        })
    if any(
        not isinstance(name, str) or not isinstance(item, (str, int, float, bool))
        for name, item in headers.items()
    ):
        raise ValidationError({
            'request_config': 'Configured header names and values must be strings or scalars.'
        })
    try:
        from .services.http_client import ApplicationConfigurationError, ApplicationHTTPClient

        ApplicationHTTPClient.validate_headers({name: '' for name in headers})
    except ApplicationConfigurationError as error:
        raise ValidationError({
            'request_config': 'A configured header is reserved or invalid.'
        }) from error

    if any(not isinstance(name, str) or not name for name in query):
        raise ValidationError({'request_config': 'Configured query parameter names are invalid.'})
    for item in query.values():
        values = item if isinstance(item, list) else [item]
        if any(isinstance(nested, (dict, list)) for nested in values):
            raise ValidationError({
                'request_config': 'Configured query parameter values must be scalar.'
            })

    def validate_placeholders(item):
        if isinstance(item, dict):
            for nested in item.values():
                validate_placeholders(nested)
        elif isinstance(item, list):
            for nested in item:
                validate_placeholders(nested)
        elif isinstance(item, str):
            matches = list(_INPUT_PLACEHOLDER.finditer(item))
            if ('{{' in item or '}}' in item) and not matches:
                raise ValidationError({
                    'request_config': 'A dynamic placeholder is malformed or unsupported.'
                })
            remainder = _INPUT_PLACEHOLDER.sub('', item)
            if '{{' in remainder or '}}' in remainder:
                raise ValidationError({
                    'request_config': 'A dynamic placeholder is malformed or unsupported.'
                })
            if any(
                is_sensitive_configuration_key(component)
                for match in matches
                for component in match.group(1).split('.')
            ):
                raise ValidationError({
                    'request_config': 'Credentials and token values must be supplied by the authentication engine.'
                })

    validate_placeholders(value)
    return value


def _validate_oauth_url(value, field_name):
    if not isinstance(value, str) or not value:
        raise ValidationError({field_name: 'A complete OAuth URL is required.'})
    try:
        parsed = urlsplit(value)
        parsed.port
    except ValueError as error:
        raise ValidationError({field_name: 'The OAuth URL is invalid.'}) from error
    if (
        parsed.scheme not in ('http', 'https')
        or not parsed.hostname
        or parsed.username
        or parsed.password
        or parsed.query
        or parsed.fragment
        or (not settings.DEBUG and parsed.scheme != 'https')
        or any(ord(char) < 0x20 or ord(char) == 0x7F for char in value)
    ):
        raise ValidationError({
            field_name: 'Use an absolute HTTPS OAuth URL without credentials, query, or fragment.'
        })
    return value


def validate_oauth_configuration(value):
    if not isinstance(value, dict):
        raise ValidationError({'auth_config': 'Authentication configuration must be a JSON object.'})
    unknown_keys = set(value) - _OAUTH_CONFIGURATION_KEYS
    if unknown_keys:
        raise ValidationError({'auth_config': 'Authentication configuration contains unsupported fields.'})
    if not value:
        return value

    grant_type = value.get('grant_type')
    if grant_type not in ('client_credentials', 'authorization_code'):
        raise ValidationError({'auth_config': 'Choose a supported OAuth 2.0 grant type.'})
    _validate_oauth_url(value.get('token_url'), 'auth_config')
    if grant_type == 'authorization_code':
        _validate_oauth_url(value.get('authorization_url'), 'auth_config')
        _validate_oauth_url(value.get('redirect_uri'), 'auth_config')
    scopes = value.get('scopes', [])
    if (
        not isinstance(scopes, list)
        or any(not isinstance(scope, str) or not scope.strip() or ' ' in scope for scope in scopes)
        or len(set(scopes)) != len(scopes)
    ):
        raise ValidationError({'auth_config': 'OAuth scopes must be a list of unique scope names.'})
    buffer_seconds = value.get('token_expiry_buffer_seconds', 30)
    if isinstance(buffer_seconds, bool) or not isinstance(buffer_seconds, int) or not 0 <= buffer_seconds <= 600:
        raise ValidationError({'auth_config': 'Token expiry buffer must be between 0 and 600 seconds.'})
    if value.get('client_auth_method', 'client_secret_basic') not in (
        'client_secret_basic',
        'client_secret_post',
    ):
        raise ValidationError({'auth_config': 'The OAuth client authentication method is unsupported.'})
    return value


def validate_pagination_configuration(strategy, value):
    if not isinstance(value, dict):
        raise ValidationError({'pagination_config': 'Pagination configuration must be a JSON object.'})
    if strategy == 'NONE':
        if value.get('enabled') is True:
            raise ValidationError({'pagination_config': 'Pagination is disabled for the NONE strategy.'})
        return value
    if strategy not in _PAGINATION_STRATEGY_KEYS:
        raise ValidationError({'pagination_strategy': 'Choose a supported pagination strategy.'})
    allowed_keys = _PAGINATION_COMMON_KEYS | _PAGINATION_STRATEGY_KEYS[strategy]
    if set(value) - allowed_keys or value.get('enabled') is not True:
        raise ValidationError({
            'pagination_config': 'Enable pagination explicitly and provide only strategy-supported fields.'
        })
    data_path = value.get('data_path', '')
    if (
        not isinstance(data_path, str)
        or len(data_path) > 500
        or (data_path and any(not part for part in data_path.split('.')))
    ):
        raise ValidationError({'pagination_config': 'The response data path is invalid.'})
    page_size = value.get('page_size', 100)
    max_pages = value.get('max_pages', 50)
    max_records = value.get('max_records', 5000)
    max_duration = value.get('max_duration_ms', 30000)
    if isinstance(page_size, bool) or not isinstance(page_size, int) or not 1 <= page_size <= 1000:
        raise ValidationError({'pagination_config': 'Page size must be between 1 and 1000.'})
    if isinstance(max_pages, bool) or not isinstance(max_pages, int) or not 1 <= max_pages <= 100:
        raise ValidationError({'pagination_config': 'Maximum pages must be between 1 and 100.'})
    if isinstance(max_records, bool) or not isinstance(max_records, int) or not 1 <= max_records <= 10000:
        raise ValidationError({'pagination_config': 'Maximum records must be between 1 and 10000.'})
    if isinstance(max_duration, bool) or not isinstance(max_duration, int) or not 1000 <= max_duration <= 120000:
        raise ValidationError({'pagination_config': 'Maximum duration must be between 1000 and 120000 milliseconds.'})

    parameter_keys = {
        'PAGE': ('page_parameter', 'page_size_parameter'),
        'OFFSET': ('offset_parameter', 'page_size_parameter'),
        'CURSOR': ('cursor_parameter',),
    }.get(strategy, ())
    for key in parameter_keys:
        name = value.get(key)
        normalized_name = name.lower().replace('-', '_') if isinstance(name, str) else ''
        if (
            not isinstance(name, str)
            or not name
            or len(name) > 100
            or any(part in normalized_name for part in (
                'authorization',
                'password',
                'secret',
                'credential',
                'api_key',
                'apikey',
                'cookie',
            ))
        ):
            raise ValidationError({'pagination_config': f'{key} must be a parameter name.'})
    if strategy == 'PAGE' and value['page_parameter'] == value['page_size_parameter']:
        raise ValidationError({'pagination_config': 'Page and page-size parameters must be distinct.'})
    if strategy == 'OFFSET' and value['offset_parameter'] == value['page_size_parameter']:
        raise ValidationError({'pagination_config': 'Offset and page-size parameters must be distinct.'})
    if strategy == 'PAGE':
        initial = value.get('initial_page', 1)
        if isinstance(initial, bool) or not isinstance(initial, int) or initial < 0:
            raise ValidationError({'pagination_config': 'Initial page must be a non-negative integer.'})
    elif strategy == 'OFFSET':
        initial = value.get('initial_offset', 0)
        if isinstance(initial, bool) or not isinstance(initial, int) or initial < 0:
            raise ValidationError({'pagination_config': 'Initial offset must be a non-negative integer.'})
    elif strategy == 'CURSOR':
        initial_cursor = value.get('initial_cursor')
        if initial_cursor is not None and (
            isinstance(initial_cursor, bool)
            or not isinstance(initial_cursor, (str, int, float))
            or (isinstance(initial_cursor, str) and (
                not initial_cursor
                or len(initial_cursor) > 2048
                or any(ord(char) < 0x20 or ord(char) == 0x7F for char in initial_cursor)
            ))
        ):
            raise ValidationError({'pagination_config': 'The initial cursor is invalid.'})
        path = value.get('next_cursor_path')
        if not isinstance(path, str) or not path or len(path) > 500 or any(not part for part in path.split('.')):
            raise ValidationError({'pagination_config': 'A next cursor response path is required.'})
    elif strategy == 'LINK':
        path = value.get('next_url_path')
        if not isinstance(path, str) or not path or len(path) > 500 or any(not part for part in path.split('.')):
            raise ValidationError({'pagination_config': 'A next URL response path is required.'})
    return value


class ProviderDefinition(models.Model):
    connector_id = models.SlugField(max_length=120, unique=True)
    display_name = models.CharField(max_length=160)
    description = models.TextField(blank=True)
    capabilities = models.JSONField(
        default=dict,
        blank=True,
        validators=(validate_provider_capabilities,),
    )
    is_active = models.BooleanField(default=False)
    created_at = models.DateTimeField(auto_now_add=True)
    updated_at = models.DateTimeField(auto_now=True)

    class Meta:
        ordering = ('connector_id',)

    def clean(self):
        super().clean()
        validate_non_secret_configuration(self.capabilities, 'capabilities')

    def __str__(self):
        return self.display_name


class Application(models.Model):

    APPLICATION_CHOICES = [
        ('HRM', 'HRM'),
        ('CRM', 'CRM'),
        ('PROJECT', 'Project Management'),
        ('DIALER', 'Dialer'),
    ]

    APPLICATION_TYPE_CHOICES = [
        ('HRM', 'HRM'),
        ('CRM', 'CRM'),
        ('PROJECT', 'Project Management'),
        ('DIALER', 'Dialer'),
        ('CUSTOM', 'Custom'),
    ]

    AUTH_CHOICES = [
        ('NONE', 'No Authentication'),
        ('API_KEY', 'API Key'),
        ('BASIC', 'Basic Authentication'),
        ('BEARER', 'Bearer Token'),
        ('OAUTH2', 'OAuth 2.0'),
    ]

    STATUS_CHOICES = [
        ('PENDING', 'Pending'),
        ('NOT_CONFIGURED', 'Not configured'),
        ('CONNECTED', 'Connected'),
        ('DISCONNECTED', 'Disconnected'),
        ('ERROR', 'Error'),
    ]

    name = models.CharField(max_length=100, unique=True)

    application_type = models.CharField(
        max_length=20,
        choices=APPLICATION_TYPE_CHOICES,
        default='CUSTOM',
    )

    provider_definition = models.ForeignKey(
        ProviderDefinition,
        on_delete=models.PROTECT,
        null=True,
        blank=True,
        related_name='applications',
    )

    base_url = models.URLField(
        blank=True,
        null=True
    )

    auth_type = models.CharField(
        max_length=20,
        choices=AUTH_CHOICES,
        default='NONE'
    )
    auth_config = models.JSONField(
        default=dict,
        blank=True,
        validators=(validate_oauth_configuration,),
    )

    status = models.CharField(
        max_length=20,
        choices=STATUS_CHOICES,
        default='PENDING'
    )

    description = models.TextField(blank=True)

    api_key = models.TextField(blank=True, default='')
    client_id = models.TextField(blank=True, default='')
    client_secret = models.TextField(blank=True, default='')
    access_token = models.TextField(blank=True, default='')
    refresh_token = models.TextField(blank=True, default='')
    basic_username = models.TextField(blank=True, default='')
    basic_password = models.TextField(blank=True, default='')
    access_token_type = models.CharField(max_length=32, blank=True, default='')
    access_token_expires_at = models.DateTimeField(null=True, blank=True)
    api_key_header = models.CharField(max_length=100, blank=True, default='X-API-Key')
    api_key_prefix = models.CharField(max_length=100, blank=True, default='')
    test_endpoint = models.CharField(max_length=500, blank=True, default='')
    test_method = models.CharField(
        max_length=10,
        choices=[('GET', 'GET'), ('POST', 'POST'), ('PUT', 'PUT'), ('PATCH', 'PATCH'), ('DELETE', 'DELETE')],
        default='GET',
    )
    is_active = models.BooleanField(default=True)
    last_test_at = models.DateTimeField(null=True, blank=True)
    last_test_result = models.CharField(max_length=500, blank=True, default='')
    request_timeout_ms = models.PositiveIntegerField(
        default=5000,
        validators=[MinValueValidator(500), MaxValueValidator(30000)]
    )

    created_at = models.DateTimeField(auto_now_add=True)
    updated_at = models.DateTimeField(auto_now=True)

    CREDENTIAL_FIELDS = (
        'api_key',
        'client_id',
        'client_secret',
        'access_token',
        'refresh_token',
        'basic_username',
        'basic_password',
    )

    def save(self, *args, **kwargs):
        for field_name in self.CREDENTIAL_FIELDS:
            value = getattr(self, field_name)
            if value and not is_encrypted_credential(value):
                setattr(self, field_name, encrypt_credential(value))
        super().save(*args, **kwargs)

    def get_credential(self, field_name):
        if field_name not in self.CREDENTIAL_FIELDS:
            raise ValueError(f'{field_name} is not a supported credential field.')
        return decrypt_credential(getattr(self, field_name))

    def clean(self):
        super().clean()
        validate_oauth_configuration(self.auth_config)
        if self.auth_type != 'OAUTH2' and self.auth_config:
            raise ValidationError({
                'auth_config': 'OAuth configuration is available only for OAuth 2.0 authentication.'
            })

    def get_name_display(self):
        return dict(self.APPLICATION_CHOICES).get(self.name, self.name)

    def __str__(self):
        return self.get_name_display()


class ApiOperation(models.Model):
    class Method(models.TextChoices):
        GET = 'GET', 'GET'
        POST = 'POST', 'POST'
        PUT = 'PUT', 'PUT'
        PATCH = 'PATCH', 'PATCH'
        DELETE = 'DELETE', 'DELETE'

    class PaginationStrategy(models.TextChoices):
        NONE = 'NONE', 'None'
        OFFSET = 'OFFSET', 'Offset'
        PAGE = 'PAGE', 'Page'
        CURSOR = 'CURSOR', 'Cursor'
        LINK = 'LINK', 'Link'

    application = models.ForeignKey(
        Application,
        on_delete=models.PROTECT,
        related_name='api_operations',
    )
    operation_key = models.SlugField(max_length=120)
    name = models.CharField(max_length=160)
    method = models.CharField(max_length=6, choices=Method.choices)
    endpoint_path = models.CharField(
        max_length=500,
        validators=(validate_relative_endpoint_path,),
    )
    is_active = models.BooleanField(default=False)
    request_config = models.JSONField(
        default=dict,
        blank=True,
        validators=(validate_operation_configuration,),
    )
    response_config = models.JSONField(
        default=dict,
        blank=True,
        validators=(validate_operation_configuration,),
    )
    pagination_strategy = models.CharField(
        max_length=10,
        choices=PaginationStrategy.choices,
        default=PaginationStrategy.NONE,
    )
    pagination_config = models.JSONField(
        default=dict,
        blank=True,
        validators=(validate_operation_configuration,),
    )
    created_at = models.DateTimeField(auto_now_add=True)
    updated_at = models.DateTimeField(auto_now=True)

    class Meta:
        ordering = ('application_id', 'operation_key')
        constraints = [
            models.UniqueConstraint(
                fields=('application', 'operation_key'),
                name='unique_application_operation_key',
            ),
        ]
        indexes = [
            models.Index(
                fields=('application', 'is_active'),
                name='api_op_app_active_idx',
            ),
        ]

    def clean(self):
        super().clean()
        validate_relative_endpoint_path(self.endpoint_path)
        validate_operation_request_configuration(self.request_config)
        for field_name in ('response_config', 'pagination_config'):
            validate_non_secret_configuration(getattr(self, field_name), field_name)
        validate_response_configuration(self.response_config)
        validate_pagination_configuration(self.pagination_strategy, self.pagination_config)
        if self.pagination_strategy != self.PaginationStrategy.NONE and self.method != self.Method.GET:
            raise ValidationError({'pagination_strategy': 'Pagination is supported only for GET operations.'})

    def __str__(self):
        return f'{self.application}: {self.operation_key}'


class OAuthAuthorizationState(models.Model):
    application = models.ForeignKey(
        Application,
        on_delete=models.PROTECT,
        related_name='oauth_authorization_states',
    )
    created_by = models.ForeignKey(
        settings.AUTH_USER_MODEL,
        on_delete=models.CASCADE,
        related_name='oauth_authorization_states',
    )
    state_digest = models.CharField(max_length=64, unique=True)
    code_verifier = models.TextField()
    configuration_fingerprint = models.CharField(max_length=64)
    expires_at = models.DateTimeField()
    consumed_at = models.DateTimeField(null=True, blank=True)
    created_at = models.DateTimeField(auto_now_add=True)

    class Meta:
        indexes = [
            models.Index(
                fields=('application', 'expires_at'),
                name='oauth_state_app_expiry_idx',
            ),
        ]

    def save(self, *args, **kwargs):
        if self.code_verifier and not is_encrypted_credential(self.code_verifier):
            self.code_verifier = encrypt_credential(self.code_verifier)
        super().save(*args, **kwargs)

    def get_code_verifier(self):
        return decrypt_credential(self.code_verifier)


class DeletedApplication(models.Model):
    name = models.CharField(max_length=100, unique=True)
    application_id = models.PositiveBigIntegerField()
    deleted_at = models.DateTimeField(auto_now_add=True)

    class Meta:
        ordering = ('-deleted_at',)