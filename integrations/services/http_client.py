import logging
import time
from collections.abc import Mapping
import re
from urllib.parse import urlencode, urljoin, urlsplit
import requests
from django.conf import settings
from integrations.contracts import AuthenticationProvider, AuthenticationProviderResolver
from .safe_http import (
    PinnedAddressHTTPAdapter,
    UnsafeDestinationError,
    canonical_hostname,
    resolve_safe_address,
)
logger = logging.getLogger(__name__)
MAX_REDIRECTS = 5
MAX_RESPONSE_BYTES = 5 * 1024 * 1024
MAX_REQUEST_HEADER_BYTES = 64 * 1024
MAX_REQUEST_URL_BYTES = 8192
_HEADER_NAME_PATTERN = re.compile(r"^[!#$%&'*+.^_`|~0-9A-Za-z-]+$")
_RESERVED_HEADERS = {
    'authorization',
    'connection',
    'content-length',
    'content-type',
    'cookie',
    'host',
    'proxy-authorization',
    'proxy-connection',
    'set-cookie',
    'transfer-encoding',
}


class ExternalAPIError(Exception):
    pass


class ExternalAPIsDisabled(ExternalAPIError):
    pass


class ApplicationConfigurationError(ExternalAPIError):
    pass


class AuthenticationProviderUnavailable(ExternalAPIError):
    pass


class InvalidExternalAPIResponse(ExternalAPIError):
    pass


class ExternalAPIHTTPError(ExternalAPIError):
    def __init__(self, status_code):
        super().__init__('The external application returned an HTTP error.')
        self.status_code = status_code


class ExternalAPITimeout(ExternalAPIError):
    pass


class ExternalAPIResponseTooLarge(ExternalAPIError):
    pass


class ExternalAPINetworkError(ExternalAPIError):
    pass


def validate_json_response(response):
    if response.status_code == 204 or not response.content:
        return None
    try:
        return response.json()
    except ValueError as error:
        raise InvalidExternalAPIResponse('The external application returned invalid JSON.') from error
class ApplicationHTTPClient:
    def __init__(
        self,
        application,
        session=None,
        auth_provider: AuthenticationProvider | None = None,
        auth_provider_registry: AuthenticationProviderResolver | None = None,
        response_validator=None,
        address_resolver=None,
    ):
        if auth_provider is not None and auth_provider_registry is not None:
            raise ApplicationConfigurationError(
                'Configure either an authentication provider or a provider registry, not both.'
            )
        self.application = application
        self.session = session if session is not None else requests.Session()
        self.address_resolver = address_resolver
        if isinstance(self.session, requests.Session):
            self.session.trust_env = False
            adapter = PinnedAddressHTTPAdapter(
                address_resolver,
            )
            self.session.mount('http://', adapter)
            self.session.mount('https://', adapter)
        self.auth_provider = auth_provider
        self.auth_provider_registry = auth_provider_registry
        self.response_validator = response_validator or validate_json_response
        self.last_http_status = None
        self.last_response_headers = {}

    @staticmethod
    def _origin(parsed):
        hostname = canonical_hostname(parsed.hostname or '')
        port = parsed.port or (443 if parsed.scheme == 'https' else 80)
        return parsed.scheme.lower(), hostname, port

    def _validate_destination(self, url, expected_origin=None):
        parsed = urlsplit(url)
        if (
            parsed.scheme.lower() not in ('http', 'https')
            or not parsed.hostname
            or parsed.username
            or parsed.password
            or parsed.fragment
        ):
            raise ApplicationConfigurationError(
                'The destination must be an absolute HTTP or HTTPS URL without credentials or a fragment.'
            )
        try:
            origin = self._origin(parsed)
        except ValueError as error:
            raise ApplicationConfigurationError('The destination URL contains an invalid port.') from error
        if expected_origin is not None and origin != expected_origin:
            raise ApplicationConfigurationError(
                'Redirects must remain on the configured application origin.'
            )
        if not settings.DEBUG and parsed.scheme.lower() != 'https':
            raise ApplicationConfigurationError(
                'External application requests must use HTTPS outside debug mode.'
            )
        try:
            resolve_safe_address(
                origin[1],
                origin[2],
                self.address_resolver,
            )
        except UnsafeDestinationError as error:
            raise ApplicationConfigurationError(str(error)) from error
        return parsed

    def _url_for(self, endpoint):
        base_url = self.application.base_url
        if not base_url:
            raise ApplicationConfigurationError('An API base URL has not been configured.')
        base = urlsplit(base_url)
        if base.scheme not in ('http', 'https') or not base.hostname or base.username or base.password:
            raise ApplicationConfigurationError('The API base URL must be an absolute HTTP or HTTPS URL.')
        try:
            base.port
        except ValueError as error:
            raise ApplicationConfigurationError('The API base URL contains an invalid port.') from error
        if base.query or base.fragment:
            raise ApplicationConfigurationError(
                'The API base URL must not contain a query string or fragment.'
            )
        if not isinstance(endpoint, str) or not endpoint.strip():
            raise ApplicationConfigurationError('A documented relative endpoint path is required.')
        target = urlsplit(endpoint)
        if target.scheme or target.netloc or endpoint.startswith('//'):
            raise ApplicationConfigurationError('External API endpoints must be relative to the configured base URL.')
        url = urljoin(base_url.rstrip('/') + '/', endpoint.lstrip('/'))
        destination = urlsplit(url)
        if (destination.scheme, destination.netloc.lower()) != (base.scheme, base.netloc.lower()):
            raise ApplicationConfigurationError('The endpoint path cannot change the configured API host.')
        return url

    def validate_endpoint(self, endpoint, *, params=None):
        """Validate a relative endpoint without resolving DNS or making a request."""
        url = self._url_for(endpoint)
        try:
            prepared_url = requests.Request('GET', url, params=params).prepare().url
        except (TypeError, ValueError, requests.RequestException) as error:
            raise ApplicationConfigurationError('The external request URL is invalid.') from error
        if len(prepared_url.encode('utf-8')) > MAX_REQUEST_URL_BYTES:
            raise ApplicationConfigurationError('The external API request URL is too long.')
        return url

    def _auth_headers(self):
        if self.application.auth_type == 'NONE':
            return {}
        provider = self.auth_provider
        if provider is None and self.auth_provider_registry is not None:
            provider = self.auth_provider_registry.provider_for(self.application)
        if provider is None:
            raise AuthenticationProviderUnavailable(
                'An authentication provider cannot be selected until the application API documentation is available.'
            )
        headers = provider.headers_for(self.application)
        if not isinstance(headers, Mapping) or any(
            not isinstance(name, str) or not isinstance(value, str)
            for name, value in headers.items()
        ):
            raise ApplicationConfigurationError('The authentication provider returned invalid headers.')
        return dict(headers)

    @staticmethod
    def _merge_headers(auth_headers, extra_headers):
        if not isinstance(extra_headers, Mapping) or any(
            not isinstance(name, str) or not isinstance(value, str)
            for name, value in extra_headers.items()
        ):
            raise ApplicationConfigurationError('Request headers must be a mapping of strings.')
        result = {}
        names = {}
        header_bytes = 0
        for is_auth, source in ((True, auth_headers), (False, extra_headers)):
            for name, value in source.items():
                lower_name = name.lower()
                if not _HEADER_NAME_PATTERN.fullmatch(name):
                    raise ApplicationConfigurationError('A request header name is invalid.')
                if (
                    (lower_name in _RESERVED_HEADERS and not (is_auth and lower_name == 'authorization'))
                    or lower_name.startswith('proxy-')
                    or any(ord(char) < 0x20 or ord(char) == 0x7F for char in value)
                ):
                    if lower_name == 'host':
                        raise ApplicationConfigurationError(
                            'The Host header is managed by the secure HTTP client.'
                        )
                    raise ApplicationConfigurationError('A request header is reserved or invalid.')
                if lower_name in names:
                    raise ApplicationConfigurationError(
                        'Request headers cannot override authentication or duplicate another header.'
                    )
                names[lower_name] = name
                result[name] = value
                header_bytes += len(name.encode('utf-8')) + len(value.encode('utf-8'))
                if header_bytes > MAX_REQUEST_HEADER_BYTES:
                    raise ApplicationConfigurationError('The external request headers exceed the size limit.')
        return result

    @classmethod
    def validate_headers(cls, headers):
        return cls._merge_headers({}, headers)

    @staticmethod
    def _response_content(response):
        response_headers = getattr(response, 'headers', {})
        content_length = (
            response_headers.get('Content-Length')
            if isinstance(response_headers, Mapping)
            else None
        )
        if content_length is not None:
            try:
                if int(content_length) > MAX_RESPONSE_BYTES:
                    response.close()
                    raise ExternalAPIResponseTooLarge(
                        'The external application response exceeded the size limit.'
                    )
            except ValueError:
                response.close()
                raise InvalidExternalAPIResponse(
                    'The external application returned an invalid response length.'
                ) from None

        if isinstance(response, requests.Response):
            chunks = []
            total = 0
            try:
                for chunk in response.iter_content(chunk_size=64 * 1024):
                    if not chunk:
                        continue
                    total += len(chunk)
                    if total > MAX_RESPONSE_BYTES:
                        raise ExternalAPIResponseTooLarge(
                            'The external application response exceeded the size limit.'
                        )
                    chunks.append(chunk)
            finally:
                response.close()
            response._content = b''.join(chunks)
            response._content_consumed = True
        content = response.content
        if len(content) > MAX_RESPONSE_BYTES:
            raise ExternalAPIResponseTooLarge(
                'The external application response exceeded the size limit.'
            )
        return content

    def _request_url(
        self,
        method,
        url,
        *,
        response_validator=None,
        auth_headers=None,
        expected_origin=None,
        allow_form=False,
        follow_read_redirects=True,
        allow_http_error_response=False,
        **kwargs,
    ):
        if not settings.EXTERNAL_APPLICATION_APIS_ENABLED:
            raise ExternalAPIsDisabled(
                'External application API requests are disabled until documentation and credentials are configured.'
            )
        method = str(method).upper()
        if method not in {'GET', 'POST', 'PUT', 'PATCH', 'DELETE'}:
            raise ApplicationConfigurationError('The HTTP method is not supported.')
        timeout_ms = self.application.request_timeout_ms
        if not isinstance(timeout_ms, int) or not 500 <= timeout_ms <= 30000:
            raise ApplicationConfigurationError('Configure a request timeout between 500 and 30000 milliseconds.')
        for unsupported_key in ('auth', 'cookies', 'files'):
            if kwargs.get(unsupported_key) is not None:
                raise ApplicationConfigurationError(
                    'Authentication overrides, cookies, and multipart bodies are not permitted.'
                )
        for body_key in ('json', 'data'):
            body = kwargs.get(body_key)
            if body is None:
                continue
            try:
                if body_key == 'json':
                    body_size = len(
                        requests.models.complexjson.dumps(body, allow_nan=False).encode('utf-8')
                    )
                elif isinstance(body, str):
                    body_size = len(body.encode('utf-8'))
                elif isinstance(body, (bytes, bytearray)):
                    body_size = len(body)
                elif (
                    body_key == 'data'
                    and allow_form
                    and isinstance(body, Mapping)
                    and all(isinstance(key, str) and isinstance(value, str) for key, value in body.items())
                ):
                    body_size = len(urlencode(body).encode('utf-8'))
                else:
                    raise ApplicationConfigurationError(
                        'External request bodies must be bounded JSON, text, or bytes.'
                    )
            except (TypeError, ValueError) as error:
                raise ApplicationConfigurationError('The external request body is invalid.') from error
            if body_size > settings.MAX_REQUEST_BODY_BYTES:
                raise ApplicationConfigurationError('The external request body exceeds the size limit.')
        extra_headers = kwargs.pop('headers', {})
        request_headers = self._merge_headers(auth_headers or {}, extra_headers)
        if kwargs.pop('proxies', None):
            raise ApplicationConfigurationError('Proxies are not permitted for external application requests.')
        kwargs.pop('allow_redirects', None)
        verify = kwargs.pop('verify', True)
        if verify is not True and not (isinstance(verify, str) and verify.strip()):
            raise ApplicationConfigurationError('TLS certificate verification cannot be disabled.')
        if expected_origin is None:
            expected_origin = self._origin(urlsplit(url))
        params = kwargs.get('params')
        try:
            prepared_url = requests.Request(method, url, params=params).prepare().url
        except (TypeError, ValueError, requests.RequestException) as error:
            raise ApplicationConfigurationError('The external request URL is invalid.') from error
        if len(prepared_url.encode('utf-8')) > MAX_REQUEST_URL_BYTES:
            raise ApplicationConfigurationError('The external API request URL is too long.')
        start = time.monotonic()
        try:
            current_url = url
            for redirect_count in range(MAX_REDIRECTS + 1):
                self._validate_destination(current_url, expected_origin=expected_origin)
                response = self.session.request(
                    method,
                    current_url,
                    headers=request_headers,
                    timeout=(timeout_ms / 1000, timeout_ms / 1000),
                    verify=verify,
                    allow_redirects=False,
                    stream=True,
                    **kwargs,
                )
                self.last_http_status = getattr(response, 'status_code', None)
                response_headers = getattr(response, 'headers', {}) or {}
                self.last_response_headers = dict(response_headers) if isinstance(response_headers, Mapping) else {}
                if response.status_code not in {301, 302, 303, 307, 308}:
                    break
                response.close()
                if method not in {'GET', 'HEAD'} or not follow_read_redirects:
                    raise ExternalAPIError('Write requests are not allowed to follow redirects.')
                location = response.headers.get('Location')
                if not location:
                    raise ExternalAPIError('The external application returned a redirect without a destination.')
                if redirect_count >= MAX_REDIRECTS:
                    raise ExternalAPIError('The external application exceeded the redirect limit.')
                next_url = urljoin(current_url, location)
                self._validate_destination(next_url, expected_origin=expected_origin)
                current_url = next_url
                kwargs.pop('params', None)
            else:
                raise ExternalAPIError('The external application exceeded the redirect limit.')
            if not allow_http_error_response:
                response.raise_for_status()
            if (
                not allow_http_error_response
                and (not isinstance(response.status_code, int) or not 200 <= response.status_code < 300)
            ):
                status_code = response.status_code if isinstance(response.status_code, int) else None
                response.close()
                raise ExternalAPIHTTPError(status_code)
        except UnsafeDestinationError as error:
            logger.warning(
                'External application destination failed address validation',
                extra={'application': self.application.name, 'method': method},
            )
            raise ApplicationConfigurationError(str(error)) from error
        except ExternalAPIResponseTooLarge:
            raise
        except requests.Timeout as error:
            logger.warning(
                'External application request timed out',
                extra={'application': self.application.name, 'method': method},
            )
            raise ExternalAPITimeout('The external application request timed out.') from error
        except requests.HTTPError as error:
            status_code = error.response.status_code if error.response is not None else None
            self.last_http_status = status_code
            if error.response is not None:
                error.response.close()
            logger.warning(
                'External application returned an HTTP error',
                extra={
                    'application': self.application.name,
                    'method': method,
                    'status_code': status_code,
                },
            )
            raise ExternalAPIHTTPError(status_code) from error
        except requests.RequestException as error:
            logger.warning(
                'External application request failed',
                extra={'application': self.application.name, 'method': method},
            )
            raise ExternalAPINetworkError('The external application request failed.') from error
        try:
            self._response_content(response)
            result = (response_validator or self.response_validator)(response)
        except InvalidExternalAPIResponse:
            logger.warning(
                'External application returned an invalid response',
                extra={
                    'application': self.application.name,
                    'method': method,
                    'status_code': response.status_code,
                },
            )
            raise
        except requests.Timeout as error:
            logger.warning(
                'External application response timed out',
                extra={'application': self.application.name, 'method': method},
            )
            raise ExternalAPITimeout('The external application request timed out.') from error
        except requests.RequestException as error:
            logger.warning(
                'External application response could not be read',
                extra={'application': self.application.name, 'method': method},
            )
            raise ExternalAPINetworkError('The external application request failed.') from error
        logger.info(
            'External application request completed',
            extra={
                'application': self.application.name,
                'method': method,
                'status_code': response.status_code,
                'elapsed_ms': round((time.monotonic() - start) * 1000),
            },
        )
        return result

    def request(self, method, endpoint, *, response_validator=None, **kwargs):
        url = self.validate_endpoint(endpoint, params=kwargs.get('params'))
        return self._request_url(
            method,
            url,
            response_validator=response_validator,
            auth_headers=self._auth_headers(),
            **kwargs,
        )

    def request_configured_token_endpoint(
        self,
        *,
        data,
        headers=None,
        response_validator=None,
        allow_http_error_response=False,
    ):
        """Send a non-redirecting form request to this application's configured token URL."""
        auth_config = getattr(self.application, 'auth_config', {})
        url = auth_config.get('token_url') if isinstance(auth_config, Mapping) else None
        if not isinstance(url, str) or not url:
            raise ApplicationConfigurationError('An OAuth token endpoint has not been configured.')
        return self._request_url(
            'POST',
            url,
            data=data,
            headers={'Accept': 'application/json'},
            auth_headers=headers or {},
            expected_origin=self._origin(urlsplit(url)),
            allow_form=True,
            follow_read_redirects=False,
            allow_http_error_response=allow_http_error_response,
            response_validator=response_validator,
        )

    def request_same_origin_url(self, method, url, *, response_validator=None, **kwargs):
        """Request a response-provided URL only when it remains on the configured API origin."""
        if not settings.EXTERNAL_APPLICATION_APIS_ENABLED:
            raise ExternalAPIsDisabled(
                'External application API requests are disabled until documentation and credentials are configured.'
            )
        base = urlsplit(self.application.base_url)
        expected_origin = self._origin(base)
        try:
            self._validate_destination(url, expected_origin=expected_origin)
        except UnsafeDestinationError as error:
            raise ApplicationConfigurationError(str(error)) from error
        return self._request_url(
            method,
            url,
            response_validator=response_validator,
            auth_headers=self._auth_headers(),
            expected_origin=expected_origin,
            **kwargs,
        )
