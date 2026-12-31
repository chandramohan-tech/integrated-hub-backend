from .http_client import (
    ApplicationConfigurationError,
    AuthenticationProviderUnavailable,
    ExternalAPIHTTPError,
    ExternalAPINetworkError,
    ExternalAPIResponseTooLarge,
    ExternalAPITimeout,
    InvalidExternalAPIResponse,
)


def classify_http_error(status_code):
    if status_code == 400:
        return 'VALIDATION_ERROR', 'The external application rejected the request configuration or data.', False
    if status_code == 401:
        return 'AUTHENTICATION_ERROR', 'The external application rejected the authentication credentials.', False
    if status_code == 403:
        return 'AUTHORIZATION_ERROR', 'The external application denied permission for this operation.', False
    if status_code == 404:
        return 'RESOURCE_NOT_FOUND', 'The configured external endpoint or resource was not found.', False
    if status_code == 409:
        return 'CONFLICT_ERROR', 'The external application reported a conflict requiring reconciliation.', False
    if status_code == 429:
        return 'RATE_LIMITED', 'The external application rate limited the request.', True
    if status_code is not None and 500 <= status_code <= 599:
        return 'UPSTREAM_SERVER_ERROR', 'The external application is temporarily unavailable.', True
    return 'UNKNOWN_ERROR', 'The external application returned an unexpected HTTP response.', False


def classify_exception(error):
    if isinstance(error, ExternalAPIHTTPError):
        category, message, retryable = classify_http_error(error.status_code)
        return category, message, retryable, error.status_code
    if isinstance(error, ExternalAPITimeout):
        return 'REQUEST_TIMEOUT', 'The external application request timed out.', True, None
    if isinstance(error, ExternalAPINetworkError):
        return 'CONNECTION_ERROR', 'A network connection to the external application could not be established.', True, None
    if isinstance(error, ApplicationConfigurationError):
        return 'CONFIGURATION_ERROR', 'The application or request configuration is invalid.', False, None
    if isinstance(error, AuthenticationProviderUnavailable):
        return 'AUTHENTICATION_ERROR', 'Application authentication is unavailable.', False, None
    if isinstance(error, InvalidExternalAPIResponse):
        return 'RESPONSE_FORMAT_ERROR', 'The external application returned an invalid response format.', False, None
    if isinstance(error, ExternalAPIResponseTooLarge):
        return 'RESPONSE_FORMAT_ERROR', 'The external application response exceeded the size limit.', False, None
    return 'UNKNOWN_ERROR', 'The external request could not be completed safely.', False, None
