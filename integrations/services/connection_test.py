from django.conf import settings
from django.core.exceptions import ImproperlyConfigured
from django.utils import timezone
from monitoring.models import IntegrationLog
from .error_handling import classify_exception, classify_http_error
from datetime import timedelta

from .authentication import (
    APIKeyAuthenticationProvider,
    BasicAuthenticationProvider,
    BearerTokenAuthenticationProvider,
    NoAuthenticationProvider,
    OAuth2AuthenticationProvider,
)
from .http_client import (
    ApplicationConfigurationError,
    ApplicationHTTPClient,
    AuthenticationProviderUnavailable,
    ExternalAPIsDisabled,
    ExternalAPIError,
)
from .oauth import OAuth2TokenService


def authentication_provider_for(application):
    if application.auth_type == 'NONE':
        return NoAuthenticationProvider()
    if application.auth_type == 'API_KEY':
        return APIKeyAuthenticationProvider(
            application.api_key_header or 'X-API-Key',
            application.api_key_prefix or '',
        )
    if application.auth_type == 'BASIC':
        return BasicAuthenticationProvider()
    if application.auth_type == 'BEARER':
        return BearerTokenAuthenticationProvider()
    if application.auth_type == 'OAUTH2':
        auth_config = application.auth_config if isinstance(application.auth_config, dict) else {}
        refresher = OAuth2TokenService() if auth_config else None
        return OAuth2AuthenticationProvider(
            refresher,
            refresh_before=timedelta(
                seconds=auth_config.get('token_expiry_buffer_seconds', 30),
            ),
        )
    return None


class ConnectionTestService:
    def __init__(self, client=None):
        self.client = client

    def _missing_configuration(self, application):
        missing = []
        if not application.base_url:
            missing.append('API base URL')
        if not application.test_endpoint:
            missing.append('test endpoint')

        if application.auth_type == 'API_KEY' and not application.api_key:
            missing.append('API key')
        elif application.auth_type == 'BASIC':
            if not application.basic_username:
                missing.append('Basic Authentication username')
            if not application.basic_password:
                missing.append('Basic Authentication password')
        elif application.auth_type == 'BEARER' and not application.access_token:
            missing.append('access token')
        elif application.auth_type == 'OAUTH2':
            auth_config = application.auth_config if isinstance(application.auth_config, dict) else {}
            if auth_config:
                if not application.client_id:
                    missing.append('OAuth client ID')
                if not application.client_secret:
                    missing.append('OAuth client secret')
                if (
                    auth_config.get('grant_type') == 'authorization_code'
                    and not application.access_token
                    and not application.refresh_token
                ):
                    missing.append('OAuth authorization')
            elif not application.access_token and not application.refresh_token:
                missing.append('OAuth 2.0 access or refresh token')
        if (
            application.auth_type == 'OAUTH2'
            and application.access_token_expires_at
            and application.access_token_expires_at <= timezone.now()
        ):
            missing.append('expired OAuth access token')

        return missing

    def _provider_for(self, application):
        return authentication_provider_for(application)

    def _record_result(
        self,
        application,
        status,
        message,
        *,
        http_status=None,
        latency_ms=None,
        error_category=None,
        retry_eligible=False,
    ):
        application.status = status
        application.last_test_at = timezone.now()
        application.last_test_result = message[:500]
        application.save(update_fields=['status', 'last_test_at', 'last_test_result', 'updated_at'])
        IntegrationLog.objects.create(
            application=application,
            event_type='connection.test',
            destination=application.name,
            status=(
                IntegrationLog.Status.SUCCESS
                if status == 'CONNECTED'
                else IntegrationLog.Status.WARNING
                if status in {'NOT_CONFIGURED', 'DISCONNECTED', 'ERROR'}
                else IntegrationLog.Status.FAILED
            ),
            message=f'{message[:420]} category={error_category or "CONNECTION_TEST"}',
            http_status=http_status,
            duration_ms=latency_ms,
        )
        return {
            'application_id': application.pk,
            'status': status,
            'connection_status': status,
            'success': status == 'CONNECTED',
            'message': message,
            'http_status': http_status,
            'http_status_code': http_status,
            'latency_ms': latency_ms,
            'response_latency_ms': latency_ms,
            'tested_at': application.last_test_at.isoformat(),
            'test_timestamp': application.last_test_at.isoformat(),
            'error_category': error_category,
            'retry_eligible': retry_eligible,
        }

    def test(self, application):
        self._http_status = None
        missing = self._missing_configuration(application)
        if missing:
            message = 'Please configure: ' + ', '.join(missing) + '.'
            category = 'AUTHENTICATION_ERROR' if 'expired' in ' '.join(missing).lower() or 'token' in ' '.join(missing).lower() or 'credential' in ' '.join(missing).lower() else 'CONFIGURATION_ERROR'
            status = 'NOT_CONFIGURED' if not any('expired' in item.lower() or 'token' in item.lower() for item in missing) else 'ERROR'
            return self._record_result(application, status, message, error_category=category)

        if (application.test_method or 'GET').upper() != 'GET':
            return self._record_result(
                application,
                'ERROR',
                'Write-method connection tests are disabled. Configure a read-only GET test endpoint.',
                error_category='CONFIGURATION_ERROR',
            )

        if not settings.EXTERNAL_APPLICATION_APIS_ENABLED:
            return self._record_result(
                application,
                'DISCONNECTED',
                'External application API requests are disabled.',
                error_category='FEATURE_DISABLED',
            )

        provider = self._provider_for(application)
        if provider is None:
            return self._record_result(
                application,
                'ERROR',
                'The configured authentication type is not supported.',
                error_category='CONFIGURATION_ERROR',
            )

        client = self.client or ApplicationHTTPClient(application, auth_provider=provider)
        try:
            started = timezone.now()
            client.request(application.test_method or 'GET', application.test_endpoint)
            latency_ms = max(0, round((timezone.now() - started).total_seconds() * 1000))
            self._http_status = getattr(client, 'last_http_status', None)
        except ExternalAPIsDisabled:
            return self._record_result(application, 'DISCONNECTED', 'External application API requests are disabled.', error_category='FEATURE_DISABLED')
        except AuthenticationProviderUnavailable as error:
            return self._record_result(application, 'ERROR', str(error), error_category='AUTHENTICATION_ERROR')
        except (ApplicationConfigurationError, ImproperlyConfigured) as error:
            return self._record_result(application, 'ERROR', 'The application connection configuration is invalid.', error_category='CONFIGURATION_ERROR')
        except ExternalAPIError as error:
            self._http_status = getattr(client, 'last_http_status', None)
            category, message, retryable, http_status = classify_exception(error)
            if http_status is None:
                http_status = getattr(client, 'last_http_status', None)
            if isinstance(error, ExternalAPIHTTPError):
                category, message, retryable = classify_http_error(error.status_code)
                http_status = error.status_code
            status = 'CONNECTION_FAILED'
            if category in {'AUTHENTICATION_ERROR', 'AUTHORIZATION_ERROR', 'TOKEN_EXPIRED'}:
                status = 'ERROR'
            return self._record_result(
                application,
                status,
                message,
                http_status=http_status,
                error_category=category,
                retry_eligible=retryable,
            )
        except Exception:
            return self._record_result(application, 'CONNECTION_FAILED', 'Unable to establish a connection.', error_category='UNKNOWN_ERROR')

        return self._record_result(
            application,
            'CONNECTED',
            'Connection established successfully.',
            http_status=self._http_status,
            latency_ms=latency_ms,
            error_category=None,
        )
