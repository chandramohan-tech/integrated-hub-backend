import re
import base64
import threading
from collections.abc import Mapping
from dataclasses import dataclass
from datetime import datetime, timedelta
from typing import Protocol

from authentication.audit import record_admin_audit
from django.db import transaction
from django.utils import timezone

from integrations.models import Application

from .http_client import (
    ApplicationConfigurationError,
    AuthenticationProvider,
    AuthenticationProviderUnavailable,
)


_HEADER_NAME_PATTERN = re.compile(r"^[!#$%&'*+.^_`|~0-9A-Za-z-]+$")
_TOKEN_PATTERN = re.compile(r'^[A-Za-z0-9\-._~+/]+=*$')


def _validate_header_name(name):
    if not isinstance(name, str) or not _HEADER_NAME_PATTERN.fullmatch(name):
        raise ApplicationConfigurationError('The authentication header name is invalid.')


def _validate_header_value(value):
    if not isinstance(value, str) or any(ord(char) < 0x20 or ord(char) == 0x7F for char in value):
        raise ApplicationConfigurationError('The authentication header value is invalid.')


def _credential(application, field_name):
    getter = getattr(application, 'get_credential', None)
    if not callable(getter):
        raise ApplicationConfigurationError('The application credential store is unavailable.')
    return getter(field_name)


class NoAuthenticationProvider:
    auth_type = 'NONE'

    def headers_for(self, application):
        if application.auth_type != self.auth_type:
            raise AuthenticationProviderUnavailable(
                'The no-authentication provider does not match the application authentication type.'
            )
        return {}


class APIKeyAuthenticationProvider:
    auth_type = 'API_KEY'

    def __init__(self, header_name, value_prefix=''):
        _validate_header_name(header_name)
        _validate_header_value(value_prefix)
        self.header_name = header_name
        self.value_prefix = value_prefix

    def headers_for(self, application):
        if application.auth_type != self.auth_type:
            raise AuthenticationProviderUnavailable(
                'The API-key provider does not match the application authentication type.'
            )
        api_key = _credential(application, 'api_key')
        if not api_key:
            raise AuthenticationProviderUnavailable('An API key has not been configured.')
        value = f'{self.value_prefix}{api_key}'
        _validate_header_value(value)
        return {self.header_name: value}


class BasicAuthenticationProvider:
    auth_type = 'BASIC'

    def headers_for(self, application):
        if application.auth_type != self.auth_type:
            raise AuthenticationProviderUnavailable(
                'The basic-authentication provider does not match the application authentication type.'
            )
        username = _credential(application, 'basic_username')
        password = _credential(application, 'basic_password')
        if not username or not password:
            raise AuthenticationProviderUnavailable(
                'A Basic Authentication username and password have not been configured.'
            )
        try:
            credentials = f'{username}:{password}'.encode('utf-8')
        except UnicodeEncodeError as error:
            raise ApplicationConfigurationError('The Basic Authentication credentials are invalid.') from error
        encoded = base64.b64encode(credentials).decode('ascii')
        return {'Authorization': f'Basic {encoded}'}


class BearerTokenAuthenticationProvider:
    auth_type = 'BEARER'

    def __init__(self, *, allow_non_expiring_tokens=False):
        if not isinstance(allow_non_expiring_tokens, bool):
            raise TypeError('allow_non_expiring_tokens must be a boolean.')
        self.allow_non_expiring_tokens = allow_non_expiring_tokens

    def headers_for(self, application):
        if application.auth_type != self.auth_type:
            raise AuthenticationProviderUnavailable(
                'The bearer-token provider does not match the application authentication type.'
            )
        access_token = _credential(application, 'access_token')
        expires_at = application.access_token_expires_at
        if not access_token:
            raise AuthenticationProviderUnavailable('An access token has not been configured.')
        if expires_at is None and not self.allow_non_expiring_tokens:
            raise AuthenticationProviderUnavailable(
                'The bearer-token expiry is unknown; configure its expiry or verify that it does not expire.'
            )
        if expires_at is not None:
            if not timezone.is_aware(expires_at):
                raise ApplicationConfigurationError('The bearer-token expiry must include a timezone.')
            if expires_at <= timezone.now():
                raise AuthenticationProviderUnavailable('The bearer access token has expired.')
        if not _TOKEN_PATTERN.fullmatch(access_token):
            raise ApplicationConfigurationError('The bearer access token has an invalid format.')
        return {'Authorization': f'Bearer {access_token}'}


@dataclass(frozen=True)
class OAuth2TokenSet:
    access_token: str
    token_type: str
    expires_at: datetime
    refresh_token: str | None = None


class TokenRefreshError(Exception):
    """Raised by a documentation-specific token refresher with a sanitized message."""


class InvalidRefreshTokenError(TokenRefreshError):
    """Raised when an authorization server explicitly rejects a refresh token."""


class OAuth2TokenRefresher(Protocol):
    def refresh(self, application: Application) -> OAuth2TokenSet:
        """Exchange a refresh token using the vendor-documented request and response format."""
        ...


class OAuth2AuthenticationProvider:
    auth_type = 'OAUTH2'
    _refresh_locks = {}
    _refresh_locks_guard = threading.Lock()

    def __init__(self, token_refresher=None, *, refresh_before=timedelta(seconds=30)):
        if not isinstance(refresh_before, timedelta) or refresh_before < timedelta(0):
            raise ValueError('refresh_before must be a non-negative timedelta.')
        self.token_refresher = token_refresher
        self.refresh_before = refresh_before

    def _needs_refresh(self, application, now):
        expires_at = application.access_token_expires_at
        if expires_at is not None and not timezone.is_aware(expires_at):
            raise ApplicationConfigurationError('The OAuth 2.0 token expiry must include a timezone.')
        return (
            not _credential(application, 'access_token')
            or not application.access_token_type
            or expires_at is None
            or expires_at <= now + self.refresh_before
        )

    @staticmethod
    def _validate_token_set(token_set):
        if not isinstance(token_set, OAuth2TokenSet):
            raise ApplicationConfigurationError('The OAuth 2.0 token refresher returned invalid token data.')
        if (
            not isinstance(token_set.access_token, str)
            or not _TOKEN_PATTERN.fullmatch(token_set.access_token)
            or not isinstance(token_set.token_type, str)
            or not _TOKEN_PATTERN.fullmatch(token_set.token_type)
            or not isinstance(token_set.expires_at, datetime)
            or not timezone.is_aware(token_set.expires_at)
        ):
            raise ApplicationConfigurationError('The OAuth 2.0 token refresher returned invalid token data.')
        if token_set.refresh_token is not None and (
            not isinstance(token_set.refresh_token, str)
            or not token_set.refresh_token
            or any(ord(char) < 0x20 or ord(char) == 0x7F for char in token_set.refresh_token)
        ):
            raise ApplicationConfigurationError('The OAuth 2.0 token refresher returned invalid token data.')
        if token_set.expires_at <= timezone.now():
            raise ApplicationConfigurationError('The OAuth 2.0 token refresher returned an expired token.')

    def _refresh(self, application):
        if self.token_refresher is None:
            raise AuthenticationProviderUnavailable(
                'OAuth 2.0 token refresh is unavailable until a documented token refresher is configured.'
            )
        auth_config = application.auth_config if isinstance(application.auth_config, dict) else {}
        grant_type = auth_config.get('grant_type')
        if grant_type != 'client_credentials' and not _credential(application, 'refresh_token'):
            raise AuthenticationProviderUnavailable('An OAuth 2.0 refresh token has not been configured.')
        with self._refresh_locks_guard:
            lock = self._refresh_locks.setdefault(application.pk, threading.Lock())

        with lock:
            invalidated = False
            try:
                with transaction.atomic():
                    current = Application.objects.select_for_update().get(pk=application.pk)
                    if not self._needs_refresh(current, timezone.now()):
                        token_set = OAuth2TokenSet(
                            access_token=_credential(current, 'access_token'),
                            token_type=current.access_token_type,
                            expires_at=current.access_token_expires_at,
                            refresh_token=_credential(current, 'refresh_token') or None,
                        )
                    else:
                        try:
                            token_set = self.token_refresher.refresh(current)
                        except InvalidRefreshTokenError:
                            current.access_token = ''
                            current.refresh_token = ''
                            current.access_token_type = ''
                            current.access_token_expires_at = None
                            current.save(update_fields=[
                                'access_token',
                                'refresh_token',
                                'access_token_type',
                                'access_token_expires_at',
                            ])
                            record_admin_audit(
                                actor=None,
                                action='oauth.token.invalidated',
                                object_type='integrations.application',
                                object_id=current.pk,
                                metadata={'grant_type': grant_type},
                            )
                            invalidated = True
                            token_set = None

                        if not invalidated:
                            self._validate_token_set(token_set)
                            if (
                                current.access_token_type
                                and current.access_token_type.lower() != token_set.token_type.lower()
                            ):
                                raise ApplicationConfigurationError(
                                    'The OAuth 2.0 token type changed unexpectedly.'
                                )
                            if current.access_token_type:
                                token_set = OAuth2TokenSet(
                                    access_token=token_set.access_token,
                                    token_type=current.access_token_type,
                                    expires_at=token_set.expires_at,
                                    refresh_token=token_set.refresh_token,
                                )
                            current.access_token = token_set.access_token
                            current.access_token_type = token_set.token_type
                            current.access_token_expires_at = token_set.expires_at
                            update_fields = [
                                'access_token',
                                'access_token_type',
                                'access_token_expires_at',
                            ]
                            if token_set.refresh_token is not None:
                                current.refresh_token = token_set.refresh_token
                                update_fields.append('refresh_token')
                            current.save(update_fields=update_fields)
                            record_admin_audit(
                                actor=None,
                                action='oauth.token.renewed',
                                object_type='integrations.application',
                                object_id=current.pk,
                                metadata={'grant_type': grant_type},
                            )

                    application.access_token = current.access_token
                    application.refresh_token = current.refresh_token
                    application.access_token_type = current.access_token_type
                    application.access_token_expires_at = current.access_token_expires_at
            except TokenRefreshError:
                raise AuthenticationProviderUnavailable(
                    'OAuth 2.0 access token refresh failed.'
                ) from None
            if invalidated:
                raise AuthenticationProviderUnavailable(
                    'The OAuth 2.0 refresh token was rejected; authorization is required.'
                )
            return token_set

    def headers_for(self, application):
        if application.auth_type != self.auth_type:
            raise AuthenticationProviderUnavailable(
                'The OAuth 2.0 provider does not match the application authentication type.'
            )
        now = timezone.now()
        if self._needs_refresh(application, now):
            token_set = self._refresh(application)
            access_token = token_set.access_token
            token_type = token_set.token_type
        else:
            access_token = _credential(application, 'access_token')
            token_type = application.access_token_type
        if not _TOKEN_PATTERN.fullmatch(access_token) or not _TOKEN_PATTERN.fullmatch(token_type):
            raise ApplicationConfigurationError('The OAuth 2.0 access token has an invalid format.')
        return {'Authorization': f'{token_type} {access_token}'}


class AuthenticationProviderRegistry:
    """Explicitly maps each application record to its independently configured provider."""

    def __init__(self, providers_by_application: Mapping[int, AuthenticationProvider]):
        if not isinstance(providers_by_application, Mapping):
            raise TypeError('providers_by_application must be a mapping of application IDs to providers.')
        self._providers = dict(providers_by_application)

    def provider_for(self, application):
        provider = self._providers.get(application.pk)
        if provider is None:
            raise AuthenticationProviderUnavailable(
                'No authentication provider is configured for this application.'
            )
        provider_auth_type = getattr(provider, 'auth_type', None)
        if provider_auth_type is not None and provider_auth_type != application.auth_type:
            raise AuthenticationProviderUnavailable(
                'The configured provider does not match the application authentication type.'
            )
        return provider
