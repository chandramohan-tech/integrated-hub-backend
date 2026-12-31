import base64
import hashlib
import json
import secrets
import re
from datetime import timedelta
from urllib.parse import quote_plus, urlencode, urlsplit, urlunsplit

from django.core.exceptions import ValidationError as DjangoValidationError
from django.db import transaction
from django.utils import timezone

from integrations.models import Application, OAuthAuthorizationState, validate_oauth_configuration

from .authentication import (
    InvalidRefreshTokenError,
    OAuth2TokenSet,
    TokenRefreshError,
)
from .http_client import (
    ApplicationConfigurationError,
    ApplicationHTTPClient,
    ExternalAPIError,
)


_TOKEN_VALUE = re.compile(r'^[A-Za-z0-9\-._~+/]+=*$')
_STATE_TTL = timedelta(minutes=10)
_MAX_TOKEN_LIFETIME_SECONDS = 365 * 24 * 60 * 60


class OAuthAuthorizationError(Exception):
    pass


def _configuration_fingerprint(application):
    payload = {
        'auth_config': application.auth_config,
        'client_id': application.client_id,
        'client_secret': application.client_secret,
    }
    encoded = json.dumps(payload, sort_keys=True, separators=(',', ':')).encode('utf-8')
    return hashlib.sha256(encoded).hexdigest()


class OAuth2TokenService:
    def __init__(self, *, client_factory=ApplicationHTTPClient):
        self.client_factory = client_factory

    @staticmethod
    def _client_auth(application, form):
        auth_config = application.auth_config
        method = auth_config.get('client_auth_method', 'client_secret_basic')
        client_id = application.get_credential('client_id')
        client_secret = application.get_credential('client_secret')
        if not client_id or not client_secret:
            raise TokenRefreshError('OAuth client credentials are unavailable.')
        if method == 'client_secret_post':
            form.update({'client_id': client_id, 'client_secret': client_secret})
            return {}
        credentials = base64.b64encode(
            f'{quote_plus(client_id, safe="")}:{quote_plus(client_secret, safe="")}'.encode('utf-8')
        ).decode('ascii')
        return {'Authorization': f'Basic {credentials}'}

    def _exchange(self, application, form):
        try:
            headers = self._client_auth(application, form)
            client = self.client_factory(application)
            response = client.request_configured_token_endpoint(
                data=form,
                headers=headers,
                allow_http_error_response=True,
            )
        except (ApplicationConfigurationError, ExternalAPIError, UnicodeError) as error:
            raise TokenRefreshError('The OAuth token endpoint request failed.') from error
        status = getattr(client, 'last_http_status', None)
        if status is not None and not 200 <= status < 300:
            if isinstance(response, dict) and response.get('error') == 'invalid_grant':
                raise InvalidRefreshTokenError('The OAuth refresh token was rejected.')
            raise TokenRefreshError('The OAuth token endpoint rejected the request.')
        return self._token_set(response)

    @staticmethod
    def _token_set(response):
        if not isinstance(response, dict):
            raise TokenRefreshError('The OAuth token endpoint returned invalid data.')
        access_token = response.get('access_token')
        token_type = response.get('token_type')
        expires_in = response.get('expires_in')
        refresh_token = response.get('refresh_token')
        if (
            not isinstance(access_token, str)
            or len(access_token) > 8192
            or not _TOKEN_VALUE.fullmatch(access_token)
            or not isinstance(token_type, str)
            or not _TOKEN_VALUE.fullmatch(token_type)
            or isinstance(expires_in, bool)
            or not isinstance(expires_in, int)
            or not 1 <= expires_in <= _MAX_TOKEN_LIFETIME_SECONDS
            or (
                refresh_token is not None
                and (
                    not isinstance(refresh_token, str)
                    or not refresh_token
                    or len(refresh_token) > 8192
                    or any(ord(char) < 0x20 or ord(char) == 0x7F for char in refresh_token)
                )
            )
        ):
            raise TokenRefreshError('The OAuth token endpoint returned invalid data.')
        return OAuth2TokenSet(
            access_token=access_token,
            token_type=token_type,
            expires_at=timezone.now() + timedelta(seconds=expires_in),
            refresh_token=refresh_token,
        )

    def refresh(self, application):
        auth_config = application.auth_config
        grant_type = auth_config.get('grant_type')
        if grant_type == 'client_credentials':
            form = {'grant_type': 'client_credentials'}
            scopes = auth_config.get('scopes', [])
            if scopes:
                form['scope'] = ' '.join(scopes)
        elif grant_type == 'authorization_code':
            refresh_token = application.get_credential('refresh_token')
            if not refresh_token:
                raise TokenRefreshError('An OAuth refresh token is unavailable.')
            form = {
                'grant_type': 'refresh_token',
                'refresh_token': refresh_token,
            }
            scopes = auth_config.get('scopes', [])
            if scopes:
                form['scope'] = ' '.join(scopes)
        else:
            raise TokenRefreshError('The OAuth grant type is unsupported.')
        return self._exchange(application, form)

    def exchange_authorization_code(self, application, *, code, code_verifier):
        if not isinstance(code, str) or not code or len(code) > 4096 or any(
            ord(char) < 0x20 or ord(char) == 0x7F for char in code
        ):
            raise OAuthAuthorizationError('The authorization response is invalid.')
        form = {
            'grant_type': 'authorization_code',
            'code': code,
            'redirect_uri': application.auth_config['redirect_uri'],
            'code_verifier': code_verifier,
        }
        return self._exchange(application, form)


def begin_oauth_authorization(application, user, *, callback_uri):
    try:
        validate_oauth_configuration(application.auth_config)
    except DjangoValidationError as error:
        raise OAuthAuthorizationError('OAuth authorization is not configured.') from error
    auth_config = application.auth_config
    if (
        application.auth_type != 'OAUTH2'
        or auth_config.get('grant_type') != 'authorization_code'
        or not application.get_credential('client_id')
        or not application.get_credential('client_secret')
        or auth_config.get('redirect_uri') != callback_uri
    ):
        raise OAuthAuthorizationError('OAuth authorization is not configured for this callback.')

    OAuthAuthorizationState.objects.filter(expires_at__lte=timezone.now()).delete()
    state = secrets.token_urlsafe(32)
    verifier = secrets.token_urlsafe(64)
    challenge = base64.urlsafe_b64encode(hashlib.sha256(verifier.encode('ascii')).digest())
    challenge = challenge.rstrip(b'=').decode('ascii')
    expires_at = timezone.now() + _STATE_TTL
    OAuthAuthorizationState.objects.create(
        application=application,
        created_by=user,
        state_digest=hashlib.sha256(state.encode('ascii')).hexdigest(),
        code_verifier=verifier,
        configuration_fingerprint=_configuration_fingerprint(application),
        expires_at=expires_at,
    )
    params = [
        ('response_type', 'code'),
        ('client_id', application.get_credential('client_id')),
        ('redirect_uri', auth_config['redirect_uri']),
        ('state', state),
        ('code_challenge', challenge),
        ('code_challenge_method', 'S256'),
    ]
    scopes = auth_config.get('scopes', [])
    if scopes:
        params.append(('scope', ' '.join(scopes)))
    authorization_url = auth_config['authorization_url']
    parsed = urlsplit(authorization_url)
    return urlunsplit((
        parsed.scheme,
        parsed.netloc,
        parsed.path,
        urlencode(params),
        '',
    ))


def complete_oauth_authorization(
    application,
    user,
    *,
    state,
    code=None,
    authorization_error=False,
    token_service=None,
):
    if not isinstance(state, str) or not state or len(state) > 256:
        raise OAuthAuthorizationError('The OAuth authorization response is invalid.')
    state_digest = hashlib.sha256(state.encode('utf-8')).hexdigest()
    now = timezone.now()
    with transaction.atomic():
        authorization_state = (
            OAuthAuthorizationState.objects.select_for_update()
            .filter(
                application=application,
                created_by=user,
                state_digest=state_digest,
            )
            .first()
        )
        if (
            authorization_state is None
            or authorization_state.consumed_at is not None
            or authorization_state.expires_at <= now
            or authorization_state.configuration_fingerprint != _configuration_fingerprint(application)
        ):
            raise OAuthAuthorizationError('The OAuth authorization response is invalid or expired.')
        verifier = authorization_state.get_code_verifier()
        claimed = OAuthAuthorizationState.objects.filter(
            pk=authorization_state.pk,
            consumed_at__isnull=True,
            expires_at__gt=now,
        ).update(consumed_at=now, code_verifier='')
        if claimed != 1:
            raise OAuthAuthorizationError('The OAuth authorization response is invalid or expired.')
    if authorization_error:
        raise OAuthAuthorizationError('The external authorization request was denied.')

    service = token_service or OAuth2TokenService()
    try:
        token_set = service.exchange_authorization_code(
            application,
            code=code,
            code_verifier=verifier,
        )
    except TokenRefreshError as error:
        raise OAuthAuthorizationError('The OAuth authorization could not be completed.') from error
    with transaction.atomic():
        current = Application.objects.select_for_update().get(pk=application.pk)
        if _configuration_fingerprint(current) != authorization_state.configuration_fingerprint:
            raise OAuthAuthorizationError('OAuth configuration changed during authorization.')
        current.access_token = token_set.access_token
        current.access_token_type = token_set.token_type
        current.access_token_expires_at = token_set.expires_at
        current.refresh_token = token_set.refresh_token or ''
        fields = [
            'access_token',
            'refresh_token',
            'access_token_type',
            'access_token_expires_at',
        ]
        current.save(update_fields=fields)
    application.access_token = current.access_token
    application.refresh_token = current.refresh_token
    application.access_token_type = current.access_token_type
    application.access_token_expires_at = current.access_token_expires_at
