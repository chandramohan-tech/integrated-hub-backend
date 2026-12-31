# Phase 3: Authentication Lifecycle and Pagination

## Existing architecture reused

Phase 3 builds on the provider-independent configuration and execution introduced
in Phases 1 and 2:

- `Application` remains the connection and encrypted-credential record.
- `ApiOperation` remains the database-backed method/path definition.
- `authentication_provider_for()` selects authentication from the configured
  authentication type, not from application names or application types.
- `ApplicationHTTPClient` remains the outbound transport for both API
  operations and OAuth token requests. It validates DNS destinations, blocks
  private and loopback addresses, pins resolved public addresses, verifies
  TLS, isolates proxy settings, limits request/response sizes, and refuses
  write redirects.
- The generic REST connector remains registered only for explicit operation
  execution. It is not an event-delivery adapter.
- Existing session authentication, CSRF, RBAC, administrative audit, and
  encrypted application credential storage are retained.

No runtime provider-specific adapter, token endpoint client, or synchronization
worker has been added.

## Authentication configuration

`Application.auth_config` stores non-secret authentication metadata. Client
identifiers and secrets remain in the existing encrypted `client_id` and
`client_secret` fields. Runtime access/refresh tokens and their expiry remain
in the existing encrypted token fields, separate from stable OAuth
configuration.

Existing `NONE`, `API_KEY`, `BASIC`, and `BEARER` behavior is unchanged.
OAuth applications with an empty `auth_config` retain the legacy stored-token
behavior. Configured OAuth supports:

- `client_credentials`: acquire a token when the stored token is absent or
  nearing expiry.
- `authorization_code`: use the stored authorization-code access token and
  refresh token lifecycle.
- `client_secret_basic` and `client_secret_post` client authentication.
- Explicit scopes and an expiry safety buffer from 0 to 600 seconds.

Example client-credentials configuration:

```json
{
  "auth_type": "OAUTH2",
  "auth_config": {
    "grant_type": "client_credentials",
    "token_url": "https://auth.example.test/oauth/token",
    "scopes": ["records.read"],
    "token_expiry_buffer_seconds": 60,
    "client_auth_method": "client_secret_basic"
  },
  "client_id": "<configured-client-id>",
  "client_secret": "<write-only-client-secret>"
}
```

Example authorization-code configuration:

```json
{
  "auth_type": "OAUTH2",
  "auth_config": {
    "grant_type": "authorization_code",
    "authorization_url": "https://auth.example.test/oauth/authorize",
    "token_url": "https://auth.example.test/oauth/token",
    "redirect_uri": "https://hub.example.test/api/integrations/oauth/callback/",
    "scopes": ["records.read"],
    "token_expiry_buffer_seconds": 60,
    "client_auth_method": "client_secret_basic"
  },
  "client_id": "<configured-client-id>",
  "client_secret": "<write-only-client-secret>"
}
```

The API rejects unsupported OAuth configuration keys and non-HTTPS URLs outside
debug mode. API responses include the non-secret `auth_config`, but never
return client credentials or runtime tokens. Credential presence indicators
remain booleans.

## OAuth lifecycle

1. An authenticated user with `applications.manage` starts authorization with
   `POST /api/integrations/applications/{id}/oauth/authorize/`.
2. The server verifies the configured callback URI, generates a high-entropy
   one-time state and PKCE verifier, stores only a state digest and encrypted
   verifier, and returns an authorization URL using `S256`.
3. The authorization server redirects the browser to
   `GET /api/integrations/oauth/callback/`. The callback requires the original
   authenticated user session, validates the application, user, expiry,
   callback URI, configuration fingerprint, and one-time state, then consumes
   the state before exchanging the code.
4. The code exchange and all token grants use the configured token endpoint
   through `ApplicationHTTPClient`; token requests do not follow redirects.
5. Access token, refresh token, token type, and expiry are saved through the
   existing encrypted credential fields. The consumed PKCE verifier is erased.
6. When an authorized live API operation needs a new token, refresh is
   serialized with a per-application process lock and a database row lock.
   Invalid refresh grants clear the stored access and refresh token state.
7. OAuth authorization start/completion and token renewal/invalidation are
   recorded in the existing administrative audit log without credentials,
   codes, state values, or tokens.

OAuth callbacks return a generic success or failure response. Provider error
details and authorization codes are not reflected. Callback state is bound to
the user who initiated authorization and expires after ten minutes.

Connection testing can trigger a required token renewal because it is a live,
authorized request. Operation preview does not select an authentication
provider, make a token request, update token state, or contact the external
service. Token endpoint calls remain subject to
`EXTERNAL_APPLICATION_APIS_ENABLED`; that feature flag remains disabled by
default.

## Pagination engine

Pagination is disabled by default (`pagination_strategy: "NONE"`). An enabled
strategy must explicitly set `pagination_config.enabled: true`, and only GET
operations may paginate.

Supported strategies:

- `PAGE`: configured page and page-size query parameter names.
- `OFFSET`: configured offset and page-size query parameter names.
- `CURSOR`: configured cursor parameter and next-cursor response path.
- `LINK`: configured next-URL response path, followed only on the API
  application's origin.
- `NONE`: one response, without pagination.

Common configuration supports `data_path`, `page_size`, `max_pages`,
`max_records`, and `max_duration_ms`. Defaults are 100 records per page, 50
pages, 5,000 records, and 30 seconds. Configurable maxima are 1,000 records per
page, 100 pages, 10,000 records, and 120 seconds. The combined serialized
paginated data is also bounded by the existing 5 MiB response limit. Hitting a
limit fails the operation rather than returning a silently truncated result.
Repeated cursors and next links are rejected. Pagination settings for write
operations are rejected by serializer, model, and runtime validation.

Example cursor configuration:

```json
{
  "pagination_strategy": "CURSOR",
  "pagination_config": {
    "enabled": true,
    "cursor_parameter": "page_token",
    "next_cursor_path": "meta.next",
    "data_path": "data.items",
    "page_size": 100,
    "max_pages": 25,
    "max_records": 2500,
    "max_duration_ms": 30000
  }
}
```

Paginated operation results contain the aggregated record list in
`response_data`. A cross-origin next link is rejected before an HTTP request;
credentials are therefore not forwarded to a link-provided host. Per-page
requests continue to use the existing request and response size limits.

## API contracts

### OAuth authorization

- `POST /api/integrations/applications/{id}/oauth/authorize/`
  - Requires `applications.manage`, session authentication, CSRF, and the
    `oauth_authorize` throttle.
  - Returns `{ "authorization_url": "..." }`; state is only exposed as an
    OAuth authorization parameter and is never included in audit metadata.
- `GET /api/integrations/oauth/callback/?code=...&state=...`
  - Requires the initiating authenticated user session and
    `applications.manage`; is rate limited by `oauth_callback`.
  - Returns a generic completion detail. State is one-time, user-bound,
    short-lived, and configuration-bound.

### Operation execution

`POST /api/integrations/operations/{id}/execute/` remains the execution and
preview endpoint, now rate limited by `operation_execution`. It preserves
`PREVIEW`, `SUCCEEDED`, `ACCEPTED`, `FAILED`, and `BLOCKED`; write execution
still requires `confirm_write: true`. Pagination runs only for live GET
execution. A 2xx response is not business-delivery confirmation.

Application and operation CRUD retain existing paths. `auth_config` and
pagination fields travel through the existing serializers; no new
configuration UI is introduced.

## Event snapshots and compatibility

New event configuration snapshots use version 2. The application fingerprint
includes stable connection/authentication configuration and a hash of static
encrypted credentials, but excludes access/refresh tokens, token expiry,
token type, and `updated_at`. Routine token renewal therefore does not
invalidate newly queued events.

Version-1 snapshot calculation is retained for events already queued in Phase
2, preserving the prior fingerprint contract. Token renewal updates only token
fields and does not change `updated_at`; a changed operation, mapping, route,
static credential, provider, or connection configuration still fails closed.
The generic REST connector remains disabled for event delivery, and no
automatic synchronization or background delivery is enabled.

## Security controls

- Client secrets and tokens use the existing Fernet encryption.
- OAuth token endpoints are database-configured and sent only through the
  secure HTTP transport. Private/loopback destinations, invalid TLS,
  credential-bearing URLs, host-header overrides, and token redirects are
  rejected.
- Authorization-code flow requires state validation and S256 PKCE. The
  callback is bound to the initiating user and exact configured callback URI.
- Refresh requests are serialized; invalid grants clear persisted token state.
  Authentication failures do not retry the API operation, and writes are never
  marked retry-eligible.
- Pagination is GET-only, same-origin for next links, time/page/record/byte
  bounded, and rejects repeated cursors or links.
- No credentials, tokens, authorization codes, PKCE verifier, complete request
  bodies, or response bodies are written to logs or audit metadata.
- External API execution and event delivery remain disabled by default.

## Database migration

Migration `integrations.0008_application_auth_config_oauthauthorizationstate`
is additive. It adds `Application.auth_config` with an empty-object default and
the `OAuthAuthorizationState` table with application/user foreign keys,
unique state digests, encrypted verifier storage, expiry and consumption
timestamps, and an application/expiry index. The migration is generated but
has not been applied to the existing database.

## Current limitations and Phase 4 dependencies

- Authorization-code callback requires the user to retain the authenticated
  Integration Hub session through the provider redirect; there is no separate
  account-linking session handoff.
- Token revocation endpoints, OAuth discovery, JWT validation, authorization
  code exchange variants beyond PKCE S256, and refresh-token revocation are not
  implemented.
- Token responses must contain a supported token type and bounded positive
  `expires_in`; provider-specific token formats are intentionally not guessed.
- Pagination uses the configured extraction paths and aggregation result; no
  frontend pagination editor or streaming record consumer is included.
- No automatic event delivery, synchronization scheduler, Phase 4 endpoint
  configuration UI, or provider-specific request/response transformation is
  introduced.

Phase 4 can add declarative endpoint and pagination management workflows on top
of these stable API fields. Any UI must keep secrets write-only, preserve the
same URL/origin restrictions, and leave live execution explicitly gated.
