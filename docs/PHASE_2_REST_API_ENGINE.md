# Phase 2: Generic REST API Engine

## Architecture

Phase 2 adds a database-configured REST operation executor without selecting logic by
application name or application type. `ProviderDefinition.connector_id` selects a
registered connector. The built-in `generic-rest` connector executes one active
`ApiOperation` for its related application.

The connector is registered with the Phase 1 connector registry for explicit operation
execution only. Its event-delivery registration is disabled, and its `deliver` method
fails closed. Neither event delivery nor external application API execution is enabled
by default.

## Request construction

`OperationRequestBuilder` accepts:

- `ApiOperation.endpoint_path` as a relative path. Literal path placeholders use
  `{record_id}` and must be supplied exactly once in `path_params`.
- `request_config` keys `headers`, `query`, and `body`. Configuration stays declarative;
  no Python expressions, `eval`, or executable templates are supported.
- `{{input.customer.id}}` placeholders in configured values. Dotted names traverse JSON
  objects only. A placeholder occupying a complete value preserves the input's JSON type.
- Caller-supplied `query_params`, which override configured query keys.
- An `input` JSON object, used for templates and, when no body template is configured,
  as the default body for POST, PUT, PATCH, and DELETE.

Path values are URL-encoded and reject empty values, control characters, backslashes, and
dot traversal segments. Query values must be scalars or lists of scalars. Configured
headers are limited to non-sensitive values; reserved transport, host, cookie, proxy,
content-length, content-type, and authentication headers cannot be overridden. The
serialized request body is bounded by `MAX_REQUEST_BODY_BYTES`.

## Connector and execution lifecycle

1. The API loads the operation and its application/provider relationship.
2. The registry resolves the provider's explicit connector identifier.
3. The connector requires the application, provider definition, and operation to be active.
4. Declarative path, input, query, header, and body configuration is validated.
5. Dry-run validates the relative URL syntactically and returns a redacted request summary;
   it does not resolve DNS, retrieve credentials, or make an HTTP request.
6. Live execution checks the external API feature flag, requires explicit confirmation for
   POST/PUT/PATCH/DELETE, selects an existing authentication provider, and calls
   `ApplicationHTTPClient`.
7. The result is normalized and an `IntegrationLog` entry records the operation key,
   application, status/category, HTTP status, and duration. Request/response payloads and
   authentication values are not logged.

Connection testing only verifies a configured connection/test endpoint. A successful
operation means the HTTP operation completed successfully; it does not confirm business
delivery. HTTP 202 is reported as `ACCEPTED`, and all operation results remain
`delivery_confirmed: false`.

## API contract

`POST /api/integrations/operations/{id}/execute/`

Permission: existing `applications.manage` role permission. Requests use the existing
session and CSRF protections.

Example preview:

```json
{
  "dry_run": true,
  "input": {"customer": {"id": "123"}, "name": "Example"},
  "path_params": {"record_id": "123"},
  "query_params": {"include": "summary"}
}
```

Example explicit write execution:

```json
{
  "confirm_write": true,
  "input": {"name": "Example"},
  "path_params": {"record_id": "123"}
}
```

The response contains `operation_id`, `operation_identifier`, `application_id`,
`execution_status` (`PREVIEW`, `SUCCEEDED`, `ACCEPTED`, `FAILED`, or `BLOCKED`),
`http_status_code`, `execution_duration_ms`, `response_data`, `error`,
`retry_eligible`, `delivery_confirmed`, `delivery_confirmation_state`, `preview`, and
`request_preview`. Preview summaries include only the method, configured path template,
parameter/header names, and body size. They omit resolved parameter values and headers.
Raw response data is returned only to users with `users.manage`; other authorized users
receive `response_data: null`.

Request validation errors use standard DRF 400 responses. Inactive or unsupported
configurations return 409. A blocked live execution returns a normalized `BLOCKED` result
and does not make an HTTP request.

## Authentication, transport, and response controls

The connector reuses the existing NONE, API_KEY, BASIC, BEARER, and OAuth 2.0
authentication providers. It adds no OAuth authorization-code, token-exchange, or refresh
implementation. Unsupported or incomplete authentication fails closed.

`ApplicationHTTPClient` remains the only outbound HTTP transport. It preserves public-IP
validation and DNS pinning, same-origin redirects, TLS verification, proxy isolation, and
the existing external-API feature gate. It also:

- uses separate connect and read timeout values (both derived from the configured timeout);
- streams responses and caps the response body at 5 MiB;
- caps outbound request bodies at `MAX_REQUEST_BODY_BYTES`;
- blocks case-insensitive host/authentication/reserved-header overrides; and
- refuses to follow redirects for write methods.

JSON 204/empty responses normalize to `null`; malformed JSON, oversized responses,
timeouts, upstream HTTP failures, and network failures produce sanitized error categories.
No automatic retry is performed. `retry_eligible` may be true for safe GET failures only;
write operations are never marked retry-eligible.

## Feature flags and event compatibility

`EXTERNAL_APPLICATION_APIS_ENABLED` remains false by default and is required for live
operation calls. `EVENT_DELIVERY_ENABLED` remains false by default. The generic connector
is deliberately excluded from event-adapter resolution, so enabling operation execution
does not enable background delivery.

Migration `event_manager.0005_integrationevent_configuration_snapshot` adds a nullable
snapshot to queued events. New events created through `ingest_event` record versioned
fingerprints for their route, applications, source/destination operations, and applicable
mapping configuration. Processing fails closed when the current configuration differs.
Legacy queued events without a snapshot are rejected if their current route references
operations or any explicit/fallback mapping. This prevents older events from silently
adopting newly assigned or changed operation configuration. A future event-delivery phase must
continue to consume or verify this snapshot before any adapter dispatch is enabled.

## Frontend integration

[`hubService.js`](../../aminoid-hub/src/services/hubService.js) exposes
`executeApiOperation(id, data)` and `previewApiOperation(id, data)` through the existing
CSRF-aware API service. No configuration UI or page redesign is included.

## Current limitations

- Pagination, response transformation, synchronization, and event delivery are not
  executed in Phase 2.
- Response payloads are only exposed to users with `users.manage`.
- Business-level delivery confirmation and automatic retry policies are not implemented.
- OAuth token exchange and refresh are not added.
- Request construction supports object-path input templates, not arbitrary expressions.
- Pre-existing events that predate snapshots may need manual review if a route now refers
  to operations or an explicit mapping.

## Phase 3 dependencies

Phase 3 can build on the connector and transport contracts to implement documented OAuth
token lifecycle behavior, richer authentication lifecycle management, and operation-level
credential handling. It must preserve secret isolation, external API feature flags,
snapshot safety, and the no-automatic-write-retry rule until idempotency is explicitly
established.
