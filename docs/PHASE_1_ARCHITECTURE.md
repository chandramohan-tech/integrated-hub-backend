# Phase 1 — Architecture Contracts and Foundation

## Scope and current architecture

This phase adds configuration foundations only. It does not add a vendor connector,
execute configured API operations, send outbound events, or change application
records. Provider and operation definitions are not seeded.

The backend is a Django REST Framework project with these responsibilities:

- `integrations`: application connections, encrypted credentials, authentication
  strategies, the secure external HTTP client, and connection tests.
- `event_manager`: event definitions, idempotent ingestion, event records,
  field mapping, retry scheduling, and the background processor.
- `authentication`: Django session authentication, application roles and
  permissions, and administrative audit records.
- `webhooks`: signed inbound webhooks, endpoint configuration, and delivery
  history. The test action records a simulation and sends no request.
- `monitoring`: event logs, system summaries, and the API catalog.

The React/Vite application continues to use the existing session/CSRF-aware
request layer in `aminoid-hub/src/services/hubService.js` and the existing
application adapter in `aminoid-hub/src/services/applicationService.js`.
The new configuration API wrappers use that same request layer.

Before this phase, destination adapters and application API service classes
selected behavior using `Application.name`. Phase 1 removes that dispatch:
application names and `application_type` remain for display and compatibility,
but connector selection is keyed by an explicit connector identifier. The
destination registry is empty by default.

## Existing reusable components

- `ApplicationHTTPClient` already enforces the external API feature flag,
  relative endpoints, HTTPS outside debug mode, TLS verification, redirect
  origin checks, DNS resolution and IP pinning, private-address blocking, and
  proxy restrictions.
- Application credentials and webhook signing secrets use the existing Fernet
  credential service. Existing serializers keep application credential fields
  write-only.
- Authentication strategies already cover no authentication, API keys, Basic,
  bearer tokens, OAuth 2.0 token refresh contracts, and an explicit registry.
- `EventDefinition`, `IntegrationEvent`, and `EntityMapping` already provide
  route configuration, idempotent ingestion, retry state, mapping validation,
  and audit events.
- The processor already claims events transactionally, tracks processing
  ownership, applies bounded retry backoff, recovers stale claims, and requires
  explicit delivery confirmation.
- Existing RBAC permissions and administrative audit logging are reused for
  all new configuration endpoints.

No runtime connector, API-operation executor, pagination engine, or
synchronization implementation is introduced here.

## Existing model relationships

- `Application` has a unique name, legacy display/type fields, connection and
  authentication settings, encrypted credentials, and connection-test status.
- `EventDefinition` references source and destination applications and has a
  unique `(source_application, event_type)` constraint.
- `IntegrationEvent` references its definition with `SET_NULL`, and retains
  protected source/destination application references, an idempotency key
  unique per source application, payload, status, retry counters, lease token,
  timestamps, and sanitized error text.
- `EntityMapping` references source/destination applications and uniquely
  identifies a mapping by `(source_application, destination_application, name)`.
- `WebhookEndpoint` protects its source application reference and stores an
  encrypted signing secret. `WebhookDelivery` protects its endpoint and has an
  optional event reference using `SET_NULL`.
- `IntegrationLog` has an optional application reference using `SET_NULL` and
  indexed status/time and application/time fields. Authentication separately
  stores application roles, role audit logs, and administrative audit logs.

## Phase 1 data model

```text
ProviderDefinition (connector_id unique)
        ↑ optional PROTECT
Application (existing connection and encrypted credentials)
        ↑ PROTECT, one-to-many
ApiOperation (operation_key unique per application)
        ↑ optional PROTECT             ↑ optional PROTECT
EventDefinition ───────────────────────┘
        │
        └── optional PROTECT → EntityMapping

IntegrationEvent → existing EventDefinition reference
```

### `ProviderDefinition`

- `connector_id`: stable, unique connector identifier; it is not a vendor name
  requirement and does not install or activate code.
- `display_name`, `description`, and non-secret JSON `capabilities`.
- `is_active` defaults to `False`.
- Applications may optionally reference a provider definition. The nullable
  relation preserves all existing application rows.

### `ApiOperation`

- Belongs to one application through a protected foreign key.
- `operation_key` is a stable identifier unique within that application;
  `name` is the display label.
- Defines an HTTP method and a relative endpoint path.
- `is_active` defaults to `False`.
- Stores non-secret JSON request, response, and pagination configuration, plus
  an explicit pagination strategy.
- Has a database uniqueness constraint for `(application, operation_key)` and
  an index for `(application, is_active)`.

Operation paths reject absolute URLs, host changes, query strings, fragments,
backslashes, control characters, and dot-segment traversal. Configuration JSON
must be an object and rejects credential-like key names. Actual authentication
material remains in the existing encrypted application credential fields.

### Existing event models

`EventDefinition` now optionally references source and destination operations
and one explicit entity mapping. API and model validation ensure that the
operations and mapping match the route’s source/destination applications.
`PROTECT` prevents deleting configuration that a route references. Null
defaults preserve existing definitions. Existing routes without an explicit
mapping retain their previous mapping-selection behavior.

`IntegrationEvent` continues to reference its event definition and retains its
existing idempotency and retry state. It does not yet snapshot operation
versions; a later execution phase must address changes to configuration after
an event has been queued.

## Service contracts

The contracts in `integrations/contracts.py` are structural interfaces only:

- `RestExecutor`: generic HTTP request execution; the existing secure
  `ApplicationHTTPClient` is reusable.
- `AuthenticationProvider` and `AuthenticationProviderResolver`: authentication
  header production and provider resolution; existing implementations remain
  in use.
- `Connector` and `ConnectorResolver`: explicit connector identification and
  resolution, independent of application names or types.
- `PaginationStrategy`: iterate operation pages using declared pagination
  configuration.
- `MappingExecutor`: transform a mapping and input object.
- `SynchronizationService`: coordinate synchronization and produce a delivery
  result.
- `DeliveryResult`: reports confirmation, HTTP status, and sanitized detail.
  The existing `DeliveryConfirmation` and retryable
  `DestinationDeliveryError` implement the delivery boundary.

The event destination adapter registry accepts explicit connector-keyed
registrations. No connector is registered in Phase 1. A database provider
definition alone is therefore insufficient to dispatch an event.

## API contracts

The new endpoints use existing Django session authentication, CSRF protection,
and `ApplicationConfigurationPermission` (`applications.view` for reads,
`applications.manage` for create/update, and `settings.manage` for deletes).
Create, update, and delete actions are recorded in the existing administrative
audit log.

### Provider definitions

- `GET /api/integrations/providers/` and
  `GET /api/integrations/providers/{id}/`: return provider records.
- `POST /api/integrations/providers/`: accepts `connector_id`,
  `display_name`, optional `description`, optional non-secret `capabilities`,
  and optional `is_active`. New definitions default inactive.
- `PUT` and `PATCH /api/integrations/providers/{id}/`: replace or partially
  update those fields.
- `DELETE /api/integrations/providers/{id}/`: deletes only when no application
  references the definition; otherwise returns `409`.

### API operations

- `GET /api/integrations/operations/` and
  `GET /api/integrations/operations/{id}/`: return operation definitions.
- `POST /api/integrations/operations/`: accepts `application` (application
  primary key), `operation_key`, `name`, `method`, `endpoint_path`, optional
  request/response/pagination configuration, and optional `is_active`.
- `PUT` and `PATCH /api/integrations/operations/{id}/`: replace or partially
  update those fields.
- `DELETE /api/integrations/operations/{id}/`: deletes only when no event
  definition references the operation; otherwise returns `409`.

### Existing APIs

Application, event, mapping, webhook, authentication, and monitoring endpoints
retain their existing paths and fields. Application responses gain the optional
`provider_definition` primary key. Event-definition responses gain nullable
`source_operation`, `destination_operation`, and `entity_mapping` primary keys.
Existing React consumers ignore unknown fields, while the shared React context
preserves these identifiers for future use.

Existing API surfaces remain in place: `/api/integrations/applications/`,
`/api/events/definitions/`, `/api/events/events/`, `/api/events/ingest/`,
`/api/events/mappings/`, `/api/webhooks/endpoints/`,
`/api/webhooks/deliveries/`, `/api/webhooks/inbound/{token}/`,
`/api/auth/`, and `/api/monitoring/`. Existing event ingestion still accepts a
source application name for compatibility; future provider-independent
ingestion should use stable application identifiers without changing the
delivery routing contract in this phase.

Configuration writes only persist metadata; they do not test connections,
execute API operations, or initiate delivery. The API catalog includes the new
provider and operation routes.

## Integration lifecycle and responsibilities

1. **Application registration:** `Application` stores a connection identity;
   provider association is optional and never inferred from its name or type.
2. **Credential configuration:** the existing application serializer and
   Fernet-backed model storage accept credentials; API responses do not expose
   credential values.
3. **Connection testing:** the existing `ConnectionTestService` checks
   reachability and authentication configuration. A successful connection test
   does not prove an operation or synchronization works.
4. **Operation configuration:** `ApiOperation` stores inactive-by-default
   method, relative path, request/response metadata, and pagination metadata.
5. **Entity mapping:** `EntityMapping` transforms event data; an event
   definition can reference a specific mapping rather than relying on implicit
   selection.
6. **Event creation:** existing ingestion validates route and payload,
   enforces idempotency, persists the event, and logs queueing.
7. **Background processing:** the existing management command claims events
   only when both delivery feature flags and a verified registered adapter
   permit processing.
8. **Destination delivery:** a future connector will execute the selected
   destination operation through the secure generic HTTP client.
9. **Delivery confirmation:** the adapter must return explicit confirmation;
   connection success alone never marks an event delivered.
10. **Logging and retry:** existing event states, sanitized logs, delivery
    confirmation, retry classification, bounded backoff, and stale-claim
    recovery remain the responsibility of the event processor.

## Security considerations

- Preserve Fernet encryption and existing write-only credential fields.
- Keep operation and capability JSON free of credential values; reserved
  credential-like keys are rejected.
- Reuse session authentication, CSRF checks, existing role permissions, and
  administrative audit logging.
- Keep endpoint paths relative; Phase 2 must continue to use the secure HTTP
  client rather than constructing ad-hoc requests.
- Keep TLS verification, redirect-origin validation, DNS pinning, private
  network blocking, and disabled proxy behavior intact.
- Provider and operation definitions default inactive. External API and event
  delivery feature flags remain off by default; no provider is seeded or
  registered.
- Do not log credentials or event payloads in configuration audit records.

## Phase 1 acceptance criteria

- Additive migrations create provider and operation tables and nullable
  relations without deleting or rewriting existing application/event records.
- Provider/operation CRUD is protected by existing RBAC and audited.
- Relationship and configuration validation rejects invalid operation paths,
  secret-like configuration keys, and mismatched application references.
- Existing API fields and routes remain compatible; new React service functions
  use the existing CSRF-aware request layer.
- Connector selection is keyed by explicit connector ID; the default registry
  contains no adapters.
- Configuration creation makes no external requests.
- Existing backend tests and the requested Django checks pass; frontend build
  succeeds.

## Dependencies for Phase 2

No new package dependency is required for Phase 1. Existing `requests`,
`cryptography`, Django, and DRF are reused. Phase 2 requires verified external
API documentation and explicit connector implementations, followed by
operation execution, pagination strategy implementations, synchronization
orchestration, and durable delivery reconciliation. It must also define how
queued events bind to operation/configuration versions before execution.

The existing `process_events` management command remains the worker entry
point; this phase does not add Celery or another task queue.
