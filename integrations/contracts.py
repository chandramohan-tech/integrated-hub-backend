from __future__ import annotations

from collections.abc import Iterator, Mapping
from typing import TYPE_CHECKING, Any, Protocol

if TYPE_CHECKING:
    from event_manager.models import EntityMapping, IntegrationEvent
    from integrations.models import ApiOperation, Application


class RestExecutor(Protocol):
    def request(self, method: str, endpoint: str, **kwargs: Any) -> Any:
        ...


class AuthenticationProvider(Protocol):
    def headers_for(self, application: Application) -> Mapping[str, str]:
        ...


class AuthenticationProviderResolver(Protocol):
    def provider_for(self, application: Application) -> AuthenticationProvider:
        ...


class Connector(Protocol):
    def deliver(
        self,
        *,
        event: IntegrationEvent,
        payload: Mapping[str, Any],
        idempotency_key: str,
    ) -> DeliveryResult:
        ...


class ConnectorResolver(Protocol):
    def resolve(self, application: Application) -> Connector:
        ...


class PaginationStrategy(Protocol):
    def iter_pages(
        self,
        executor: RestExecutor,
        operation: ApiOperation,
        *,
        params: Mapping[str, Any],
    ) -> Iterator[Any]:
        ...


class MappingExecutor(Protocol):
    def apply(
        self,
        mapping: EntityMapping,
        payload: Mapping[str, Any],
    ) -> Mapping[str, Any]:
        ...


class DeliveryResult(Protocol):
    confirmed: bool
    status_code: int | None
    detail: str


class SynchronizationService(Protocol):
    def synchronize(self, event: IntegrationEvent) -> DeliveryResult:
        ...
