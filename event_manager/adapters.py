from dataclasses import dataclass
from typing import Callable, Protocol

from integrations.models import Application


class DestinationDeliveryError(Exception):
    def __init__(self, message, *, retryable=False):
        super().__init__(message)
        self.retryable = retryable


class DestinationNotConfigured(DestinationDeliveryError):
    pass


@dataclass(frozen=True)
class DeliveryConfirmation:
    confirmed: bool
    status_code: int | None = None
    detail: str = ''


class DestinationAdapter(Protocol):
    def deliver(self, *, event, payload, idempotency_key) -> DeliveryConfirmation:
        ...


@dataclass(frozen=True)
class _AdapterRegistration:
    factory: Callable[[Application], DestinationAdapter]
    documentation_verified: bool
    event_delivery_enabled: bool
    operation_execution_enabled: bool


class DestinationAdapterRegistry:
    def __init__(self):
        self._registrations = {}

    def register(
        self,
        connector_id,
        factory,
        *,
        documentation_verified=False,
        event_delivery_enabled=True,
        operation_execution_enabled=False,
    ):
        if not isinstance(connector_id, str) or not connector_id.strip():
            raise ValueError('A connector identifier is required.')
        if not callable(factory):
            raise TypeError('An adapter factory must be callable.')
        if not isinstance(documentation_verified, bool):
            raise TypeError('documentation_verified must be a boolean.')
        if not isinstance(event_delivery_enabled, bool):
            raise TypeError('event_delivery_enabled must be a boolean.')
        if not isinstance(operation_execution_enabled, bool):
            raise TypeError('operation_execution_enabled must be a boolean.')
        connector_id = connector_id.strip()
        if connector_id in self._registrations:
            raise ValueError(f'Connector {connector_id} is already registered.')
        self._registrations[connector_id] = _AdapterRegistration(
            factory=factory,
            documentation_verified=documentation_verified,
            event_delivery_enabled=event_delivery_enabled,
            operation_execution_enabled=operation_execution_enabled,
        )

    def verified_connector_ids(self):
        return {
            connector_id
            for connector_id, registration in self._registrations.items()
            if registration.documentation_verified and registration.event_delivery_enabled
        }

    def verified_operation_connector_ids(self):
        return {
            connector_id
            for connector_id, registration in self._registrations.items()
            if registration.documentation_verified and registration.operation_execution_enabled
        }

    def resolve(self, application):
        provider = getattr(application, 'provider_definition', None)
        if provider is None or not provider.is_active:
            raise DestinationNotConfigured(
                'An active provider definition is not configured for this application.'
            )
        registration = self._registrations.get(provider.connector_id)
        if (
            registration is None
            or not registration.documentation_verified
            or not registration.event_delivery_enabled
        ):
            raise DestinationNotConfigured(
                'No verified destination adapter is registered for this connector.'
            )
        return registration.factory(application)

    def resolve_operation(self, application):
        provider = getattr(application, 'provider_definition', None)
        if provider is None or not provider.is_active:
            raise DestinationNotConfigured(
                'An active provider definition is not configured for this application.'
            )
        registration = self._registrations.get(provider.connector_id)
        if (
            registration is None
            or not registration.documentation_verified
            or not registration.operation_execution_enabled
        ):
            raise DestinationNotConfigured(
                'No verified operation connector is registered for this connector.'
            )
        return registration.factory(application)


destination_adapter_registry = DestinationAdapterRegistry()


def configured_connector_ids():
    return destination_adapter_registry.verified_connector_ids()


def adapter_for(application, *, registry=None):
    return (registry or destination_adapter_registry).resolve(application)
