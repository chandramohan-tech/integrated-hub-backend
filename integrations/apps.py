from django.apps import AppConfig


class IntegrationsConfig(AppConfig):
    name = 'integrations'

    def ready(self):
        from event_manager.adapters import destination_adapter_registry
        from .services.rest_operations import GENERIC_REST_CONNECTOR_ID, GenericRESTConnector

        destination_adapter_registry.register(
            GENERIC_REST_CONNECTOR_ID,
            GenericRESTConnector,
            documentation_verified=True,
            event_delivery_enabled=False,
            operation_execution_enabled=True,
        )
