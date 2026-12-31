
from django.urls import include, path
from rest_framework.routers import DefaultRouter

from .views import (
    ApiOperationViewSet,
    IntegrationRuntimeCapabilitiesView,
    OperationConnectorCatalogView,
    integration_status,
    ApplicationListCreateView,
    ApplicationDetailView,
    ApplicationDeletionImpactView,
    ProviderDefinitionViewSet,
    test_application_connection,
    disconnect_application,
    reconnect_application,
    OAuthAuthorizationStartView,
    OAuthAuthorizationCallbackView,
)

router = DefaultRouter()
router.register('providers', ProviderDefinitionViewSet, basename='provider-definition')
router.register('operations', ApiOperationViewSet, basename='api-operation')

urlpatterns = [
    path('status/', integration_status, name='integration-status'),
    path('runtime-capabilities/', IntegrationRuntimeCapabilitiesView.as_view(), name='integration-runtime-capabilities'),
    path('operation-connectors/', OperationConnectorCatalogView.as_view(), name='operation-connector-catalog'),

    path(
        'applications/',
        ApplicationListCreateView.as_view(),
        name='application-list'
    ),

    path(
        'applications/<int:pk>/',
        ApplicationDetailView.as_view(),
        name='application-detail'
    ),
    path(
        'applications/<int:pk>/deletion-impact/',
        ApplicationDeletionImpactView.as_view(),
        name='application-deletion-impact',
    ),
    path(
        'applications/<int:pk>/test-connection/',
        test_application_connection,
        name='application-test-connection',
    ),
    path(
        'applications/<int:pk>/disconnect/',
        disconnect_application,
        name='application-disconnect',
    ),
    path(
        'applications/<int:pk>/reconnect/',
        reconnect_application,
        name='application-reconnect',
    ),
    path(
        'applications/<int:pk>/oauth/authorize/',
        OAuthAuthorizationStartView.as_view(),
        name='oauth-authorization-start',
    ),
    path(
        'oauth/callback/',
        OAuthAuthorizationCallbackView.as_view(),
        name='oauth-callback',
    ),
    path('', include(router.urls)),
]
