from django.urls import include, path
from rest_framework.routers import DefaultRouter

from .views import (
    EntityMappingViewSet,
    EventDefinitionViewSet,
    EventIngestView,
    IntegrationEventViewSet,
    SynchronizationRunViewSet,
)


router = DefaultRouter()
router.register('definitions', EventDefinitionViewSet, basename='event-definition')
router.register('events', IntegrationEventViewSet, basename='integration-event')
router.register('mappings', EntityMappingViewSet, basename='entity-mapping')
router.register('synchronization-runs', SynchronizationRunViewSet, basename='synchronization-run')

urlpatterns = [
    path('ingest/', EventIngestView.as_view(), name='event-ingest'),
    path('', include(router.urls)),
]
