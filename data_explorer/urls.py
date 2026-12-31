from django.urls import include, path
from rest_framework.routers import DefaultRouter

from .views import (
    CentralizedRecordDetailView,
    DataCollectionViewSet,
    DataExplorerSummaryView,
    IngestionRunViewSet,
    IngestionJobViewSet,
    SynchronizationScheduleViewSet,
)

router = DefaultRouter()
router.register('collections', DataCollectionViewSet, basename='data-collection')
router.register('ingestion-runs', IngestionRunViewSet, basename='data-ingestion-run')
router.register('schedules', SynchronizationScheduleViewSet, basename='sync-schedule')
router.register('jobs', IngestionJobViewSet, basename='ingestion-job')

urlpatterns = [
    path('summary/', DataExplorerSummaryView.as_view(), name='data-explorer-summary'),
    path('records/<int:pk>/', CentralizedRecordDetailView.as_view(), name='centralized-record-detail'),
    path('', include(router.urls)),
]
