from django.urls import path

from .views import ApiCatalogView, IntegrationLogListView, MonitoringSummaryView, WorkerMonitoringView


urlpatterns = [
    path('logs/', IntegrationLogListView.as_view(), name='integration-log-list'),
    path('summary/', MonitoringSummaryView.as_view(), name='monitoring-summary'),
    path('workers/', WorkerMonitoringView.as_view(), name='worker-monitoring'),
    path('api-catalog/', ApiCatalogView.as_view(), name='api-catalog'),
]
