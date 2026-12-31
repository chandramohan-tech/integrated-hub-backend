from django.urls import include, path
from rest_framework.routers import DefaultRouter

from .views import (
    InboundWebhookView,
    WebhookDeliverySummaryView,
    WebhookDeliveryViewSet,
    WebhookEndpointViewSet,
)


router = DefaultRouter()
router.register('endpoints', WebhookEndpointViewSet, basename='webhook-endpoint')
router.register('deliveries', WebhookDeliveryViewSet, basename='webhook-delivery')

urlpatterns = [
    path('deliveries/summary/', WebhookDeliverySummaryView.as_view(), name='webhook-delivery-summary'),
    path('inbound/<uuid:token>/', InboundWebhookView.as_view(), name='webhook-inbound'),
    path('', include(router.urls)),
]
