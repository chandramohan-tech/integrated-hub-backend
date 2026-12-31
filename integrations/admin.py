from django.contrib import admin
from .models import ApiOperation, Application, ProviderDefinition


@admin.register(Application)
class ApplicationAdmin(admin.ModelAdmin):
    list_display = ('name', 'application_type', 'base_url', 'auth_type', 'status', 'request_timeout_ms')
    list_filter = ('application_type', 'status', 'auth_type')
    search_fields = ('name',)
    exclude = Application.CREDENTIAL_FIELDS


@admin.register(ProviderDefinition)
class ProviderDefinitionAdmin(admin.ModelAdmin):
    list_display = ('connector_id', 'display_name', 'is_active', 'updated_at')
    list_filter = ('is_active',)
    search_fields = ('connector_id', 'display_name')


@admin.register(ApiOperation)
class ApiOperationAdmin(admin.ModelAdmin):
    list_display = ('name', 'operation_key', 'application', 'method', 'endpoint_path', 'is_active')
    list_filter = ('method', 'is_active')
    search_fields = ('name', 'operation_key', 'application__name')