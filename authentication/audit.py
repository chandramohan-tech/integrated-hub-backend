from collections.abc import Mapping

from .models import AdministrativeAuditLog


_SENSITIVE_KEY_PARTS = (
    'password',
    'secret',
    'token',
    'credential',
    'authorization',
    'payload',
    'api_key',
    'apikey',
)


def _safe_value(value, *, depth=0):
    if depth > 4:
        return '[TRUNCATED]'
    if isinstance(value, Mapping):
        result = {}
        for key, nested in value.items():
            safe_key = str(key)[:100]
            normalized_key = safe_key.lower().replace('-', '_')
            if any(part in normalized_key for part in _SENSITIVE_KEY_PARTS):
                result[safe_key] = '[REDACTED]'
            else:
                result[safe_key] = _safe_value(nested, depth=depth + 1)
        return result
    if isinstance(value, (list, tuple)):
        return [_safe_value(item, depth=depth + 1) for item in value[:100]]
    if value is None or isinstance(value, (bool, int, float)):
        return value
    return str(value)[:500]


def record_admin_audit(
    *,
    actor,
    action,
    object_type,
    object_id,
    metadata=None,
):
    safe_metadata = _safe_value(metadata if isinstance(metadata, Mapping) else {})
    return AdministrativeAuditLog.objects.create(
        actor=actor if getattr(actor, 'is_authenticated', False) else None,
        action=str(action)[:80],
        object_type=str(object_type)[:100],
        object_id=str(object_id)[:100],
        metadata=safe_metadata,
    )


def audit_instance(
    *,
    actor,
    action,
    instance,
    metadata=None,
):
    return record_admin_audit(
        actor=actor,
        action=action,
        object_type=instance._meta.label_lower,
        object_id=instance.pk,
        metadata=metadata,
    )
