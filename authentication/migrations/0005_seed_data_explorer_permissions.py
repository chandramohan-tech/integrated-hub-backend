from django.db import migrations


PERMISSIONS = (
    ('app_data_collections_view', 'Can view centralized data collections'),
    ('app_data_collections_manage', 'Can manage centralized data collections'),
    ('app_data_records_view', 'Can view centralized data records'),
    ('app_data_records_delete', 'Can delete centralized data records'),
    ('app_data_ingestion_execute', 'Can execute centralized data ingestion'),
    ('app_data_ingestion_history_view', 'Can view centralized ingestion history'),
)

ADMIN_PERMISSION_CODES = {
    'app_data_collections_view',
    'app_data_collections_manage',
    'app_data_records_view',
    'app_data_records_delete',
    'app_data_ingestion_execute',
    'app_data_ingestion_history_view',
}


def seed_permissions(apps, schema_editor):
    ApplicationRole = apps.get_model('authentication', 'ApplicationRole')
    ContentType = apps.get_model('contenttypes', 'ContentType')
    Permission = apps.get_model('auth', 'Permission')
    content_type = ContentType.objects.get(app_label='authentication', model='applicationrole')
    permission_objects = {}
    for codename, name in PERMISSIONS:
        permission_objects[codename], _ = Permission.objects.get_or_create(
            content_type=content_type,
            codename=codename,
            defaults={'name': name},
        )
    for role_key in ('application_admin', 'application_super_admin'):
        role = ApplicationRole.objects.filter(key=role_key).first()
        if role:
            if role_key == 'application_admin':
                role.group.permissions.add(*[
                    permission_objects[codename]
                    for codename in ADMIN_PERMISSION_CODES
                ])
            else:
                role.group.permissions.add(*permission_objects.values())


class Migration(migrations.Migration):
    dependencies = [
        ('authentication', '0004_alter_applicationrole_options'),
    ]

    operations = [
        migrations.RunPython(seed_permissions, migrations.RunPython.noop),
    ]
