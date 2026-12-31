from django.db import migrations, models


class Migration(migrations.Migration):

    dependencies = [
        ('integrations', '0005_application_application_type_alter_application_name'),
    ]

    operations = [
        migrations.AddField(model_name='application', name='basic_username', field=models.TextField(blank=True, default='')),
        migrations.AddField(model_name='application', name='basic_password', field=models.TextField(blank=True, default='')),
        migrations.AddField(model_name='application', name='api_key_header', field=models.CharField(blank=True, default='X-API-Key', max_length=100)),
        migrations.AddField(model_name='application', name='api_key_prefix', field=models.CharField(blank=True, default='', max_length=100)),
        migrations.AddField(model_name='application', name='test_endpoint', field=models.CharField(blank=True, default='', max_length=500)),
        migrations.AddField(
            model_name='application',
            name='test_method',
            field=models.CharField(
                choices=[('GET', 'GET'), ('POST', 'POST'), ('PUT', 'PUT'), ('PATCH', 'PATCH'), ('DELETE', 'DELETE')],
                default='GET',
                max_length=10,
            ),
        ),
        migrations.AddField(model_name='application', name='is_active', field=models.BooleanField(default=True)),
        migrations.AddField(model_name='application', name='last_test_at', field=models.DateTimeField(blank=True, null=True)),
        migrations.AddField(model_name='application', name='last_test_result', field=models.CharField(blank=True, default='', max_length=500)),
        migrations.AlterField(
            model_name='application',
            name='status',
            field=models.CharField(
                choices=[('PENDING', 'Pending'), ('NOT_CONFIGURED', 'Not configured'), ('CONNECTED', 'Connected'), ('DISCONNECTED', 'Disconnected'), ('ERROR', 'Error')],
                default='PENDING',
                max_length=20,
            ),
        ),
    ]
