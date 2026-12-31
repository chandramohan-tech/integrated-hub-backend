from django.core.management import call_command
from django.test.runner import DiscoverRunner


class MySQLTestRunner(DiscoverRunner):
    def setup_databases(self, **kwargs):
        old_config = super().setup_databases(**kwargs)
        call_command(
            "createcachetable",
            "django_cache",
            database="default",
            verbosity=0,
        )
        return old_config
