from django.core.management import call_command
from django.core.management.base import BaseCommand


class Command(BaseCommand):
    help = 'Apply database migrations and idempotent seed/bootstrap data before deployment.'

    def handle(self, *args, **options):
        call_command('createcachetable', 'django_cache', database='default', verbosity=1)
        call_command('migrate', interactive=False, verbosity=1)
        call_command('seed_initial_data', verbosity=1)
        call_command('bootstrap_admin', verbosity=1)
