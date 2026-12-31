from datetime import timedelta

from django.core.management.base import BaseCommand, CommandError
from django.db import transaction
from django.utils import timezone

from data_explorer.models import CentralizedRecord, DataCollection, IngestionJob, IngestionRun


class Command(BaseCommand):
    help = 'Delete expired centralized records for explicitly configured retention policies.'

    def add_arguments(self, parser):
        parser.add_argument('--once', action='store_true')
        parser.add_argument('--batch-size', type=int, default=500)
        parser.add_argument('--collection-id', type=int)

    def handle(self, *args, **options):
        if not 1 <= options['batch_size'] <= 5000:
            raise CommandError('--batch-size must be between 1 and 5000.')
        qs = DataCollection.objects.filter(retention_days__gt=0)
        if options['collection_id']:
            qs = qs.filter(pk=options['collection_id'])
        total = 0
        for collection in qs.order_by('pk'):
            if IngestionRun.objects.filter(
                collection=collection,
                status__in=(IngestionRun.Status.PENDING, IngestionRun.Status.RUNNING),
            ).exists() or IngestionJob.objects.filter(
                collection=collection,
                status__in=(IngestionJob.Status.PENDING, IngestionJob.Status.RUNNING),
            ).exists():
                self.stdout.write(self.style.WARNING(f'Skipping collection {collection.pk}: active ingestion.'))
                continue
            cutoff = timezone.now() - timedelta(days=collection.retention_days)
            while True:
                with transaction.atomic():
                    ids = list(CentralizedRecord.objects.select_for_update().filter(
                        collection=collection,
                        updated_at__lt=cutoff,
                    ).order_by('pk').values_list('pk', flat=True)[:options['batch_size']])
                    if not ids:
                        break
                    deleted = CentralizedRecord.objects.filter(pk__in=ids).delete()[0]
                    total += deleted
                if options['once']:
                    break
        self.stdout.write(self.style.SUCCESS(f'Deleted {total} expired centralized record(s).'))
