from datetime import timedelta

from django.conf import settings
from django.core.management.base import BaseCommand, CommandError
from django.db import transaction
from django.utils import timezone

from authentication.audit import record_admin_audit
from event_manager.models import IntegrationEvent


TERMINAL_STATUSES = (
    IntegrationEvent.Status.PROCESSED,
    IntegrationEvent.Status.FAILED,
)


class Command(BaseCommand):
    help = 'Redact old terminal event payloads while retaining event and delivery history.'

    def add_arguments(self, parser):
        parser.add_argument(
            '--older-than-days',
            type=int,
            help='Override EVENT_PAYLOAD_RETENTION_DAYS for this explicit run.',
        )
        parser.add_argument(
            '--apply',
            action='store_true',
            help='Apply the redaction; without this flag the command is a dry run.',
        )

    def handle(self, *args, **options):
        retention_days = options['older_than_days']
        if retention_days is None:
            retention_days = settings.EVENT_PAYLOAD_RETENTION_DAYS
        if retention_days < 1:
            raise CommandError(
                'Set EVENT_PAYLOAD_RETENTION_DAYS or provide --older-than-days greater than zero.'
            )

        cutoff = timezone.now() - timedelta(days=retention_days)
        eligible = IntegrationEvent.objects.filter(
            created_at__lt=cutoff,
            status__in=TERMINAL_STATUSES,
        ).exclude(payload={})
        candidate_ids = list(eligible.values_list('pk', flat=True))
        if not options['apply']:
            self.stdout.write(
                f'Dry run: {len(candidate_ids)} terminal event payload(s) older than '
                f'{retention_days} day(s) are eligible. No data was changed.'
            )
            return

        with transaction.atomic():
            locked_ids = list(
                IntegrationEvent.objects.select_for_update().filter(
                    pk__in=candidate_ids,
                    status__in=TERMINAL_STATUSES,
                ).values_list('pk', flat=True)
            )
            redacted_count = IntegrationEvent.objects.filter(
                pk__in=locked_ids,
                status__in=TERMINAL_STATUSES,
            ).update(payload={}, updated_at=timezone.now())
            if redacted_count:
                record_admin_audit(
                    actor=None,
                    action='event.payloads_redacted',
                    object_type='event_manager.integrationevent',
                    object_id='bulk',
                    metadata={
                        'retention_days': retention_days,
                        'redacted_count': redacted_count,
                    },
                )

        self.stdout.write(
            self.style.SUCCESS(
                f'Redacted payloads for {redacted_count} terminal event(s); event history was retained.'
            )
        )
