import time

from django.conf import settings
from django.core.management.base import BaseCommand, CommandError

from event_manager.adapters import configured_connector_ids
from event_manager.processor import (
    outbound_delivery_enabled,
    process_pending_events,
    recover_stale_processing,
)
from event_manager.synchronization import (
    process_queued_synchronizations,
    recover_stale_synchronizations,
    synchronization_enabled,
)


class Command(BaseCommand):
    help = 'Process queued integration events in a separate worker process.'

    def add_arguments(self, parser):
        parser.add_argument('--once', action='store_true', help='Process one batch and exit.')
        parser.add_argument('--poll-interval', type=float, default=2.0)
        parser.add_argument('--batch-size', type=int, default=10)

    def handle(self, *args, **options):
        sync_enabled = synchronization_enabled()
        delivery_enabled = outbound_delivery_enabled()
        connector_ids = configured_connector_ids()
        if not sync_enabled and not delivery_enabled:
            raise CommandError(
                'Event delivery is disabled. Configure verified destination adapters, '
                'then enable both ENABLE_EVENT_DELIVERY and ENABLE_EXTERNAL_APPLICATION_APIS.'
            )
        if not sync_enabled and not connector_ids:
            raise CommandError(
                'No verified destination adapters are implemented. Events remain queued until '
                'vendor API documentation is available and the adapters are configured.'
            )
        if options['poll_interval'] <= 0:
            raise CommandError('--poll-interval must be greater than zero.')
        if not 1 <= options['batch_size'] <= 100:
            raise CommandError('--batch-size must be between 1 and 100.')
        if settings.EVENT_PROCESSING_LEASE_SECONDS < 1:
            raise CommandError('EVENT_PROCESSING_LEASE_SECONDS must be positive.')

        if sync_enabled:
            self.stdout.write(self.style.SUCCESS('Manual synchronization worker is enabled.'))
        if delivery_enabled and connector_ids:
            self.stdout.write(self.style.WARNING(
                'Event delivery worker is enabled, but built-in destination adapters remain '
                'unconfigured until verified API documentation is implemented.'
            ))
        while True:
            recovered_syncs = recover_stale_synchronizations() if sync_enabled else 0
            sync_results = process_queued_synchronizations(batch_size=options['batch_size']) if sync_enabled else []
            recovered_events = recover_stale_processing() if delivery_enabled and connector_ids else 0
            event_results = (
                process_pending_events(batch_size=options['batch_size'])
                if delivery_enabled and connector_ids
                else []
            )
            if recovered_syncs or sync_results or recovered_events or event_results:
                status_counts = {}
                for result in (*sync_results, *event_results):
                    status_counts[result.status] = status_counts.get(result.status, 0) + 1
                self.stdout.write(
                    f'Recovered {recovered_syncs} stale synchronization run(s) and '
                    f'{recovered_events} stale event(s); processed {len(sync_results)} '
                    f'synchronization run(s) and {len(event_results)} event(s): {status_counts}.'
                )
            if options['once']:
                break
            time.sleep(options['poll_interval'])
