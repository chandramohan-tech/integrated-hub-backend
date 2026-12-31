import time
import uuid
from datetime import timedelta

from django.core.cache import cache
from django.core.management.base import BaseCommand, CommandError
from django.db import transaction
from django.utils import timezone

from data_explorer.models import SynchronizationSchedule, WorkerHeartbeat
from data_explorer.services import create_ingestion_job


class Command(BaseCommand):
    help = 'Queue due MySQL-backed synchronization schedules.'

    def add_arguments(self, parser):
        parser.add_argument('--once', action='store_true')
        parser.add_argument('--poll-interval', type=float, default=30.0)

    def handle(self, *args, **options):
        if options['poll_interval'] <= 0:
            raise CommandError('--poll-interval must be greater than zero.')
        scheduler_id = uuid.uuid4().hex
        WorkerHeartbeat.objects.update_or_create(
            worker_identifier=scheduler_id,
            defaults={'worker_type': 'SCHEDULER', 'heartbeat_at': timezone.now(), 'status': 'ACTIVE'},
        )
        while True:
            cache.set('phase8.scheduler.%s' % scheduler_id, timezone.now().isoformat(), timeout=120)
            WorkerHeartbeat.objects.filter(worker_identifier=scheduler_id).update(
                heartbeat_at=timezone.now(), status='ACTIVE',
            )
            queued = self._queue_due()
            if queued:
                self.stdout.write(f'Queued {queued} scheduled ingestion job(s).')
            if options['once']:
                break
            time.sleep(options['poll_interval'])

    def _queue_due(self):
        now = timezone.now()
        queued = 0
        schedules = SynchronizationSchedule.objects.filter(
            is_enabled=True,
            mode__in=(SynchronizationSchedule.Mode.SCHEDULED, SynchronizationSchedule.Mode.HYBRID),
            next_scheduled_execution__lte=now,
        ).select_related('application', 'collection', 'collection__operation')
        for schedule in schedules:
            with transaction.atomic():
                schedule = SynchronizationSchedule.objects.select_for_update().get(pk=schedule.pk)
                if not schedule.is_enabled or schedule.next_scheduled_execution > now:
                    continue
                occurrence = schedule.next_scheduled_execution
                interval = schedule.interval_seconds()
                if not interval or interval < 60:
                    schedule.is_enabled = False
                    schedule.save(update_fields=('is_enabled', 'updated_at'))
                    continue
                identifier = f'schedule:{schedule.pk}:{occurrence.isoformat()}'
                try:
                    create_ingestion_job(
                        schedule.collection,
                        trigger_source='SCHEDULE',
                        schedule=schedule,
                        idempotency_identifier=identifier,
                    )
                except ValueError:
                    schedule.consecutive_failure_count += 1
                    schedule.last_execution_at = now
                    schedule.save(update_fields=('consecutive_failure_count', 'last_execution_at', 'updated_at'))
                    continue
                schedule.last_scheduled_execution = occurrence
                schedule.last_execution_at = now
                if occurrence < now - timedelta(seconds=interval * 2):
                    schedule.next_scheduled_execution = now + timedelta(seconds=interval)
                else:
                    schedule.next_scheduled_execution = occurrence + timedelta(seconds=interval)
                    if schedule.next_scheduled_execution <= now:
                        schedule.next_scheduled_execution = now + timedelta(seconds=interval)
                schedule.save(update_fields=('last_scheduled_execution', 'last_execution_at', 'next_scheduled_execution', 'updated_at'))
                queued += 1
        return queued
