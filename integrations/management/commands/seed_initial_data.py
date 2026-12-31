from django.core.management.base import BaseCommand

from integrations.models import Application, DeletedApplication


APPLICATIONS = {
    "HRM": "Human resources management integration.",
    "CRM": "Customer relationship management integration.",
    "PROJECT": "Project management integration.",
    "DIALER": "Dialer integration.",
}


class Command(BaseCommand):
    help = "Create the default application records without modifying existing configuration."

    def handle(self, *args, **options):
        created_count = 0
        for name, description in APPLICATIONS.items():
            if DeletedApplication.objects.filter(name__iexact=name).exists():
                continue
            if Application.objects.filter(name__iexact=name).exists():
                continue
            _, created = Application.objects.get_or_create(
                name=name,
                defaults={
                    "application_type": name,
                    "description": description,
                },
            )
            created_count += int(created)

        self.stdout.write(
            self.style.SUCCESS(
                f"Initial application data is ready ({created_count} record(s) created)."
            )
        )
