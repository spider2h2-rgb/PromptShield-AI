from typing import Any

from django.core.management import call_command
from django.core.management.base import BaseCommand


class Command(BaseCommand):
    help = 'Runs Django migrations and idempotently initializes `users` and `prompt_projects` tables.'

    def handle(self, *args: Any, **options: Any) -> None:
        self.stdout.write('Running Django migrations...')
        call_command('migrate', interactive=False, stdout=self.stdout, stderr=self.stderr)

        self.stdout.write('Initializing `users` schema and seeding admin if absent...')
        call_command('init_users_db', stdout=self.stdout, stderr=self.stderr)

        self.stdout.write('Initializing `prompt_projects` schema...')
        call_command('init_prompts_db', stdout=self.stdout, stderr=self.stderr)

        self.stdout.write(self.style.SUCCESS('[OK] PromptShield AI database setup complete.'))
