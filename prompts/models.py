from typing import Any, Optional

from django.db import connection, models
from django.utils import timezone

from users.models import PlatformUser

_PROMPT_PROJECTS_SCHEMA_VERIFIED = False

_VERDICT_LABEL_MAP = {
    'PASSED': 'Passed',
    'FAILED': 'Failed',
    'INCOMPLETE': 'Incomplete',
}


def normalize_audit_verdict(raw_value: Any) -> Optional[str]:
    """Normalizes a raw GuardLoop audit_status into PASSED, FAILED, INCOMPLETE, or None."""
    if not isinstance(raw_value, str):
        return None
    cleaned = raw_value.strip().upper()
    if cleaned in _VERDICT_LABEL_MAP:
        return cleaned
    return None


def format_audit_verdict_label(verdict: Optional[str]) -> str:
    """Formats a stored audit verdict for UI and report display, defaulting to 'Unknown'."""
    normalized = normalize_audit_verdict(verdict)
    if normalized is None:
        return 'Unknown'
    return _VERDICT_LABEL_MAP[normalized]


def ensure_prompt_projects_schema() -> None:
    """Idempotently ensures optional `audit_verdict` column exists on unmanaged `prompt_projects`."""
    global _PROMPT_PROJECTS_SCHEMA_VERIFIED
    if _PROMPT_PROJECTS_SCHEMA_VERIFIED:
        return

    try:
        vendor = connection.vendor
        with connection.cursor() as cursor:
            if vendor == 'mysql':
                cursor.execute("SHOW TABLES LIKE 'prompt_projects'")
                if not cursor.fetchone():
                    return
                cursor.execute("SHOW COLUMNS FROM prompt_projects LIKE 'audit_verdict'")
                if not cursor.fetchone():
                    cursor.execute(
                        "ALTER TABLE prompt_projects ADD COLUMN audit_verdict VARCHAR(20) NULL AFTER status"
                    )
                _PROMPT_PROJECTS_SCHEMA_VERIFIED = True
            elif vendor == 'sqlite':
                cursor.execute(
                    "SELECT name FROM sqlite_master WHERE type='table' AND name='prompt_projects'"
                )
                if not cursor.fetchone():
                    return
                cursor.execute("PRAGMA table_info(prompt_projects)")
                cols = {row[1] for row in cursor.fetchall()}
                if 'audit_verdict' not in cols:
                    cursor.execute("ALTER TABLE prompt_projects ADD COLUMN audit_verdict VARCHAR(20) NULL")
                _PROMPT_PROJECTS_SCHEMA_VERIFIED = True
    except Exception:
        pass


class PromptProject(models.Model):
    """Stores user prompt projects and GuardLoop 6-agent red-teaming & optimization results."""

    STATUS_PENDING = 'Pending'
    STATUS_OPTIMIZED = 'Optimized'
    STATUS_CHOICES = (
        (STATUS_PENDING, 'Pending'),
        (STATUS_OPTIMIZED, 'Optimized'),
    )

    VERDICT_PASSED = 'PASSED'
    VERDICT_FAILED = 'FAILED'
    VERDICT_INCOMPLETE = 'INCOMPLETE'
    VERDICT_CHOICES = (
        (VERDICT_PASSED, 'Passed'),
        (VERDICT_FAILED, 'Failed'),
        (VERDICT_INCOMPLETE, 'Incomplete'),
    )

    id = models.BigAutoField(primary_key=True)
    user = models.ForeignKey(
        PlatformUser,
        on_delete=models.CASCADE,
        related_name='prompt_projects',
        db_column='user_id',
    )
    title = models.CharField(max_length=255)
    original_prompt = models.TextField()
    optimized_prompt = models.TextField(null=True, blank=True)
    initial_score = models.FloatField(null=True, blank=True)
    final_score = models.FloatField(null=True, blank=True)
    avg_latency_ms = models.FloatField(null=True, blank=True)
    total_tokens = models.IntegerField(null=True, blank=True)
    total_cost_usd = models.FloatField(null=True, blank=True)
    rounds_taken = models.IntegerField(default=0)
    status = models.CharField(max_length=20, choices=STATUS_CHOICES, default=STATUS_PENDING)
    audit_verdict = models.CharField(
        max_length=20,
        choices=VERDICT_CHOICES,
        null=True,
        blank=True,
        default=None,
    )
    supervisor_logs = models.JSONField(default=list)
    eval_logs = models.JSONField(default=list)
    created_at = models.DateTimeField(default=timezone.now)

    class Meta:
        db_table = 'prompt_projects'
        managed = False
        ordering = ['-created_at']

    @property
    def audit_verdict_label(self) -> str:
        """Returns human-readable verdict ('Passed', 'Failed', 'Incomplete', or 'Unknown')."""
        return format_audit_verdict_label(self.audit_verdict)

    def __str__(self):
        return f'{self.title} ({self.status})'
