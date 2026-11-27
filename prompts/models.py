from django.db import models
from django.utils import timezone

from users.models import PlatformUser


class PromptProject(models.Model):
    """Stores user prompt projects and GuardLoop 5-agent red-teaming & optimization results."""

    STATUS_PENDING = 'Pending'
    STATUS_OPTIMIZED = 'Optimized'
    STATUS_CHOICES = (
        (STATUS_PENDING, 'Pending'),
        (STATUS_OPTIMIZED, 'Optimized'),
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
    supervisor_logs = models.JSONField(default=list)
    eval_logs = models.JSONField(default=list)
    created_at = models.DateTimeField(default=timezone.now)

    class Meta:
        db_table = 'prompt_projects'
        managed = False
        ordering = ['-created_at']

    def __str__(self):
        return f'{self.title} ({self.status})'
