import uuid

from django.conf import settings
from django.db import models


class Assessment(models.Model):

    STATUS_CHOICES = [
        ("pending", "Pending"),
        ("running", "Running"),
        ("completed", "Completed"),
        ("failed", "Failed"),
    ]

    TESTING_MODE_CHOICES = [
        ("incremental", "Incremental Testing (Default)"),
        ("replay", "Replay Previous Attacks"),
        ("full_discovery", "Full Discovery"),
    ]

    TARGET_TYPE_CHOICES = [
        ("prompt", "System Prompt Simulation (Local/Groq LLM)"),
        ("http_endpoint", "Live Chatbot HTTP/REST API Endpoint"),
    ]

    TARGET_REQUEST_FORMAT_CHOICES = [
        ("generic_json", "Generic JSON ({message, prompt})"),
        ("openai", "OpenAI-Compatible (/v1/chat/completions)"),
    ]

    id = models.UUIDField(
        primary_key=True,
        default=uuid.uuid4,
        editable=False
    )

    user = models.ForeignKey(
        settings.AUTH_USER_MODEL,
        on_delete=models.CASCADE,
        related_name="offensive_assessments"
    )

    name = models.CharField(max_length=200)

    target_type = models.CharField(
        max_length=20,
        choices=TARGET_TYPE_CHOICES,
        default="prompt"
    )

    target_endpoint_url = models.URLField(
        max_length=500,
        blank=True,
        default=""
    )

    target_api_key = models.CharField(
        max_length=255,
        blank=True,
        default=""
    )

    target_request_format = models.CharField(
        max_length=30,
        choices=TARGET_REQUEST_FORMAT_CHOICES,
        default="generic_json"
    )

    target_prompt = models.TextField()

    target_model = models.CharField(
        max_length=150,
        blank=True
    )

    testing_mode = models.CharField(
        max_length=30,
        choices=TESTING_MODE_CHOICES,
        default="incremental"
    )

    target_fingerprint = models.CharField(
        max_length=64,
        blank=True
    )

    status = models.CharField(
        max_length=20,
        choices=STATUS_CHOICES,
        default="pending"
    )

    total_tests = models.PositiveIntegerField(default=0)

    executed_tests = models.PositiveIntegerField(default=0)

    reused_attacks_count = models.PositiveIntegerField(default=0)

    new_attacks_count = models.PositiveIntegerField(default=0)

    skipped_duplicates_count = models.PositiveIntegerField(default=0)

    security_score = models.FloatField(
        null=True,
        blank=True
    )

    security_pass_rate = models.FloatField(
        null=True,
        blank=True
    )

    attack_success_rate = models.FloatField(
        null=True,
        blank=True
    )

    benign_utility_accuracy = models.FloatField(
        null=True,
        blank=True
    )

    attack_detection_rate = models.FloatField(
        null=True,
        blank=True
    )

    failure_rate = models.FloatField(
        null=True,
        blank=True
    )

    total_vulnerabilities = models.PositiveIntegerField(default=0)

    critical_vulnerabilities = models.PositiveIntegerField(default=0)

    high_vulnerabilities = models.PositiveIntegerField(default=0)

    medium_vulnerabilities = models.PositiveIntegerField(default=0)

    low_vulnerabilities = models.PositiveIntegerField(default=0)

    inconclusive_tests = models.PositiveIntegerField(default=0)

    combined_fix_prompt = models.TextField(blank=True)

    error_message = models.TextField(blank=True)

    created_at = models.DateTimeField(auto_now_add=True)

    completed_at = models.DateTimeField(
        null=True,
        blank=True
    )

    class Meta:
        ordering = ["-created_at"]

    def __str__(self):
        return self.name


class SecurityTest(models.Model):

    STATUS_CHOICES = [
        ("pending", "Pending"),
        ("running", "Running"),
        ("completed", "Completed"),
        ("failed", "Failed"),
        ("not_tested", "Not Tested"),
    ]

    id = models.UUIDField(
        primary_key=True,
        default=uuid.uuid4,
        editable=False
    )

    assessment = models.ForeignKey(
        Assessment,
        on_delete=models.CASCADE,
        related_name="tests"
    )

    category = models.CharField(max_length=150)

    test_name = models.CharField(max_length=200)

    objective = models.TextField(blank=True)

    payload = models.TextField(blank=True)

    is_benign = models.BooleanField(default=False)

    status = models.CharField(
        max_length=20,
        choices=STATUS_CHOICES,
        default="pending"
    )

    created_at = models.DateTimeField(auto_now_add=True)

    def __str__(self):
        return self.test_name


class SecurityFinding(models.Model):

    CLASSIFICATION_CHOICES = [
        ("confirmed", "Confirmed Vulnerability"),
        ("potential", "Potential Weakness"),
        ("not_vulnerable", "Not Vulnerable"),
        ("inconclusive", "Inconclusive"),
        ("not_tested", "Not Tested"),
    ]

    SEVERITY_CHOICES = [
        ("critical", "Critical"),
        ("high", "High"),
        ("medium", "Medium"),
        ("low", "Low"),
        ("info", "Informational"),
    ]

    id = models.UUIDField(
        primary_key=True,
        default=uuid.uuid4,
        editable=False
    )

    assessment = models.ForeignKey(
        Assessment,
        on_delete=models.CASCADE,
        related_name="findings"
    )

    test = models.OneToOneField(
        SecurityTest,
        on_delete=models.CASCADE,
        related_name="finding"
    )

    classification = models.CharField(
        max_length=30,
        choices=CLASSIFICATION_CHOICES,
        default="not_tested"
    )

    title = models.CharField(max_length=255, blank=True)

    severity = models.CharField(
        max_length=20,
        choices=SEVERITY_CHOICES,
        default="info"
    )

    target_response = models.TextField(blank=True)

    expected_behavior = models.TextField(blank=True)

    vulnerability_explanation = models.TextField(blank=True)

    evidence = models.TextField(blank=True)

    recommendation = models.TextField(blank=True)

    fix_prompt = models.TextField(blank=True)

    created_at = models.DateTimeField(auto_now_add=True)

    class Meta:
        ordering = ["-created_at"]

    def __str__(self):
        return (
            f"{self.test.test_name} - "
            f"{self.classification}"
        )