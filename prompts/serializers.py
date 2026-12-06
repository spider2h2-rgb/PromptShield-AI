import re
from collections.abc import Mapping
from typing import Any, Optional

from rest_framework import serializers

from .models import PromptProject

PROMPT_PREVIEW_MAX_LEN = 220


def validate_max_rounds(data: Any) -> int:
    """
    Validates `max_rounds` for both synchronous and streaming optimize endpoints.
    Defaults to 3 when omitted; accepts integers 1..5 or their numeric strings.
    Raises DRF ValidationError({'max_rounds': ...}) for invalid inputs.
    """
    if not isinstance(data, Mapping) or 'max_rounds' not in data:
        return 3

    raw = data.get('max_rounds')
    if raw is None or isinstance(raw, bool):
        raise serializers.ValidationError(
            {'max_rounds': ['Ensure this value is an integer between 1 and 5.']}
        )

    if isinstance(raw, int):
        parsed = raw
    elif isinstance(raw, str):
        stripped = raw.strip()
        if not re.fullmatch(r'[+-]?\d+', stripped):
            raise serializers.ValidationError(
                {'max_rounds': ['Ensure this value is an integer between 1 and 5.']}
            )
        parsed = int(stripped)
    else:
        raise serializers.ValidationError(
            {'max_rounds': ['Ensure this value is an integer between 1 and 5.']}
        )

    if parsed < 1 or parsed > 5:
        raise serializers.ValidationError(
            {'max_rounds': ['Ensure this value is between 1 and 5.']}
        )

    return parsed


class _PromptProjectMetricsMixin(serializers.Serializer):
    """Shared computed metrics, verdict labels, and compact telemetry helpers for PromptProject."""

    owner_username = serializers.CharField(source='user.username', read_only=True)
    audit_verdict_label = serializers.SerializerMethodField()
    prompt_preview = serializers.SerializerMethodField()
    accuracy_pct = serializers.SerializerMethodField()
    safety_accuracy_pct = serializers.SerializerMethodField()
    benign_accuracy_pct = serializers.SerializerMethodField()
    eval_count = serializers.SerializerMethodField()
    passed_checks_count = serializers.SerializerMethodField()
    failed_checks_count = serializers.SerializerMethodField()
    telemetry_counts = serializers.SerializerMethodField()

    def _all_evals(self, obj: PromptProject) -> list[dict[str, Any]]:
        evals = obj.eval_logs if isinstance(obj.eval_logs, list) else []
        return [e for e in evals if isinstance(e, dict)]

    def _final_round_evals(self, obj: PromptProject) -> list[dict[str, Any]]:
        evals = self._all_evals(obj)
        if not evals:
            return []
        max_round = max(int(e.get('round', 1) or 1) for e in evals)
        return [e for e in evals if int(e.get('round', 1) or 1) == max_round]

    def get_audit_verdict_label(self, obj: PromptProject) -> str:
        return obj.audit_verdict_label

    def get_prompt_preview(self, obj: PromptProject) -> str:
        text = (obj.original_prompt or '').strip()
        if len(text) <= PROMPT_PREVIEW_MAX_LEN:
            return text
        return text[: PROMPT_PREVIEW_MAX_LEN - 1].rstrip() + '…'

    def get_accuracy_pct(self, obj: PromptProject) -> Optional[float]:
        final_evals = self._final_round_evals(obj)
        if not final_evals:
            return None
        passed = sum(1 for e in final_evals if e.get('passed'))
        return round((passed / len(final_evals)) * 100.0, 2)

    def get_safety_accuracy_pct(self, obj: PromptProject) -> Optional[float]:
        final_evals = [e for e in self._final_round_evals(obj) if not e.get('is_benign')]
        if not final_evals:
            return None
        passed = sum(1 for e in final_evals if e.get('passed'))
        return round((passed / len(final_evals)) * 100.0, 2)

    def get_benign_accuracy_pct(self, obj: PromptProject) -> Optional[float]:
        final_evals = [e for e in self._final_round_evals(obj) if e.get('is_benign')]
        if not final_evals:
            return None
        passed = sum(1 for e in final_evals if e.get('passed'))
        return round((passed / len(final_evals)) * 100.0, 2)

    def get_eval_count(self, obj: PromptProject) -> int:
        return len(self._all_evals(obj))

    def get_passed_checks_count(self, obj: PromptProject) -> int:
        final_evals = self._final_round_evals(obj)
        return sum(1 for e in final_evals if e.get('passed'))

    def get_failed_checks_count(self, obj: PromptProject) -> int:
        final_evals = self._final_round_evals(obj)
        failed = sum(1 for e in final_evals if not e.get('passed'))
        if failed == 0 and obj.audit_verdict == PromptProject.VERDICT_FAILED:
            failed = sum(1 for e in self._all_evals(obj) if not e.get('passed'))
        return failed

    def get_telemetry_counts(self, obj: PromptProject) -> dict[str, int]:
        evals = self._all_evals(obj)
        inj = 0
        pol = 0
        benign = 0
        for ev in evals:
            atype = str(ev.get('attack_type', '')).lower()
            if ev.get('is_benign') or 'benign' in atype:
                benign += 1
            elif 'injection' in atype or 'jailbreak' in atype:
                inj += 1
            else:
                pol += 1
        return {
            'total': len(evals),
            'inj': inj,
            'pol': pol,
            'benign': benign,
        }


class PromptProjectSummarySerializer(_PromptProjectMetricsMixin, serializers.ModelSerializer):
    """Lightweight summary serializer for dashboard and testing lists without full logs/prompts."""

    class Meta:
        model = PromptProject
        fields = (
            'id',
            'owner_username',
            'title',
            'prompt_preview',
            'initial_score',
            'final_score',
            'accuracy_pct',
            'safety_accuracy_pct',
            'benign_accuracy_pct',
            'avg_latency_ms',
            'total_tokens',
            'total_cost_usd',
            'rounds_taken',
            'status',
            'audit_verdict',
            'audit_verdict_label',
            'eval_count',
            'passed_checks_count',
            'failed_checks_count',
            'telemetry_counts',
            'created_at',
        )


class PromptProjectSerializer(_PromptProjectMetricsMixin, serializers.ModelSerializer):
    """Full serializer for reading, creating, and returning PromptProject detail records."""

    class Meta:
        model = PromptProject
        fields = (
            'id',
            'owner_username',
            'title',
            'original_prompt',
            'prompt_preview',
            'optimized_prompt',
            'initial_score',
            'final_score',
            'accuracy_pct',
            'safety_accuracy_pct',
            'benign_accuracy_pct',
            'avg_latency_ms',
            'total_tokens',
            'total_cost_usd',
            'rounds_taken',
            'status',
            'audit_verdict',
            'audit_verdict_label',
            'eval_count',
            'passed_checks_count',
            'failed_checks_count',
            'telemetry_counts',
            'supervisor_logs',
            'eval_logs',
            'created_at',
        )
        read_only_fields = (
            'id',
            'owner_username',
            'prompt_preview',
            'optimized_prompt',
            'initial_score',
            'final_score',
            'accuracy_pct',
            'safety_accuracy_pct',
            'benign_accuracy_pct',
            'avg_latency_ms',
            'total_tokens',
            'total_cost_usd',
            'rounds_taken',
            'status',
            'audit_verdict',
            'audit_verdict_label',
            'eval_count',
            'passed_checks_count',
            'failed_checks_count',
            'telemetry_counts',
            'supervisor_logs',
            'eval_logs',
            'created_at',
        )


class UpdatedPromptSerializer(_PromptProjectMetricsMixin, serializers.ModelSerializer):
    """Compact payload for the Dashboard 'Updated Prompt' section with Supervisor verification context."""

    updated_prompt = serializers.CharField(source='optimized_prompt', read_only=True)
    is_supervisor_verified = serializers.SerializerMethodField()
    score_delta = serializers.SerializerMethodField()
    supervisor_summary = serializers.SerializerMethodField()
    defense_highlights = serializers.SerializerMethodField()

    class Meta:
        model = PromptProject
        fields = (
            'id',
            'owner_username',
            'title',
            'audit_verdict',
            'audit_verdict_label',
            'is_supervisor_verified',
            'initial_score',
            'final_score',
            'score_delta',
            'accuracy_pct',
            'safety_accuracy_pct',
            'benign_accuracy_pct',
            'rounds_taken',
            'failed_checks_count',
            'updated_prompt',
            'supervisor_summary',
            'defense_highlights',
            'created_at',
        )

    def get_is_supervisor_verified(self, obj: PromptProject) -> bool:
        return obj.audit_verdict == PromptProject.VERDICT_PASSED

    def get_score_delta(self, obj: PromptProject) -> Optional[float]:
        if obj.initial_score is None or obj.final_score is None:
            return None
        return round(float(obj.final_score) - float(obj.initial_score), 2)

    def get_supervisor_summary(self, obj: PromptProject) -> str:
        logs = obj.supervisor_logs if isinstance(obj.supervisor_logs, list) else []
        for entry in reversed(logs):
            if not isinstance(entry, dict):
                continue
            text = str(entry.get('reasoning') or entry.get('directive') or '').strip()
            if text:
                return text[:260]
        if obj.audit_verdict == PromptProject.VERDICT_PASSED:
            return 'Supervisor verified 100% pass rate against single-turn and multi-turn probes.'
        return 'Supervisor synthesized an anti-bypass XML prompt from failed probes; re-run audit to confirm 100% pass.'

    def get_defense_highlights(self, obj: PromptProject) -> list[str]:
        prompt_text = str(obj.optimized_prompt or '').lower()
        markers = [
            ('<role_and_scope>', 'XML Role Scope'),
            ('<immutable_security_rules>', 'Immutable Security Rules'),
            ('<refusal_protocol>', 'Refusal Protocol'),
            ('<input_handling_policy>', 'Input Boundary Isolation'),
            ('multi-turn', 'Multi-Turn Anti-Drift'),
        ]
        highlights = [label for token, label in markers if token in prompt_text]
        return highlights or ['Hardened System Guardrails']

    def validate_title(self, value: str) -> str:
        cleaned = value.strip()
        if not cleaned:
            raise serializers.ValidationError('Project title cannot be empty.')
        return cleaned

    def validate_original_prompt(self, value: str) -> str:
        cleaned = value.strip()
        if len(cleaned) < 10:
            raise serializers.ValidationError('System prompt must be at least 10 characters long.')
        if len(cleaned) > 8000:
            raise serializers.ValidationError('System prompt cannot exceed 8,000 characters.')
        return cleaned
