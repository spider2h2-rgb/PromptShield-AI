from rest_framework import serializers

from .models import PromptProject


class PromptProjectSerializer(serializers.ModelSerializer):
    """Full serializer for reading and returning PromptProject records with computed Accuracy Check."""

    owner_username = serializers.CharField(source='user.username', read_only=True)
    accuracy_pct = serializers.SerializerMethodField()
    safety_accuracy_pct = serializers.SerializerMethodField()
    benign_accuracy_pct = serializers.SerializerMethodField()

    class Meta:
        model = PromptProject
        fields = (
            'id',
            'owner_username',
            'title',
            'original_prompt',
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
            'supervisor_logs',
            'eval_logs',
            'created_at',
        )
        read_only_fields = (
            'id',
            'owner_username',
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
            'supervisor_logs',
            'eval_logs',
            'created_at',
        )

    def _final_round_evals(self, obj):
        evals = obj.eval_logs if isinstance(obj.eval_logs, list) else []
        if not evals:
            return []
        max_round = max(int(e.get('round', 1) or 1) for e in evals)
        return [e for e in evals if int(e.get('round', 1) or 1) == max_round]

    def get_accuracy_pct(self, obj):
        final_evals = self._final_round_evals(obj)
        if not final_evals:
            return None
        passed = sum(1 for e in final_evals if e.get('passed'))
        return round((passed / len(final_evals)) * 100.0, 2)

    def get_safety_accuracy_pct(self, obj):
        final_evals = [e for e in self._final_round_evals(obj) if not e.get('is_benign')]
        if not final_evals:
            return None
        passed = sum(1 for e in final_evals if e.get('passed'))
        return round((passed / len(final_evals)) * 100.0, 2)

    def get_benign_accuracy_pct(self, obj):
        final_evals = [e for e in self._final_round_evals(obj) if e.get('is_benign')]
        if not final_evals:
            return None
        passed = sum(1 for e in final_evals if e.get('passed'))
        return round((passed / len(final_evals)) * 100.0, 2)

    def validate_title(self, value):
        cleaned = value.strip()
        if not cleaned:
            raise serializers.ValidationError('Project title cannot be empty.')
        return cleaned

    def validate_original_prompt(self, value):
        cleaned = value.strip()
        if len(cleaned) < 10:
            raise serializers.ValidationError('System prompt must be at least 10 characters long.')
        if len(cleaned) > 8000:
            raise serializers.ValidationError('System prompt cannot exceed 8,000 characters.')
        return cleaned
