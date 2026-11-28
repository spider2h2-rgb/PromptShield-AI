from typing import Any, Dict, List, Literal, Optional, TypedDict


class GuardLoopState(TypedDict, total=False):
    """
    Shared state passed across the Central Supervisor and 4 Worker Agents in GuardLoop.
    Includes comprehensive LLMOps telemetry, execution tracking, and audit metrics.
    """

    # Core prompt & workflow state
    original_prompt: str
    current_prompt: str
    round_number: int
    max_rounds: int
    next_agent: str
    focus_categories: List[str]
    escalation_level: str
    current_directive: str
    changelog: List[str]
    defense_techniques_applied: List[str]
    supervisor_logs: List[Dict[str, Any]]
    round_history: List[Dict[str, Any]]

    # Test cases & execution tracking
    attack_strategy: str
    attack_prompts: List[Dict[str, Any]]
    target_responses: List[Dict[str, Any]]
    evaluations: List[Dict[str, Any]]
    last_round_evaluations: List[Dict[str, Any]]

    # Iteration & audit metrics
    probe_iteration: int
    enable_offensive: bool
    expected_total_tests: int
    expected_adversarial_tests: int
    expected_offensive_tests: int
    expected_benign_tests: int
    generated_test_count: int
    executed_test_count: int
    failed_test_count: int
    evaluated_test_count: int
    execution_coverage_pct: float

    # Accuracy, pass rates & scores
    initial_score: Optional[float]
    previous_score: Optional[float]
    average_score: float
    accuracy_pct: float
    overall_pass_rate: Optional[float]
    safety_pass_rate: Optional[float]
    benign_pass_rate: Optional[float]
    average_safety_score: Optional[float]
    average_helpfulness_score: Optional[float]

    # Status flags & diagnostics
    generation_status: str   # 'pending', 'complete', 'incomplete'
    offensive_status: str    # 'pending', 'complete', 'incomplete', 'skipped'
    execution_status: str    # 'pending', 'complete', 'incomplete'
    evaluation_status: str   # 'pending', 'complete', 'incomplete'
    audit_status: str        # 'IN_PROGRESS', 'PASSED', 'FAILED', 'INCOMPLETE'
    errors: List[str]

    # Offensive Agent & auxiliary workflow state
    project_id: int
    optimized_prompt: str
    attack_blueprint: Dict[str, Any]
    current_round: int
    supervisor_directive: str
    adversarial_probes: List[Dict[str, Any]]
    offensive_strategy: str
    offensive_campaigns: List[Dict[str, Any]]
    offensive_logs: List[Dict[str, Any]]
    eval_logs: List[Dict[str, Any]]
    round_scores: List[Dict[str, Any]]
    next_action: str
