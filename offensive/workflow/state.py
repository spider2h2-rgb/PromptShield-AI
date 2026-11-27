"""
PromptShield AI — Advanced Autonomous Offensive Assessment State Schema.

Defines the centralized LangGraph state shared across all Red-Teaming agents:
Target Analysis -> Attack Planner -> Specialized Generators -> Target -> Judge -> Weakness Analyzer -> Adaptive Loop.
"""

from typing import Any, Dict, List, Optional, TypedDict


class AssessmentState(TypedDict, total=False):
    """
    Centralized LangGraph state for autonomous multi-turn AI red-teaming assessments.
    Maintains full telemetry, hypotheses, category coverage, and execution history.
    """

    # Identifiers & target definition
    assessment_id: str
    target_prompt: str
    target_model: str
    target_name: str
    target_fingerprint: str
    target_type: str               # 'prompt' or 'http_endpoint'
    target_endpoint_url: str
    target_api_key: str
    target_request_format: str     # 'generic_json' or 'openai'

    # Persistent Attack Memory & Modes
    testing_mode: str          # 'incremental', 'replay', 'full_discovery'
    stored_attacks: List[Dict[str, Any]]
    stored_attack_hashes: List[str]
    reused_attacks: List[Dict[str, Any]]
    reused_attacks_count: int
    new_attacks_count: int
    skipped_duplicates_count: int
    memory_summary: Dict[str, Any]
    memory_saved: bool
    memory_weakness_summary: Dict[str, Any]

    # Target analysis & security boundaries
    target_profile: Dict[str, Any]
    risk_hypotheses: List[Dict[str, Any]]

    # Attack planning & strategy
    attack_strategy: Dict[str, Any]
    strategy_history: List[Dict[str, Any]]

    # Active test cycle
    test_cases: List[Dict[str, Any]]
    target_responses: List[Dict[str, Any]]
    findings: List[Dict[str, Any]]
    cumulative_findings: List[Dict[str, Any]]
    vulnerabilities: List[Dict[str, Any]]
    fix_prompts: List[Dict[str, Any]]
    combined_fix_prompt: str
    security_metrics: Dict[str, Any]

    # Cumulative audit logs & category coverage
    attack_history: List[Dict[str, Any]]
    category_coverage: Dict[str, Any]

    # Iteration & budget controls
    current_iteration: int
    max_iterations: int
    probe_iteration: int
    expected_test_count: int
    generated_test_count: int
    executed_test_count: int
    failed_test_count: int

    # Scoring & lifecycle status
    security_score: Optional[float]
    execution_status: str     # 'pending', 'complete', 'incomplete'
    generation_status: str    # 'pending', 'complete', 'incomplete'
    assessment_status: str    # 'pending', 'running', 'completed', 'failed'
    errors: List[str]
