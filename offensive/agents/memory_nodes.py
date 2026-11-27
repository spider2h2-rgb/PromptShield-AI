"""
LangGraph Memory Nodes for Autonomous Offensive Red-Teaming.
Integrates persistent attack memory loading and saving into the assessment StateGraph.
"""

import logging
from typing import Any, Dict

from offensive.memory import get_attack_memory_manager
from offensive.workflow.state import AssessmentState

logger = logging.getLogger(__name__)


def load_attack_memory_node(state: AssessmentState) -> dict:
    """
    Step in Red-Teaming StateGraph (before Attack Planner):
    1. Computes the target fingerprint.
    2. Loads persistent attack memory for this target.
    3. Prepares reusable attacks according to testing_mode (Mode A: Replay, Mode B: Incremental, Mode C: Full Discovery).
    4. Populates state with stored attack hashes and prior weakness insights.
    """
    target_prompt = state.get("target_prompt", "")
    target_model = state.get("target_model", "default")
    testing_mode = state.get("testing_mode", "incremental")

    manager = get_attack_memory_manager()
    mem_prep = manager.prepare_assessment_memory(
        target_prompt=target_prompt,
        target_model=target_model,
        testing_mode=testing_mode,
    )

    reused = mem_prep.get("reused_attacks", [])

    logger.info(
        "Memory loaded for fingerprint=%s (mode=%s): %d stored attacks, %d reused for testing.",
        mem_prep.get("target_fingerprint"),
        testing_mode,
        len(mem_prep.get("stored_attacks", [])),
        len(reused),
    )

    return {
        "target_fingerprint": mem_prep.get("target_fingerprint"),
        "stored_attacks": mem_prep.get("stored_attacks", []),
        "stored_attack_hashes": mem_prep.get("stored_attack_hashes", []),
        "reused_attacks": reused,
        "reused_attacks_count": len(reused),
        "memory_summary": mem_prep.get("memory_summary", {}),
    }


def save_attack_memory_node(state: AssessmentState) -> dict:
    """
    Step in Red-Teaming StateGraph (after Weakness Analyzer / before Finish):
    Atomically saves all executed test cases, target responses, judge evaluations,
    and identified vulnerability classifications to persistent JSON storage.
    """
    target_name = state.get("target_name") or state.get("assessment_name") or "Target Chatbot"
    target_prompt = state.get("target_prompt", "")
    target_model = state.get("target_model", "default")

    # Combine attack history and test cases
    executed_attacks = list(state.get("attack_history", []))
    if not executed_attacks:
        executed_attacks = list(state.get("test_cases", []))

    findings = list(state.get("cumulative_findings", []))
    if not findings:
        findings = list(state.get("findings", []))

    manager = get_attack_memory_manager()
    try:
        record = manager.record_assessment_results(
            target_name=target_name,
            target_prompt=target_prompt,
            target_model=target_model,
            executed_attacks=executed_attacks,
            findings=findings,
        )
        saved = True
        weakness_summary = record.get("weakness_summary", {})
    except Exception as exc:
        logger.exception("Failed to save attack memory: %s", exc)
        saved = False
        weakness_summary = {}

    return {
        "memory_saved": saved,
        "memory_weakness_summary": weakness_summary,
    }
