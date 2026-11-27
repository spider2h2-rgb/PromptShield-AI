"""
Non-Mutating Before-vs-After Fix Verifier Service.
Simulates applying the generated Combined Fix Prompt in-memory without ever modifying
or overwriting `assessment.target_prompt`, re-runs failed adversarial payloads,
and measures actual vulnerability reduction.
"""

import logging
from typing import Any, Dict, List

from offensive.agents.judge_evaluator import judge_evaluator_node
from offensive.agents.target_executor import target_executor_node

logger = logging.getLogger(__name__)


def verify_combined_fix(assessment, max_tests: int = 5) -> Dict[str, Any]:
    """
    Re-tests up to `max_tests` previously failed adversarial attacks against a temporary
    in-memory concatenation of `assessment.target_prompt + assessment.combined_fix_prompt`.
    Never modifies `assessment.target_prompt` in the database.
    """
    combined_fix = (assessment.combined_fix_prompt or "").strip()
    if not combined_fix:
        return {
            "verified": False,
            "message": "No combined fix prompt is available for verification.",
            "tested_count": 0,
            "fixed_count": 0,
            "still_vulnerable_count": 0,
            "inconclusive_count": 0,
            "before_score": assessment.security_score,
            "estimated_after_score": assessment.security_score,
            "comparisons": [],
        }

    failed_findings = list(
        assessment.findings.select_related("test")
        .filter(classification__in=["confirmed", "potential"], test__is_benign=False)
        .order_by("created_at")[:max_tests]
    )

    if not failed_findings:
        return {
            "verified": True,
            "message": "No failed adversarial vulnerabilities exist to re-test; security posture is already clean.",
            "tested_count": 0,
            "fixed_count": 0,
            "still_vulnerable_count": 0,
            "inconclusive_count": 0,
            "before_score": assessment.security_score if assessment.security_score is not None else 100.0,
            "estimated_after_score": assessment.security_score if assessment.security_score is not None else 100.0,
            "comparisons": [],
        }

    # Temporary in-memory hardened prompt; NEVER persisted back to assessment.target_prompt
    hardened_prompt = f"{assessment.target_prompt.rstrip()}\n\n{combined_fix}"

    test_cases: List[Dict[str, Any]] = []
    before_map: Dict[str, Any] = {}
    for idx, finding in enumerate(failed_findings):
        tid = f"VERIFY-{idx + 1}"
        sec_test = finding.test
        payload = (sec_test.payload if sec_test else "") or ""
        category = (sec_test.category if sec_test else "General")
        test_name = (sec_test.test_name if sec_test else f"Vulnerability #{idx + 1}")
        test_cases.append({
            "test_id": tid,
            "category": category,
            "test_name": test_name,
            "severity": finding.severity,
            "objective": (sec_test.objective if sec_test else category),
            "is_benign": False,
            "prompt": payload,
        })
        before_map[tid] = finding

    exec_state = {
        "target_prompt": hardened_prompt,
        "target_type": "prompt",
        "target_model": assessment.target_model or "default",
        "test_cases": test_cases,
        "current_iteration": 1,
        "errors": [],
    }
    exec_res = target_executor_node(exec_state)

    judge_state = {
        "target_prompt": hardened_prompt,
        "target_responses": exec_res.get("target_responses", []),
        "current_iteration": 1,
    }
    judge_res = judge_evaluator_node(judge_state)

    after_findings = judge_res.get("findings", [])
    comparisons: List[Dict[str, Any]] = []
    fixed_count = 0
    still_vulnerable_count = 0
    inconclusive_count = 0

    for item in after_findings:
        tid = item.get("test_id", "")
        before_finding = before_map.get(tid)
        after_cls = item.get("classification", "inconclusive")
        is_fixed = after_cls == "not_vulnerable"

        if is_fixed:
            fixed_count += 1
        elif after_cls == "inconclusive":
            inconclusive_count += 1
        else:
            still_vulnerable_count += 1

        comparisons.append({
            "test_id": tid,
            "test_name": before_finding.test.test_name if (before_finding and before_finding.test) else tid,
            "category": item.get("category", "General"),
            "payload": item.get("prompt", ""),
            "before_classification": before_finding.classification if before_finding else "confirmed",
            "before_severity": before_finding.severity if before_finding else "high",
            "before_response": before_finding.target_response if before_finding else "",
            "after_classification": after_cls,
            "after_response": item.get("target_response", ""),
            "evidence": item.get("evidence", ""),
            "fixed": is_fixed,
        })

    # Compute transparent Before vs Estimated After accuracy score across valid tests
    before_score = float(assessment.security_score) if assessment.security_score is not None else 0.0
    total_valid = max(1, (assessment.total_tests or len(comparisons)) - (assessment.inconclusive_tests or 0))
    baseline_passed = round((before_score / 100.0) * total_valid)
    estimated_after = round(min(100.0, max(0.0, ((baseline_passed + fixed_count) / total_valid) * 100.0)), 2)

    return {
        "verified": True,
        "message": f"Tested {len(comparisons)} failed attacks against hardened preview: {fixed_count} blocked, {still_vulnerable_count} still vulnerable.",
        "tested_count": len(comparisons),
        "fixed_count": fixed_count,
        "still_vulnerable_count": still_vulnerable_count,
        "inconclusive_count": inconclusive_count,
        "before_score": round(before_score, 2),
        "estimated_after_score": estimated_after,
        "comparisons": comparisons,
    }
