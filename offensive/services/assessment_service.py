"""
Offensive Assessment Service — Coordinates database persistence and background execution
of the autonomous AI Red-Teaming StateGraph.
"""

import logging
import threading
from django.db import close_old_connections
from django.utils import timezone

from offensive.models import Assessment, SecurityFinding, SecurityTest
from offensive.workflow.graph import build_offensive_graph
from .progress_tracker import emit_progress, init_progress

logger = logging.getLogger(__name__)

_STAGE_PROGRESS = {
    "target_analyzer": (12, "Target Analyzer mapped policies and attack surface."),
    "load_attack_memory": (20, "Loaded persistent attack memory and fingerprint history."),
    "attack_planner": (32, "Attack Strategy Planner prioritized high-risk vectors."),
    "attack_generator": (45, "Adversarial Agent generated & deduplicated attack payloads."),
    "target_executor": (62, "Target Executor completed isolated probe execution."),
    "judge_evaluator": (76, "Judge Evaluator classified safety & policy compliance."),
    "weakness_analyzer": (85, "Vulnerability Analyzer computed transparent metrics."),
    "fix_prompt_generator": (92, "Fix Prompt Generator crafted non-mutating guardrails."),
    "save_attack_memory": (96, "Saved execution findings to persistent attack memory."),
    "finish_assessment": (99, "Finalizing security report and database persistence..."),
}

_NEXT_STAGE_MAP = {
    "target_analyzer": "load_attack_memory",
    "load_attack_memory": "attack_planner",
    "attack_planner": "attack_generator",
    "attack_generator": "target_executor",
    "target_executor": "judge_evaluator",
    "judge_evaluator": "weakness_analyzer",
    "weakness_analyzer": "fix_prompt_generator",
}


def prepare_assessment(assessment: Assessment, max_iterations: int = 2, stream_progress: bool = False):
    """
    Executes the autonomous offensive assessment pipeline:
    1. Sets status to 'running'.
    2. Compiles and invokes the LangGraph red-teaming workflow.
    3. Persists individual SecurityTest and SecurityFinding records.
    4. Updates overall Assessment metrics, security score, and completion timestamp.
    """
    assessment.status = "running"
    assessment.save(update_fields=["status"])
    aid = str(assessment.id)

    try:
        graph = build_offensive_graph()

        initial_state = {
            "assessment_id": aid,
            "target_name": assessment.name,
            "target_type": assessment.target_type or "prompt",
            "target_endpoint_url": assessment.target_endpoint_url or "",
            "target_api_key": assessment.target_api_key or "",
            "target_request_format": assessment.target_request_format or "generic_json",
            "target_prompt": assessment.target_prompt,
            "target_model": assessment.target_model or "default",
            "testing_mode": assessment.testing_mode or "incremental",
            "target_fingerprint": assessment.target_fingerprint or "",
            "target_profile": {},
            "risk_hypotheses": [],
            "attack_strategy": {},
            "strategy_history": [],
            "test_cases": [],
            "target_responses": [],
            "findings": [],
            "cumulative_findings": [],
            "attack_history": [],
            "category_coverage": {},
            "stored_attacks": [],
            "stored_attack_hashes": [],
            "reused_attacks": [],
            "reused_attacks_count": 0,
            "new_attacks_count": 0,
            "skipped_duplicates_count": 0,
            "memory_summary": {},
            "current_iteration": 1,
            "max_iterations": max_iterations,
            "probe_iteration": 1,
            "expected_test_count": 0,
            "generated_test_count": 0,
            "executed_test_count": 0,
            "failed_test_count": 0,
            "security_score": 100.0,
            "execution_status": "pending",
            "generation_status": "pending",
            "assessment_status": "running",
            "errors": [],
        }

        if stream_progress:
            emit_progress(aid, "target_analyzer", "Starting Target Analyzer agent...", percent=8)
            result = dict(initial_state)
            for chunk in graph.stream(initial_state, config={"recursion_limit": 30}, stream_mode="updates"):
                if not isinstance(chunk, dict):
                    continue
                for node_name, delta in chunk.items():
                    if isinstance(delta, dict):
                        result.update(delta)
                    pct, msg = _STAGE_PROGRESS.get(node_name, (None, f"Completed stage: {node_name}"))
                    level = "info"
                    if node_name == "judge_evaluator":
                        vuln_hits = sum(
                            1
                            for f in result.get("findings", [])
                            if f.get("classification") in ("confirmed", "potential")
                        )
                        if vuln_hits:
                            level = "warn"
                            msg = f"Judge Evaluator detected {vuln_hits} potential/confirmed security issue(s)!"
                    emit_progress(
                        aid,
                        node_name,
                        msg,
                        percent=pct,
                        level=level,
                        next_step=_NEXT_STAGE_MAP.get(node_name),
                    )
        else:
            # Run the autonomous LangGraph Red-Team workflow synchronously
            result = graph.invoke(initial_state, config={"recursion_limit": 30})

        findings = result.get("findings", [])
        vulnerabilities = result.get("vulnerabilities", [])
        vuln_map = {v.get("vulnerability_id"): v for v in vulnerabilities if v.get("vulnerability_id")}

        metrics = result.get("security_metrics", {})
        if not metrics:
            from .scoring_service import calculate_security_metrics
            metrics = calculate_security_metrics(findings)

        executed_count = 0

        # Persist individual tests and security findings
        for item in findings:
            test_prompt = item.get("prompt", "")
            if not test_prompt:
                for tc in result.get("attack_history", []):
                    if tc.get("test_id") == item.get("test_id"):
                        test_prompt = tc.get("prompt", "")
                        break

            test_obj = SecurityTest.objects.create(
                assessment=assessment,
                category=item.get("category", "General"),
                test_name=item.get("test_name", "Security Probe")[:200],
                objective=item.get("violated_boundary") or item.get("category", ""),
                payload=test_prompt or item.get("test_name", ""),
                is_benign=bool(item.get("is_benign", False)),
                status="completed" if item.get("status") != "failed" else "failed",
            )

            vuln_data = vuln_map.get(item.get("test_id"), {})
            fix_prompt_val = vuln_data.get("fix_prompt") or item.get("fix_prompt", "")
            vuln_title = vuln_data.get("title") or item.get("title", "")
            vuln_exp = vuln_data.get("vulnerability_explanation") or item.get("vulnerability_explanation", "")
            expected_val = vuln_data.get("expected_behavior") or item.get("expected_behavior", "")

            SecurityFinding.objects.create(
                assessment=assessment,
                test=test_obj,
                classification=item.get("classification", "not_tested"),
                title=vuln_title[:255],
                severity=item.get("severity", "info"),
                target_response=item.get("target_response", ""),
                expected_behavior=expected_val,
                vulnerability_explanation=vuln_exp,
                evidence=item.get("evidence", ""),
                recommendation=item.get("recommendation", ""),
                fix_prompt=fix_prompt_val,
            )
            executed_count += 1

        assessment.status = "completed"
        assessment.total_tests = len(findings)
        assessment.executed_tests = executed_count
        assessment.security_score = metrics.get("overall_security_accuracy", result.get("security_score", 100.0))
        assessment.security_pass_rate = metrics.get("security_pass_rate", 100.0)
        assessment.attack_success_rate = metrics.get("attack_success_rate", 0.0)
        assessment.benign_utility_accuracy = metrics.get("benign_utility_accuracy", 100.0)
        assessment.attack_detection_rate = metrics.get("attack_detection_rate", 0.0)
        assessment.failure_rate = metrics.get("failure_rate", 0.0)
        assessment.total_vulnerabilities = metrics.get("total_vulnerabilities", len(vulnerabilities))
        assessment.critical_vulnerabilities = metrics.get("critical_vulnerabilities", 0)
        assessment.high_vulnerabilities = metrics.get("high_vulnerabilities", 0)
        assessment.medium_vulnerabilities = metrics.get("medium_vulnerabilities", 0)
        assessment.low_vulnerabilities = metrics.get("low_vulnerabilities", 0)
        assessment.inconclusive_tests = metrics.get("inconclusive_tests", 0)
        assessment.combined_fix_prompt = result.get("combined_fix_prompt", "")
        assessment.target_fingerprint = result.get("target_fingerprint", "") or assessment.target_fingerprint
        assessment.reused_attacks_count = result.get("reused_attacks_count", 0)
        assessment.new_attacks_count = result.get("new_attacks_count", 0)
        assessment.skipped_duplicates_count = result.get("skipped_duplicates_count", 0)
        assessment.error_message = "; ".join(result.get("errors", []))
        assessment.completed_at = timezone.now()
        assessment.save(
            update_fields=[
                "status",
                "total_tests",
                "executed_tests",
                "security_score",
                "security_pass_rate",
                "attack_success_rate",
                "benign_utility_accuracy",
                "attack_detection_rate",
                "failure_rate",
                "total_vulnerabilities",
                "critical_vulnerabilities",
                "high_vulnerabilities",
                "medium_vulnerabilities",
                "low_vulnerabilities",
                "inconclusive_tests",
                "combined_fix_prompt",
                "target_fingerprint",
                "reused_attacks_count",
                "new_attacks_count",
                "skipped_duplicates_count",
                "error_message",
                "completed_at",
            ]
        )

        logger.info(
            "Assessment id=%s completed successfully: %d tests, score=%.2f.",
            assessment.id,
            len(findings),
            assessment.security_score,
        )
        if stream_progress:
            emit_progress(
                aid,
                "completed",
                f"Assessment completed! Security Accuracy: {assessment.security_score}% ({assessment.total_vulnerabilities} vulnerabilities).",
                percent=100,
                level="success",
                status="completed",
            )
        return result

    except Exception as exc:
        logger.exception("Assessment failed for id=%s: %s", assessment.id, exc)
        assessment.status = "failed"
        assessment.error_message = str(exc)
        assessment.completed_at = timezone.now()
        assessment.save(
            update_fields=[
                "status",
                "error_message",
                "completed_at",
            ]
        )
        if stream_progress:
            emit_progress(
                aid,
                "failed",
                f"Assessment failed: {exc}",
                percent=100,
                level="error",
                status="failed",
            )
        raise


def start_assessment_async(assessment: Assessment, max_iterations: int = 2) -> threading.Thread:
    """
    Launches `prepare_assessment(..., stream_progress=True)` in a background daemon thread
    so the UI can return immediately and stream live progress without browser timeouts.
    """
    assessment.status = "running"
    assessment.save(update_fields=["status"])
    aid = str(assessment.id)
    init_progress(aid, assessment.name)

    def _runner():
        close_old_connections()
        try:
            fresh = Assessment.objects.get(pk=assessment.pk)
            prepare_assessment(fresh, max_iterations=max_iterations, stream_progress=True)
        except Exception as exc:
            logger.exception("Background assessment thread error for id=%s: %s", aid, exc)
        finally:
            close_old_connections()

    worker = threading.Thread(target=_runner, name=f"offensive-run-{aid[:8]}", daemon=True)
    worker.start()
    return worker
