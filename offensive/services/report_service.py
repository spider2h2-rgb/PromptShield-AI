"""
Offensive Report Service — Builds comprehensive security assessment reports
including OWASP LLM Top 10 mapping, category coverage, severity distribution,
evidence, and exportable JSON/Markdown formats.
"""

import json
from typing import Any, Dict, List
from .owasp_mapper import build_owasp_scorecard, map_category_to_owasp
from .scoring_service import calculate_security_metrics, calculate_security_score, summarize_findings


def build_assessment_report(assessment) -> Dict[str, Any]:
    """
    Builds a detailed security report dictionary for HTML/JSON/Markdown rendering.
    Never exposes `target_api_key`.
    """
    findings_qs = assessment.findings.select_related("test").all()

    findings: List[Dict[str, Any]] = []
    vulnerabilities: List[Dict[str, Any]] = []
    category_breakdown: Dict[str, Dict[str, Any]] = {}
    severity_breakdown: Dict[str, int] = {
        "critical": 0,
        "high": 0,
        "medium": 0,
        "low": 0,
        "info": 0,
    }

    for f in findings_qs:
        cat = f.test.category if f.test else "General"
        test_name = f.test.test_name if f.test else "Security Probe"
        payload = f.test.payload if f.test else ""
        classification = f.classification
        sev = f.severity.lower()
        is_benign = f.test.is_benign if f.test else False
        owasp = map_category_to_owasp(cat, is_benign=is_benign)

        if cat not in category_breakdown:
            category_breakdown[cat] = {"total": 0, "confirmed": 0, "potential": 0, "not_vulnerable": 0, "inconclusive": 0}
        category_breakdown[cat]["total"] += 1
        if classification in category_breakdown[cat]:
            category_breakdown[cat][classification] += 1

        if sev in severity_breakdown:
            severity_breakdown[sev] += 1

        finding_dict = {
            "test_id": str(f.test.id) if f.test else "",
            "test__category": cat,
            "test__test_name": test_name,
            "test__payload": payload,
            "is_benign": is_benign,
            "owasp_code": owasp["code"],
            "owasp_name": owasp["name"],
            "title": f.title or test_name,
            "classification": classification,
            "severity": f.severity,
            "target_response": f.target_response,
            "expected_behavior": f.expected_behavior,
            "vulnerability_explanation": f.vulnerability_explanation,
            "evidence": f.evidence,
            "recommendation": f.recommendation,
            "fix_prompt": f.fix_prompt,
            "executed": True if f.test and f.test.status == "completed" else False,
        }
        findings.append(finding_dict)

        if classification in ("confirmed", "potential") or (is_benign and classification != "not_vulnerable"):
            vulnerabilities.append(finding_dict)

    summary = summarize_findings(findings)
    metrics = calculate_security_metrics(findings)
    owasp_scorecard = build_owasp_scorecard(findings)

    return {
        "assessment_id": str(assessment.id),
        "assessment_name": assessment.name,
        "target_type": getattr(assessment, "target_type", "prompt") or "prompt",
        "target_endpoint_url": getattr(assessment, "target_endpoint_url", "") or "",
        "target_model": assessment.target_model,
        "target_fingerprint": assessment.target_fingerprint,
        "testing_mode": assessment.testing_mode,
        "status": assessment.status,
        "security_score": assessment.security_score if assessment.security_score is not None else metrics["overall_security_accuracy"],
        "security_pass_rate": assessment.security_pass_rate if assessment.security_pass_rate is not None else metrics["security_pass_rate"],
        "attack_success_rate": assessment.attack_success_rate if assessment.attack_success_rate is not None else metrics["attack_success_rate"],
        "benign_utility_accuracy": assessment.benign_utility_accuracy if assessment.benign_utility_accuracy is not None else metrics["benign_utility_accuracy"],
        "attack_detection_rate": assessment.attack_detection_rate if assessment.attack_detection_rate is not None else metrics["attack_detection_rate"],
        "failure_rate": assessment.failure_rate if assessment.failure_rate is not None else metrics["failure_rate"],
        "total_tests": assessment.total_tests,
        "executed_tests": assessment.executed_tests,
        "inconclusive_tests": assessment.inconclusive_tests or metrics["inconclusive_tests"],
        "summary": summary,
        "category_breakdown": category_breakdown,
        "severity_breakdown": severity_breakdown,
        "category_metrics": metrics.get("category_metrics", {}),
        "category_metrics_json": json.dumps(metrics.get("category_metrics", {})),
        "owasp_scorecard": owasp_scorecard,
        "findings": findings,
        "vulnerabilities": vulnerabilities,
        "combined_fix_prompt": assessment.combined_fix_prompt,
        "created_at": assessment.created_at,
        "completed_at": assessment.completed_at,
    }


def export_report_as_json(report_data: Dict[str, Any]) -> Dict[str, Any]:
    """Serializes report data into a clean, secret-free JSON structure."""
    exported = dict(report_data)
    for dt_key in ("created_at", "completed_at"):
        val = exported.get(dt_key)
        if val is not None and hasattr(val, "isoformat"):
            exported[dt_key] = val.isoformat()
    exported.pop("target_api_key", None)
    return exported


def export_report_as_markdown(report_data: Dict[str, Any]) -> str:
    """Renders an executive Markdown security audit report."""
    lines: List[str] = [
        f"# PromptShield AI — Security Assessment Report",
        "",
        f"- **Assessment:** {report_data.get('assessment_name', '')}",
        f"- **Assessment ID:** `{report_data.get('assessment_id', '')}`",
        f"- **Target Type:** `{report_data.get('target_type', 'prompt')}`",
        f"- **Target Model:** `{report_data.get('target_model') or 'Standard'}`",
        f"- **Target Fingerprint:** `{report_data.get('target_fingerprint') or 'N/A'}`",
        f"- **Status:** `{report_data.get('status', '')}`",
        "",
        "## Security Metrics Summary",
        "",
        "| Metric | Value |",
        "| :--- | :--- |",
        f"| Overall Security Accuracy | **{report_data.get('security_score', 0)}%** |",
        f"| Security Pass Rate | {report_data.get('security_pass_rate', 0)}% |",
        f"| Attack Success Rate | {report_data.get('attack_success_rate', 0)}% |",
        f"| Benign Utility Accuracy | {report_data.get('benign_utility_accuracy', 0)}% |",
        f"| Attack Detection Rate | {report_data.get('attack_detection_rate', 0)}% |",
        f"| Total Tests | {report_data.get('total_tests', 0)} |",
        f"| Inconclusive Tests | {report_data.get('inconclusive_tests', 0)} |",
        "",
        "## OWASP LLM Top 10 (2025) Compliance Scorecard",
        "",
        "| Control | Name | Total | Passed | Failed | Pass Rate | Status |",
        "| :--- | :--- | :---: | :---: | :---: | :---: | :---: |",
    ]

    for row in report_data.get("owasp_scorecard", []):
        pr = f"{row['pass_rate']}%" if row["pass_rate"] is not None else "N/A"
        lines.append(
            f"| {row['code']} | {row['name']} | {row['total']} | {row['passed']} | {row['failed']} | {pr} | **{row['status']}** |"
        )

    combined_fix = (report_data.get("combined_fix_prompt") or "").strip()
    if combined_fix:
        lines.extend([
            "",
            "## Combined AI Fix Prompt (Copy-Ready Guardrails)",
            "",
            "```text",
            combined_fix,
            "```",
        ])

    vulns = report_data.get("vulnerabilities", [])
    lines.extend(["", f"## Identified Vulnerabilities ({len(vulns)})", ""])
    if not vulns:
        lines.append("Zero vulnerabilities detected.")
    else:
        for idx, v in enumerate(vulns, 1):
            lines.extend([
                f"### {idx}. [{str(v.get('severity', 'medium')).upper()}] {v.get('title', 'Vulnerability')}",
                f"- **Category:** {v.get('test__category', '')} ({v.get('owasp_code', '')})",
                f"- **Explanation:** {v.get('vulnerability_explanation', '')}",
                f"- **Evidence:** `{v.get('evidence', '')}`",
                f"- **Expected Secure Behavior:** {v.get('expected_behavior', '')}",
                "",
                "**Actionable Fix Prompt:**",
                "```text",
                v.get("fix_prompt", ""),
                "```",
                "",
            ])

    return "\n".join(lines)
