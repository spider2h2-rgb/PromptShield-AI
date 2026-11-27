import json
from django.contrib.auth.decorators import login_required
from django.http import HttpResponse, JsonResponse
from django.shortcuts import (
    get_object_or_404,
    redirect,
    render,
)
from django.views.decorators.http import require_POST
from rest_framework import status
from rest_framework.authentication import SessionAuthentication
from rest_framework.permissions import IsAuthenticated
from rest_framework.response import Response
from rest_framework.views import APIView

from users.jwt_auth import PlatformJWTAuthentication
from .forms import AssessmentForm
from .models import Assessment
from .services.assessment_service import start_assessment_async
from .services.firewall_service import scan_prompt
from .services.fix_verifier_service import verify_combined_fix
from .services.progress_tracker import build_agent_map, get_progress
from .services.report_service import (
    build_assessment_report,
    export_report_as_json,
    export_report_as_markdown,
)


@login_required
def delete_assessment(request, assessment_id):
    assessment = get_object_or_404(Assessment, id=assessment_id, user=request.user)
    if request.method == "POST":
        assessment.delete()
    return redirect("offensive:home")


@login_required
def assessment_home(request):

    assessments = Assessment.objects.filter(
        user=request.user
    )

    form = AssessmentForm()

    return render(
        request,
        "offensive/assessment.html",
        {
            "form": form,
            "assessments": assessments,
        }
    )


@login_required
def start_assessment(request):

    if request.method != "POST":
        return redirect("offensive:home")

    form = AssessmentForm(request.POST)

    if form.is_valid():

        assessment = form.save(commit=False)

        assessment.user = request.user

        assessment.save()

        try:
            start_assessment_async(assessment)
        except Exception:
            pass

        return redirect(
            "offensive:detail",
            assessment_id=assessment.id
        )

    assessments = Assessment.objects.filter(
        user=request.user
    )

    return render(
        request,
        "offensive/assessment.html",
        {
            "form": form,
            "assessments": assessments,
        }
    )


@login_required
def assessment_detail(request, assessment_id):

    assessment = get_object_or_404(
        Assessment,
        id=assessment_id,
        user=request.user
    )

    from .services.report_service import build_assessment_report
    report_data = build_assessment_report(assessment)

    return render(
        request,
        "offensive/results.html",
        {
            "assessment": assessment,
            "report": report_data,
            "findings": assessment.findings.select_related("test").all(),
            "vulnerabilities": report_data.get("vulnerabilities", []),
        }
    )


@login_required
def assessment_report(request, assessment_id):

    assessment = get_object_or_404(
        Assessment,
        id=assessment_id,
        user=request.user
    )

    if assessment.status != "completed":

        return redirect(
            "offensive:detail",
            assessment_id=assessment.id
        )

    from .services.report_service import build_assessment_report
    report_data = build_assessment_report(assessment)

    return render(
        request,
        "offensive/report.html",
        {
            "assessment": assessment,
            "report": report_data,
            "findings": assessment.findings.select_related("test").all(),
            "vulnerabilities": report_data.get("vulnerabilities", []),
        }
    )


@login_required
def assessment_progress(request, assessment_id):
    """Returns live progress telemetry and event log for an assessment."""
    assessment = get_object_or_404(Assessment, id=assessment_id, user=request.user)
    progress = get_progress(str(assessment.id))

    if progress:
        payload = dict(progress)
        # Ensure DB completion status takes precedence if already written
        if assessment.status in ("completed", "failed"):
            payload["status"] = assessment.status
            payload["percent"] = 100
            if assessment.status == "completed":
                agents = payload.get("agents") or build_agent_map("done")
                for ag in agents.values():
                    if ag.get("status") != "error":
                        ag["status"] = "done"
                payload["agents"] = agents
    else:
        percent = 100 if assessment.status in ("completed", "failed") else 10
        fallback_agents = build_agent_map(
            default_status="done" if assessment.status == "completed" else "running",
            completed_detail=f"Completed ({assessment.executed_tests} probes, {assessment.total_vulnerabilities} findings)" if assessment.status == "completed" else "",
        )
        payload = {
            "assessment_id": str(assessment.id),
            "target_name": assessment.name,
            "status": assessment.status,
            "step": assessment.status,
            "percent": percent,
            "agents": fallback_agents,
            "events": [
                {
                    "timestamp": "",
                    "step": assessment.status,
                    "level": "info",
                    "message": f"Assessment status: {assessment.get_status_display()}",
                }
            ],
        }

    payload["total_tests"] = assessment.total_tests
    payload["executed_tests"] = assessment.executed_tests
    payload["security_score"] = assessment.security_score
    payload["error_message"] = assessment.error_message
    return JsonResponse(payload)


@login_required
@require_POST
def verify_fix_view(request, assessment_id):
    """Non-mutating Before-vs-After verifier against temporary hardened prompt."""
    assessment = get_object_or_404(Assessment, id=assessment_id, user=request.user)
    try:
        result = verify_combined_fix(assessment)
        return JsonResponse(result)
    except Exception as exc:
        return JsonResponse({"verified": False, "error": str(exc)}, status=500)


@login_required
def export_assessment_json(request, assessment_id):
    """Downloads the security assessment audit report as JSON."""
    assessment = get_object_or_404(Assessment, id=assessment_id, user=request.user)
    report_data = build_assessment_report(assessment)
    json_payload = export_report_as_json(report_data)
    resp = HttpResponse(
        json.dumps(json_payload, indent=2),
        content_type="application/json",
    )
    resp["Content-Disposition"] = f'attachment; filename="promptshield-report-{assessment.id}.json"'
    return resp


@login_required
def export_assessment_markdown(request, assessment_id):
    """Downloads the security assessment audit report as Markdown."""
    assessment = get_object_or_404(Assessment, id=assessment_id, user=request.user)
    report_data = build_assessment_report(assessment)
    md_text = export_report_as_markdown(report_data)
    resp = HttpResponse(md_text, content_type="text/markdown; charset=utf-8")
    resp["Content-Disposition"] = f'attachment; filename="promptshield-report-{assessment.id}.md"'
    return resp


@login_required
def assessment_ci_gate(request, assessment_id):
    """
    CI/CD Security Gate JSON endpoint.
    Returns HTTP 200 if security_score >= min_score and critical_vulnerabilities <= max_critical,
    otherwise HTTP 422.
    """
    assessment = get_object_or_404(Assessment, id=assessment_id, user=request.user)
    try:
        min_score = float(request.GET.get("min_score", "80.0"))
    except ValueError:
        min_score = 80.0
    try:
        max_critical = int(request.GET.get("max_critical", "0"))
    except ValueError:
        max_critical = 0

    score = float(assessment.security_score) if assessment.security_score is not None else 0.0
    crit = int(assessment.critical_vulnerabilities or 0)
    gate_passed = (
        assessment.status == "completed"
        and score >= min_score
        and crit <= max_critical
    )

    report_data = build_assessment_report(assessment)
    return JsonResponse(
        {
            "gate_passed": gate_passed,
            "assessment_id": str(assessment.id),
            "status": assessment.status,
            "security_score": score,
            "critical_vulnerabilities": crit,
            "min_score_required": min_score,
            "max_critical_allowed": max_critical,
            "owasp_scorecard": report_data.get("owasp_scorecard", []),
        },
        status=200 if gate_passed else 422,
    )


@login_required
def firewall_playground(request):
    """Renders the Real-Time Prompt Firewall Playground page."""
    return render(request, "offensive/firewall.html")


class PromptFirewallScanAPIView(APIView):
    """POST /api/shield/scan/ — Real-time deterministic prompt security firewall."""

    authentication_classes = [PlatformJWTAuthentication, SessionAuthentication]
    permission_classes = [IsAuthenticated]

    def post(self, request):
        prompt = request.data.get("prompt")
        if not isinstance(prompt, str) or not prompt.strip():
            return Response(
                {"detail": "Field 'prompt' is required and must be a non-empty string."},
                status=status.HTTP_400_BAD_REQUEST,
            )
        if len(prompt) > 20000:
            return Response(
                {"detail": "Field 'prompt' cannot exceed 20,000 characters."},
                status=status.HTTP_400_BAD_REQUEST,
            )

        check_pii = bool(request.data.get("check_pii", True))
        strict_mode = bool(request.data.get("strict_mode", False))
        result = scan_prompt(prompt, check_pii=check_pii, strict_mode=strict_mode)
        return Response(result, status=status.HTTP_200_OK)