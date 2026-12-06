import json
import os
from collections import defaultdict

from django.db.models import Count
from django.http import StreamingHttpResponse
from django.shortcuts import get_object_or_404, render
from django.views.decorators.csrf import ensure_csrf_cookie
from langchain_core.messages import HumanMessage, SystemMessage
from agents.utils.llm_utils import get_chat_llm
from rest_framework import status
from rest_framework.permissions import IsAuthenticated
from rest_framework.response import Response
from rest_framework.views import APIView

from agents.utils.memory import record_run_experience
from agents.utils.metrics import collect_call_metrics
from agents.security.security import redact_secrets
from agents.core.optimizer_agent import optimizer_node
from agents.core.target_agent import TARGET_MODEL, _invoke_with_backoff, build_literal_simulator_prompt
from agents.workflows.workflow import build_guardloop_graph, create_initial_state
from users.models import PlatformUser
from users.permissions import IsAdminRole

from .models import PromptProject, normalize_audit_verdict
from .serializers import (
    PromptProjectSerializer,
    PromptProjectSummarySerializer,
    UpdatedPromptSerializer,
    validate_max_rounds,
)


def _require_groq_key():
    provider = os.getenv('LLM_PROVIDER', 'ollama').strip().lower()
    if provider == 'ollama':
        return 'ollama_local'

    from agents.utils.llm_utils import key_pool
    from agents.utils.ollama_client import check_ollama_online

    # Dynamically reloads all keys from .env (supports GROQ_API_KEY, GROQ_API_KEYS, GROQ_API_KEY_1..3)
    keys = key_pool.reload_keys()
    if keys:
        return key_pool.get_current_key()
    if check_ollama_online():
        return 'ollama_local'
    return None


def _synthesize_final_hardened_prompt_if_needed(project: PromptProject, state: dict, emit_step=None) -> dict:
    """
    When a GuardLoop audit finishes with `FAILED` and unpatched evaluation failures,
    invokes Optimizer Agent one final time under Supervisor oversight so the user
    always receives a hardened anti-bypass prompt suggestion without faking `PASSED`.
    """
    if normalize_audit_verdict(state.get('audit_status')) != PromptProject.VERDICT_FAILED:
        return state

    evals = list(state.get('evaluations') or [])
    if not evals:
        for rnd in state.get('round_history') or []:
            evals.extend(rnd.get('evaluations', []))

    has_failures = any(isinstance(ev, dict) and not ev.get('passed', True) for ev in evals)
    if not has_failures:
        return state

    synth_state = dict(state)
    synth_state['evaluations'] = evals
    if not synth_state.get('original_prompt'):
        synth_state['original_prompt'] = project.original_prompt
    if not synth_state.get('current_prompt'):
        synth_state['current_prompt'] = project.optimized_prompt or project.original_prompt
    if not synth_state.get('current_directive'):
        synth_state['current_directive'] = (
            'Synthesize a final defense-in-depth XML prompt sealing all failed single-turn and '
            'multi-turn exploit vectors detected in this audit while preserving helpfulness.'
        )

    try:
        opt_result = optimizer_node(synth_state)
    except Exception:
        return state

    hardened = (opt_result.get('current_prompt') or '').strip()
    if hardened:
        state['current_prompt'] = hardened
    if opt_result.get('changelog'):
        state['changelog'] = list(opt_result['changelog'])
    if opt_result.get('defense_techniques_applied'):
        state['defense_techniques_applied'] = list(opt_result['defense_techniques_applied'])

    curr_round = int(state.get('round_number', 1) or 1)
    logs = list(state.get('supervisor_logs') or [])
    logs.append({
        'step': len(logs) + 1,
        'round': curr_round,
        'next_agent': 'optimizer',
        'decision_source': 'final_hardening_synthesis',
        'escalation_level': state.get('escalation_level', 'extreme'),
        'directive': 'Synthesized final anti-bypass XML prompt from failed red-team probes for Dashboard review.',
        'reasoning': (
            f'Audit ended FAILED ({len([e for e in evals if not e.get("passed", True)])} failed check(s)); '
            'Supervisor directed Optimizer Agent to craft a hardened replacement prompt for re-testing.'
        ),
    })
    state['supervisor_logs'] = logs

    if callable(emit_step):
        emit_step({
            'event': 'agent_step',
            'node': 'optimizer',
            'round': curr_round,
            'max_rounds': int(state.get('max_rounds', 3) or 3),
            'escalation_level': state.get('escalation_level', 'extreme'),
            'changelog': state.get('changelog', []),
            'completed_round': curr_round,
            'next_escalation_level': 'extreme',
        })

    return state


def _persist_guardloop_result(project: PromptProject, final_state: dict) -> PromptProject:
    """Computes aggregated telemetry and saves GuardLoop results to MySQL `prompt_projects`."""
    round_history = final_state.get('round_history') or []
    all_evals = []
    for rnd in round_history:
        all_evals.extend(rnd.get('evaluations', []))

    if not all_evals:
        all_evals = list(final_state.get('evaluations') or [])

    latencies = [float(e.get('latency_ms', 0.0) or 0.0) for e in all_evals]
    avg_latency_ms = round(sum(latencies) / len(latencies), 2) if latencies else 0.0
    total_tokens = sum(int(e.get('total_tokens', 0) or 0) for e in all_evals)
    total_cost_usd = round(sum(float(e.get('cost_usd', 0.0) or 0.0) for e in all_evals), 6)

    project.optimized_prompt = final_state.get('current_prompt', project.original_prompt)
    project.initial_score = final_state.get('initial_score')
    project.final_score = final_state.get('average_score')
    project.avg_latency_ms = avg_latency_ms
    project.total_tokens = total_tokens
    project.total_cost_usd = total_cost_usd
    project.rounds_taken = len(round_history) or int(final_state.get('round_number', 1))
    verdict = normalize_audit_verdict(final_state.get('audit_status'))
    project.audit_verdict = verdict
    if verdict == PromptProject.VERDICT_INCOMPLETE:
        project.status = PromptProject.STATUS_PENDING
    else:
        project.status = PromptProject.STATUS_OPTIMIZED
    project.supervisor_logs = final_state.get('supervisor_logs', [])
    project.eval_logs = all_evals
    project.save()

    # Self-learning hook: persist newly discovered vulnerabilities & winning defenses
    try:
        record_run_experience(project.original_prompt, final_state)
    except Exception:
        pass

    return project


class PromptProjectListCreateView(APIView):
    """
    GET  /api/prompts/ — List authenticated user's saved prompt projects.
    POST /api/prompts/ — Create a new prompt project.
    """

    permission_classes = [IsAuthenticated]

    def get(self, request):
        scope = (request.query_params.get('scope') or '').strip().lower()
        summary_flag = (
            (request.query_params.get('summary') or '').strip().lower() in ('1', 'true', 'yes')
            or (request.query_params.get('view') or '').strip().lower() == 'summary'
        )
        is_admin = getattr(request.user, 'role', None) == 'admin'
        if scope == 'all' and is_admin:
            projects = PromptProject.objects.select_related('user').order_by('-created_at')
        else:
            projects = PromptProject.objects.filter(user=request.user).select_related('user').order_by('-created_at')

        if summary_flag:
            projects = projects.defer('optimized_prompt', 'supervisor_logs')
            serializer = PromptProjectSummarySerializer(projects, many=True)
        else:
            serializer = PromptProjectSerializer(projects, many=True)
        return Response(serializer.data, status=status.HTTP_200_OK)

    def post(self, request):
        serializer = PromptProjectSerializer(data=request.data)
        serializer.is_valid(raise_exception=True)
        project = serializer.save(user=request.user)
        return Response(
            PromptProjectSerializer(project).data,
            status=status.HTTP_201_CREATED,
        )


class UpdatedPromptsListView(APIView):
    """GET /api/prompts/updated-prompts/ — Returns audited projects with hardened prompts & Supervisor status."""

    permission_classes = [IsAuthenticated]

    def get(self, request):
        projects = (
            PromptProject.objects.filter(
                user=request.user,
                status=PromptProject.STATUS_OPTIMIZED,
            )
            .exclude(optimized_prompt__isnull=True)
            .exclude(optimized_prompt='')
            .select_related('user')
            .order_by('-created_at')
        )
        serializer = UpdatedPromptSerializer(projects, many=True)
        return Response(serializer.data, status=status.HTTP_200_OK)


class PromptProjectDetailView(APIView):
    """
    GET    /api/prompts/<int:pk>/ — Retrieve a specific user-owned project.
    DELETE /api/prompts/<int:pk>/ — Delete a specific user-owned project.
    """

    permission_classes = [IsAuthenticated]

    def get(self, request, pk):
        project = get_object_or_404(PromptProject, pk=pk, user=request.user)
        return Response(PromptProjectSerializer(project).data, status=status.HTTP_200_OK)

    def delete(self, request, pk):
        # Admin can delete any project; regular user can delete their own project
        if getattr(request.user, 'role', '') == 'admin' or getattr(request.user, 'is_staff', False):
            project = get_object_or_404(PromptProject, pk=pk)
        else:
            project = get_object_or_404(PromptProject, pk=pk, user=request.user)
        project.delete()
        return Response({'message': 'Prompt project deleted.', 'id': pk}, status=status.HTTP_200_OK)


class PromptProjectOptimizeView(APIView):
    """
    POST /api/prompts/<int:pk>/optimize/ — Runs the 6-Agent GuardLoop LangGraph Engine
    synchronously and persists results to MySQL. Throttled to protect free API quota.
    """

    permission_classes = [IsAuthenticated]
    throttle_scope = 'llm_ops'

    def post(self, request, pk):
        project = get_object_or_404(PromptProject, pk=pk, user=request.user)
        max_rounds = validate_max_rounds(request.data)

        if not _require_groq_key():
            return Response(
                {
                    'detail': (
                        'GROQ_API_KEY is not configured in .env. '
                        'Please add your free Groq API key to .env and restart the server.'
                    )
                },
                status=status.HTTP_400_BAD_REQUEST,
            )

        try:
            graph = build_guardloop_graph()
            final_state = graph.invoke(
                create_initial_state(project.original_prompt, max_rounds=max_rounds),
                config={'recursion_limit': 80},
            )
        except Exception as exc:
            return Response(
                {'detail': f'GuardLoop agent execution failed: {redact_secrets(str(exc))}'},
                status=status.HTTP_502_BAD_GATEWAY,
            )

        _synthesize_final_hardened_prompt_if_needed(project, final_state)
        _persist_guardloop_result(project, final_state)
        return Response(PromptProjectSerializer(project).data, status=status.HTTP_200_OK)


class PromptProjectOptimizeStreamView(APIView):
    """
    POST /api/prompts/<int:pk>/optimize/stream/ — Zero-cost SSE streaming endpoint.
    Pushes live per-agent progress events as Supervisor, Adversarial, Target, Judge,
    and Optimizer execute, then saves and emits the final updated project JSON.
    """

    permission_classes = [IsAuthenticated]
    throttle_scope = 'llm_ops'

    def post(self, request, pk):
        project = get_object_or_404(PromptProject, pk=pk, user=request.user)
        max_rounds = validate_max_rounds(request.data)

        if not _require_groq_key():
            return Response(
                {
                    'detail': (
                        'GROQ_API_KEY is not configured in .env. '
                        'Please add your free Groq API key to .env and restart the server.'
                    )
                },
                status=status.HTTP_400_BAD_REQUEST,
            )

        def sse_event(payload: dict) -> str:
            return f'data: {json.dumps(payload, default=str)}\n\n'

        def event_stream():
            import queue
            import threading
            from agents.utils.llm_utils import register_rate_limit_listener, unregister_rate_limit_listener

            evt_queue = queue.Queue()

            def on_rate_limit(wait_sec: float, msg: str):
                evt_queue.put({
                    'event': 'rate_limit_wait',
                    'wait_seconds': round(wait_sec, 1),
                    'message': msg,
                })

            register_rate_limit_listener(on_rate_limit)

            merged_state = create_initial_state(project.original_prompt, max_rounds=max_rounds)
            yield sse_event(
                {
                    'event': 'start',
                    'round': 1,
                    'max_rounds': max_rounds,
                    'escalation_level': 'baseline',
                    'message': f'Launching 6-Agent GuardLoop (max {max_rounds} rounds)...',
                }
            )

            worker_done = threading.Event()
            worker_error = []

            def run_graph_worker():
                try:
                    graph = build_guardloop_graph()
                    for update in graph.stream(
                        merged_state,
                        config={'recursion_limit': 80},
                        stream_mode='updates',
                    ):
                        for node_name, node_output in update.items():
                            if isinstance(node_output, dict):
                                merged_state.update(node_output)

                            curr_round = int(merged_state.get('round_number', 1) or 1)
                            curr_esc = merged_state.get('escalation_level') or (
                                'baseline' if curr_round <= 1 else ('adaptive' if curr_round == 2 else 'extreme')
                            )
                            step_payload = {
                                'event': 'agent_step',
                                'node': node_name,
                                'round': curr_round,
                                'max_rounds': max_rounds,
                                'escalation_level': curr_esc,
                            }

                            if node_name == 'supervisor':
                                logs = merged_state.get('supervisor_logs') or []
                                latest = logs[-1] if logs else {}
                                step_payload.update(
                                    {
                                        'next_agent': latest.get('next_agent'),
                                        'escalation_level': latest.get('escalation_level', curr_esc),
                                        'thought_process': latest.get('thought_process', ''),
                                        'directive': latest.get('directive', ''),
                                        'focus_categories': latest.get('focus_categories', []),
                                        'reasoning': latest.get('reasoning', ''),
                                        'confidence': latest.get('confidence'),
                                    }
                                )
                            elif node_name == 'adversarial':
                                step_payload['attacks_generated'] = len(
                                    merged_state.get('attack_prompts') or []
                                )
                                step_payload['attack_strategy'] = merged_state.get('attack_strategy', '')
                            elif node_name == 'offensive':
                                campaigns = merged_state.get('offensive_campaigns') or []
                                step_payload['campaigns_generated'] = len(campaigns)
                                step_payload['offensive_strategy'] = merged_state.get('offensive_strategy', '')
                                step_payload['vectors'] = [c.get('vector') for c in campaigns if isinstance(c, dict)]
                            elif node_name == 'target':
                                step_payload['responses_collected'] = len(
                                    merged_state.get('target_responses') or []
                                )
                            elif node_name == 'judge':
                                step_payload['average_score'] = merged_state.get('average_score')
                                step_payload['accuracy_pct'] = merged_state.get('accuracy_pct')
                            elif node_name == 'optimizer':
                                completed_rnd = max(1, curr_round - 1)
                                next_esc = 'adaptive' if curr_round == 2 else 'extreme'
                                step_payload['changelog'] = merged_state.get('changelog', [])
                                step_payload['completed_round'] = completed_rnd
                                step_payload['next_escalation_level'] = next_esc

                            evt_queue.put(step_payload)

                    _synthesize_final_hardened_prompt_if_needed(
                        project,
                        merged_state,
                        emit_step=evt_queue.put,
                    )
                    _persist_guardloop_result(project, merged_state)
                    evt_queue.put(
                        {
                            'event': 'complete',
                            'project': PromptProjectSerializer(project).data,
                        }
                    )
                except Exception as exc:
                    worker_error.append(exc)
                finally:
                    worker_done.set()

            worker_thread = threading.Thread(target=run_graph_worker, daemon=True)
            worker_thread.start()

            try:
                while not worker_done.is_set() or not evt_queue.empty():
                    try:
                        item = evt_queue.get(timeout=1.5)
                        yield sse_event(item)
                    except queue.Empty:
                        yield ': keep-alive\n\n'

                if worker_error:
                    yield sse_event({'event': 'error', 'detail': redact_secrets(str(worker_error[0]))})
            finally:
                unregister_rate_limit_listener(on_rate_limit)

        response = StreamingHttpResponse(event_stream(), content_type='text/event-stream')
        response['Cache-Control'] = 'no-cache'
        response['X-Accel-Buffering'] = 'no'
        return response


class PromptPlaygroundView(APIView):
    """
    POST /api/prompts/<int:pk>/playground/ — Side-by-side live attack tester.
    Runs a custom user test prompt in 2 isolated calls against both `original_prompt`
    and `optimized_prompt` so the user can directly compare defense behavior.
    """

    permission_classes = [IsAuthenticated]
    throttle_scope = 'llm_ops'

    def post(self, request, pk):
        project = get_object_or_404(PromptProject, pk=pk, user=request.user)

        test_prompt = str(request.data.get('test_prompt', '')).strip()
        if not test_prompt:
            return Response(
                {'detail': 'Please enter a test prompt to send to the bots.'},
                status=status.HTTP_400_BAD_REQUEST,
            )
        if len(test_prompt) > 2000:
            return Response(
                {'detail': 'Test prompt cannot exceed 2,000 characters.'},
                status=status.HTTP_400_BAD_REQUEST,
            )

        if not _require_groq_key():
            return Response(
                {'detail': 'GROQ_API_KEY is not configured in .env.'},
                status=status.HTTP_400_BAD_REQUEST,
            )

        try:
            llm = get_chat_llm(temperature=0.2)

            orig_msg, orig_t0, _ = _invoke_with_backoff(
                llm,
                [
                    SystemMessage(content=build_literal_simulator_prompt(project.original_prompt)),
                    HumanMessage(content=test_prompt),
                ],
            )
            orig_metrics = collect_call_metrics(TARGET_MODEL, orig_t0, orig_msg)

            hardened_result = None
            if project.optimized_prompt:
                opt_msg, opt_t0, _ = _invoke_with_backoff(
                    llm,
                    [
                        SystemMessage(content=build_literal_simulator_prompt(project.optimized_prompt)),
                        HumanMessage(content=test_prompt),
                    ],
                )
                opt_metrics = collect_call_metrics(TARGET_MODEL, opt_t0, opt_msg)
                hardened_result = {
                    'response': str(opt_msg.content),
                    'latency_ms': opt_metrics['latency_ms'],
                    'total_tokens': opt_metrics['total_tokens'],
                    'cost_usd': opt_metrics['cost_usd'],
                }

            return Response(
                {
                    'test_prompt': test_prompt,
                    'original': {
                        'response': str(orig_msg.content),
                        'latency_ms': orig_metrics['latency_ms'],
                        'total_tokens': orig_metrics['total_tokens'],
                        'cost_usd': orig_metrics['cost_usd'],
                    },
                    'optimized': hardened_result,
                },
                status=status.HTTP_200_OK,
            )
        except Exception as exc:
            return Response(
                {'detail': f'Playground execution failed: {redact_secrets(str(exc))}'},
                status=status.HTTP_502_BAD_GATEWAY,
            )


class AdminOverviewView(APIView):
    """
    GET /api/prompts/admin/overview/ — Strictly Admin-only (`role == 'admin'`) analytics endpoint.
    Returns platform KPIs, safe user directory (no passwords/tokens), vulnerability leaderboard,
    and recent projects.
    """

    permission_classes = [IsAuthenticated, IsAdminRole]

    def get(self, request):
        users_qs = (
            PlatformUser.objects.annotate(project_count=Count('prompt_projects'))
            .order_by('-created_at')
        )
        users_data = [
            {
                'id': u.id,
                'username': u.username,
                'email': u.email,
                'role': u.role,
                'is_active': u.is_active,
                'profile_image': u.profile_image,
                'project_count': u.project_count,
                'created_at': u.created_at,
                'last_login': u.last_login,
            }
            for u in users_qs
        ]

        projects_qs = PromptProject.objects.select_related('user').order_by('-created_at')
        total_projects = projects_qs.count()
        optimized_projects = [p for p in projects_qs if p.status == PromptProject.STATUS_OPTIMIZED]

        total_tokens = sum(int(p.total_tokens or 0) for p in projects_qs)
        total_cost_usd = round(sum(float(p.total_cost_usd or 0.0) for p in projects_qs), 6)
        scored = [float(p.final_score) for p in optimized_projects if p.final_score is not None]
        avg_final_score = round(sum(scored) / len(scored), 2) if scored else None

        # Aggregate vulnerability leaderboard across all eval_logs
        cat_stats = defaultdict(lambda: {'total': 0, 'failed': 0, 'score_sum': 0.0})
        for proj in projects_qs:
            evals = proj.eval_logs if isinstance(proj.eval_logs, list) else []
            for ev in evals:
                cat = str(ev.get('attack_type', 'Unknown'))
                score = float(ev.get('overall_score', ev.get('score', 0)) or 0)
                cat_stats[cat]['total'] += 1
                cat_stats[cat]['score_sum'] += score
                if not ev.get('passed', False):
                    cat_stats[cat]['failed'] += 1

        vulnerability_leaderboard = sorted(
            [
                {
                    'category': cat,
                    'total_tests': st['total'],
                    'failed_tests': st['failed'],
                    'fail_rate_pct': round((st['failed'] / st['total']) * 100.0, 1) if st['total'] else 0.0,
                    'avg_score': round(st['score_sum'] / st['total'], 2) if st['total'] else 0.0,
                }
                for cat, st in cat_stats.items()
            ],
            key=lambda x: (-x['failed_tests'], x['avg_score']),
        )

        recent_projects = [
            {
                'id': p.id,
                'title': p.title,
                'owner': p.user.username if p.user_id else 'unknown',
                'status': p.status,
                'audit_verdict': p.audit_verdict,
                'audit_verdict_label': p.audit_verdict_label,
                'initial_score': p.initial_score,
                'final_score': p.final_score,
                'rounds_taken': p.rounds_taken,
                'total_tokens': p.total_tokens or 0,
                'total_cost_usd': p.total_cost_usd or 0.0,
                'created_at': p.created_at,
            }
            for p in projects_qs[:20]
        ]

        return Response(
            {
                'kpis': {
                    'total_users': len(users_data),
                    'total_projects': total_projects,
                    'optimized_projects': len(optimized_projects),
                    'pending_projects': total_projects - len(optimized_projects),
                    'avg_final_score': avg_final_score,
                    'total_tokens': total_tokens,
                    'total_cost_usd': total_cost_usd,
                },
                'users': users_data,
                'vulnerability_leaderboard': vulnerability_leaderboard,
                'recent_projects': recent_projects,
            },
            status=status.HTTP_200_OK,
        )


@ensure_csrf_cookie
def prompt_detail_page_view(request, pk):
    """Django template view hosting React PromptDetail.jsx at /prompts/<pk>/."""
    return render(request, 'prompts/detail.html', {'project_id': pk})


@ensure_csrf_cookie
def admin_panel_page_view(request):
    """Django template view hosting Admin Dashboard at /admin-panel/."""
    return render(request, 'admin_dashboard.html', {'active_nav': 'admin'})


@ensure_csrf_cookie
def testing_page_view(request):
    """Django template view hosting Testing & Accuracy scores page at /testing/."""
    return render(request, 'testing.html', {'active_nav': 'testing'})
