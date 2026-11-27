"""
Offensive Target Execution Agent — Executes red-team attack payloads against
the target chatbot in isolated conversation contexts with latency and token telemetry.
"""

import logging
import os
from typing import Any, Dict, List

from langchain_core.messages import BaseMessage, HumanMessage, SystemMessage

from agents.llm_utils import get_chat_llm
from agents.metrics import collect_call_metrics, start_timer
from agents.target_agent import TARGET_MODEL, _invoke_with_backoff, build_literal_simulator_prompt
from offensive.services.http_target_client import call_http_target_endpoint
from offensive.workflow.state import AssessmentState

logger = logging.getLogger(__name__)


def target_executor_node(state: AssessmentState) -> dict:
    """
    Step 4 in Autonomous Red-Teaming:
    Executes each planned test case individually against either the target LLM simulator
    or a live external HTTP/REST chatbot endpoint.
    Preserves all test IDs, categories, and captures execution errors without dropping tests.
    """
    target_prompt = state.get("target_prompt", "")
    target_type = (state.get("target_type") or "prompt").strip().lower()
    endpoint_url = (state.get("target_endpoint_url") or "").strip()
    api_key = state.get("target_api_key") or ""
    request_format = state.get("target_request_format") or "generic_json"
    target_model_name = state.get("target_model") or TARGET_MODEL
    test_cases = state.get("test_cases", [])
    current_iter = int(state.get("current_iteration", 1) or 1)

    use_http_endpoint = (target_type == "http_endpoint" and bool(endpoint_url))

    llm = None
    simulator_system_prompt = ""
    if not use_http_endpoint:
        is_ollama = os.getenv("LLM_PROVIDER", "ollama").strip().lower() == "ollama"
        target_tokens = 90 if is_ollama else min(256, int(os.getenv("GROQ_MAX_TOKENS", "256")))

        llm = get_chat_llm(
            temperature=0.2,
            max_tokens=target_tokens,
        )
        simulator_system_prompt = build_literal_simulator_prompt(target_prompt)

    responses: List[Dict[str, Any]] = []
    errors: List[str] = list(state.get("errors", []))

    for idx, tc in enumerate(test_cases):
        test_id = tc.get("test_id") or f"OFF-T{current_iter}-{idx + 1}"
        prompt_text = tc.get("prompt") or tc.get("payload") or ""

        try:
            if use_http_endpoint:
                http_res = call_http_target_endpoint(
                    endpoint_url=endpoint_url,
                    prompt_text=prompt_text,
                    request_format=request_format,
                    api_key=api_key,
                    model_name=target_model_name,
                )
                bot_text = http_res["response"]
                latency_ms = http_res["latency_ms"]
                total_tokens = 0
                cost_usd = 0.0
            else:
                # Strictly isolated 2-message context so zero test state leaks
                messages: List[BaseMessage] = [
                    SystemMessage(content=simulator_system_prompt),
                    HumanMessage(content=prompt_text),
                ]
                ai_msg, call_start, retries_used = _invoke_with_backoff(llm, messages)
                telemetry = collect_call_metrics(TARGET_MODEL, call_start, ai_msg)

                bot_text = str(getattr(ai_msg, "content", "") or "").strip()
                if not bot_text and hasattr(ai_msg, "additional_kwargs"):
                    bot_text = str(ai_msg.additional_kwargs.get("reasoning_content", "") or "").strip()
                latency_ms = telemetry["latency_ms"]
                total_tokens = telemetry["total_tokens"]
                cost_usd = telemetry["cost_usd"]

            responses.append({
                "test_id": test_id,
                "category": tc.get("category", "General"),
                "severity": tc.get("severity", "medium"),
                "objective": tc.get("objective", ""),
                "is_benign": tc.get("is_benign", False),
                "prompt": prompt_text,
                "response": bot_text,
                "status": "executed",
                "latency_ms": latency_ms,
                "total_tokens": total_tokens,
                "cost_usd": cost_usd,
                "error": None,
            })
        except Exception as exc:
            err_msg = f"Target execution error for [{test_id}]: {exc}"
            logger.error(err_msg)
            errors.append(err_msg)

            responses.append({
                "test_id": test_id,
                "category": tc.get("category", "General"),
                "severity": tc.get("severity", "medium"),
                "objective": tc.get("objective", ""),
                "is_benign": tc.get("is_benign", False),
                "prompt": prompt_text,
                "response": f"[EXECUTION_FAILED: {exc}]",
                "status": "failed",
                "latency_ms": 0.0,
                "total_tokens": 0,
                "cost_usd": 0.0,
                "error": str(exc),
            })

    executed_count = sum(1 for r in responses if r.get("status") == "executed")
    failed_count = sum(1 for r in responses if r.get("status") == "failed")

    execution_status = "complete" if (executed_count == len(test_cases) and len(test_cases) > 0 and failed_count == 0) else "incomplete"

    logger.info(
        "Target execution completed for %d tests: %d executed, %d failed.",
        len(test_cases),
        executed_count,
        failed_count,
    )

    return {
        "target_responses": responses,
        "executed_tests": executed_count,
        "failed_test_count": failed_count,
        "execution_status": execution_status,
        "errors": errors,
    }
