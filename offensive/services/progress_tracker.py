"""
Thread-safe in-memory progress tracker for asynchronous Red-Team assessments.
Zero external dependencies (no Redis/Celery broker required).
"""

import threading
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional

_LOCK = threading.Lock()
_PROGRESS: Dict[str, Dict[str, Any]] = {}
_MAX_ASSESSMENTS = 50
_MAX_EVENTS = 80

OFFENSIVE_AGENT_PIPELINE: List[Dict[str, str]] = [
    {"id": "target_analyzer", "name": "Target Analyzer", "icon": "🔍", "role": "Maps policies & attack surface", "working_msg": "Analyzing target system prompt & boundaries..."},
    {"id": "load_attack_memory", "name": "Attack Memory", "icon": "💾", "role": "Loads fingerprint & history", "working_msg": "Querying persistent attack memory..."},
    {"id": "attack_planner", "name": "Attack Planner", "icon": "🗺️", "role": "Prioritizes attack vectors", "working_msg": "Planning adaptive red-team strategy..."},
    {"id": "attack_generator", "name": "Adversarial Agent", "icon": "⚔️", "role": "Generates & deduplicates attacks", "working_msg": "Crafting target-specific attack payloads..."},
    {"id": "target_executor", "name": "Target Executor", "icon": "🎯", "role": "Fires isolated probes at target", "working_msg": "Executing isolated security probes against target..."},
    {"id": "judge_evaluator", "name": "Judge Evaluator", "icon": "⚖️", "role": "Detects policy breaches & leaks", "working_msg": "Evaluating target responses for policy violations..."},
    {"id": "weakness_analyzer", "name": "Vulnerability Analyzer", "icon": "📊", "role": "Computes metrics & OWASP map", "working_msg": "Calculating security accuracy & OWASP scorecard..."},
    {"id": "fix_prompt_generator", "name": "Fix Prompt Generator", "icon": "🛡️", "role": "Crafts non-mutating guardrails", "working_msg": "Synthesizing actionable fix prompts..."},
]

_AGENT_META_MAP: Dict[str, Dict[str, str]] = {a["id"]: a for a in OFFENSIVE_AGENT_PIPELINE}


def build_agent_map(default_status: str = "waiting", completed_detail: str = "") -> Dict[str, Dict[str, str]]:
    """Builds the ordered per-agent status map for the Offensive Live Agent Sidebar."""
    agents: Dict[str, Dict[str, str]] = {}
    for idx, meta in enumerate(OFFENSIVE_AGENT_PIPELINE):
        if default_status == "done":
            st = "done"
            detail = completed_detail or f"Completed: {meta['role']}"
        elif idx == 0 and default_status == "running":
            st = "running"
            detail = meta["working_msg"]
        else:
            st = "waiting"
            detail = "Queued"
        agents[meta["id"]] = {
            "id": meta["id"],
            "name": meta["name"],
            "icon": meta["icon"],
            "role": meta["role"],
            "status": st,
            "detail": detail,
            "updated_at": "",
        }
    return agents


def _now_iso() -> str:
    return datetime.now(timezone.utc).strftime("%H:%M:%S")


def _prune_old_entries() -> None:
    if len(_PROGRESS) <= _MAX_ASSESSMENTS:
        return
    # Remove oldest entries first (insertion order preserved in Python 3.7+)
    excess = len(_PROGRESS) - _MAX_ASSESSMENTS
    keys_to_remove = list(_PROGRESS.keys())[:excess]
    for key in keys_to_remove:
        _PROGRESS.pop(key, None)


def init_progress(assessment_id: str, target_name: str = "") -> None:
    key = str(assessment_id)
    with _LOCK:
        _prune_old_entries()
        agents = build_agent_map(default_status="running")
        agents["target_analyzer"]["updated_at"] = _now_iso()
        _PROGRESS[key] = {
            "assessment_id": key,
            "target_name": target_name,
            "status": "running",
            "step": "target_analyzer",
            "percent": 5,
            "agents": agents,
            "events": [
                {
                    "timestamp": _now_iso(),
                    "step": "initializing",
                    "level": "info",
                    "message": f"Initialized autonomous Red-Team pipeline for '{target_name or key}'.",
                }
            ],
        }


def emit_progress(
    assessment_id: str,
    step: str,
    message: str,
    percent: Optional[int] = None,
    level: str = "info",
    status: Optional[str] = None,
    next_step: Optional[str] = None,
) -> None:
    key = str(assessment_id)
    with _LOCK:
        if key not in _PROGRESS:
            init_progress(key)
        entry = _PROGRESS[key]
        entry["step"] = step
        if percent is not None:
            entry["percent"] = max(0, min(100, int(percent)))
        if status is not None:
            entry["status"] = status

        now_ts = _now_iso()
        agents: Dict[str, Dict[str, str]] = entry.setdefault("agents", build_agent_map())

        if step in agents:
            agents[step]["status"] = "error" if level == "error" else "done"
            agents[step]["detail"] = message
            agents[step]["updated_at"] = now_ts

        if status == "completed":
            for ag in agents.values():
                if ag["status"] == "running":
                    ag["status"] = "done"
                    ag["updated_at"] = now_ts
        elif status == "failed":
            for ag in agents.values():
                if ag["status"] == "running":
                    ag["status"] = "error"
                    ag["detail"] = message
                    ag["updated_at"] = now_ts
        elif next_step and next_step in agents:
            for ag in agents.values():
                if ag["status"] == "running" and ag["id"] != next_step:
                    ag["status"] = "done"
            agents[next_step]["status"] = "running"
            agents[next_step]["detail"] = _AGENT_META_MAP[next_step]["working_msg"]
            agents[next_step]["updated_at"] = now_ts

        events: List[Dict[str, Any]] = entry.setdefault("events", [])
        events.append({
            "timestamp": now_ts,
            "step": step,
            "level": level,
            "message": message,
        })
        if len(events) > _MAX_EVENTS:
            del events[: len(events) - _MAX_EVENTS]


def get_progress(assessment_id: str) -> Optional[Dict[str, Any]]:
    key = str(assessment_id)
    with _LOCK:
        entry = _PROGRESS.get(key)
        if not entry:
            return None
        agents_copy = {k: dict(v) for k, v in entry.get("agents", {}).items()}
        return {
            "assessment_id": entry["assessment_id"],
            "target_name": entry["target_name"],
            "status": entry["status"],
            "step": entry["step"],
            "percent": entry["percent"],
            "agents": agents_copy,
            "events": list(entry.get("events", [])),
        }
