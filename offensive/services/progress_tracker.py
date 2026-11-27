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
        _PROGRESS[key] = {
            "assessment_id": key,
            "target_name": target_name,
            "status": "running",
            "step": "initializing",
            "percent": 5,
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

        events: List[Dict[str, Any]] = entry.setdefault("events", [])
        events.append({
            "timestamp": _now_iso(),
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
        return {
            "assessment_id": entry["assessment_id"],
            "target_name": entry["target_name"],
            "status": entry["status"],
            "step": entry["step"],
            "percent": entry["percent"],
            "events": list(entry.get("events", [])),
        }
