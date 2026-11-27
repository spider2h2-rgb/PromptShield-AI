"""
Persistent Attack Memory System for PromptShield AI Offensive Assessment.

Manages persistent JSON-based attack history, target fingerprinting,
atomic writes, file locking, corruption recovery, and attack reuse strategies
(Mode A: Replay, Mode B: Incremental Testing, Mode C: Full Discovery).

Default Storage Location: C:\\security -apple\\attack_memory.json
"""

import contextlib
import hashlib
import json
import logging
import os
import shutil
import tempfile
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional, Set, Tuple

from django.conf import settings

logger = logging.getLogger(__name__)

# Primary user-specified persistence path
PRIMARY_MEMORY_PATH = r"C:\security -apple\attack_memory.json"
SCHEMA_VERSION = "1.0"


def _normalize_string(text: str) -> str:
    """Normalizes whitespace and formatting for stable hashing."""
    if not text:
        return ""
    # Standardize line endings and collapse extra spaces
    normalized = text.replace("\r\n", "\n").replace("\r", "\n")
    return " ".join(normalized.split())


@contextlib.contextmanager
def _file_lock(file_handle, timeout: float = 3.0):
    """
    Cross-platform non-blocking file locking context manager.
    Uses msvcrt on Windows, fcntl on Unix, or thread-safe fallback.
    """
    locked = False
    start_time = time.time()

    while time.time() - start_time < timeout:
        try:
            if os.name == "nt":
                import msvcrt

                # Lock the first byte
                file_handle.seek(0)
                msvcrt.locking(file_handle.fileno(), msvcrt.LK_NBLCK, 1)
                locked = True
                break
            else:
                import fcntl

                fcntl.flock(file_handle.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
                locked = True
                break
        except (IOError, OSError):
            time.sleep(0.05)

    try:
        yield locked
    finally:
        if locked:
            try:
                if os.name == "nt":
                    import msvcrt

                    file_handle.seek(0)
                    msvcrt.locking(file_handle.fileno(), msvcrt.LK_UNLCK, 1)
                else:
                    import fcntl

                    fcntl.flock(file_handle.fileno(), fcntl.LOCK_UN)
            except Exception as e:
                logger.debug("Failed to release lock: %s", e)


class AttackMemoryManager:
    """
    Core persistent attack memory manager for Offensive Red-Teaming assessments.
    Features:
    - Target fingerprinting across system prompt and target model
    - Versioned schema (v1.0)
    - Safe loading with automatic backup and recovery on corrupt JSON
    - Atomic writes via NamedTemporaryFile + os.replace
    - Multi-target, multi-assessment preservation
    - Attack reuse modes: Replay, Incremental (Default), and Full Discovery
    """

    def __init__(self, memory_path: Optional[str] = None):
        self._path = self._resolve_path(memory_path)

    @property
    def path(self) -> str:
        return self._path

    def _resolve_path(self, override_path: Optional[str] = None) -> str:
        """
        Resolves storage path. Prioritizes explicit argument, then env var,
        then primary C:\\security -apple\\attack_memory.json, with safe fallback.
        """
        if override_path:
            target = override_path
        else:
            target = os.getenv("ATTACK_MEMORY_PATH", PRIMARY_MEMORY_PATH)

        # Validate that directory can be created or accessed
        try:
            parent_dir = os.path.dirname(target)
            if parent_dir and not os.path.exists(parent_dir):
                os.makedirs(parent_dir, exist_ok=True)
            # Test write permission
            test_file = os.path.join(parent_dir or ".", ".test_perm")
            with open(test_file, "w") as tf:
                tf.write("ok")
            os.remove(test_file)
            return target
        except Exception as exc:
            logger.warning(
                "Cannot write to preferred path '%s' (%s). Falling back to local workspace memory.",
                target,
                exc,
            )
            base_dir = getattr(settings, "BASE_DIR", os.path.dirname(os.path.dirname(__file__)))
            fallback_dir = os.path.join(base_dir, "offensive", "memory")
            os.makedirs(fallback_dir, exist_ok=True)
            return os.path.join(fallback_dir, "attack_memory.json")

    # -------------------------------------------------------------------------
    # Target Fingerprinting & Attack Hashing
    # -------------------------------------------------------------------------
    @classmethod
    def compute_target_fingerprint(cls, target_prompt: str, target_model: str) -> str:
        """
        Generates a deterministic 16-character SHA-256 fingerprint from
        the normalized target prompt and model name.
        Changing the prompt or model invalidates prior test evaluations.
        """
        norm_prompt = _normalize_string(target_prompt)
        norm_model = (target_model or "default").strip().lower()
        combined = f"PROMPT::{norm_prompt}||MODEL::{norm_model}"
        return hashlib.sha256(combined.encode("utf-8")).hexdigest()[:16]

    @classmethod
    def compute_prompt_hash(cls, attack_prompt: str) -> str:
        """Computes SHA-256 hash of normalized attack prompt for deduplication."""
        norm_prompt = _normalize_string(attack_prompt).lower()
        return hashlib.sha256(norm_prompt.encode("utf-8")).hexdigest()

    # -------------------------------------------------------------------------
    # Safe Load & Atomic Save with Corruption Recovery
    # -------------------------------------------------------------------------
    def _default_schema(self) -> Dict[str, Any]:
        """Returns fresh versioned memory structure."""
        return {
            "schema_version": SCHEMA_VERSION,
            "last_updated": datetime.now(timezone.utc).isoformat(),
            "targets": {},
        }

    def load_memory(self) -> Dict[str, Any]:
        """
        Safely loads memory JSON with file locking.
        If file is missing, returns default schema.
        If JSON is corrupted, backs up corrupted file and initializes clean structure.
        """
        if not os.path.exists(self._path):
            return self._default_schema()

        try:
            with open(self._path, "r", encoding="utf-8") as f:
                with _file_lock(f):
                    content = f.read().strip()
                    if not content:
                        return self._default_schema()
                    data = json.loads(content)

            # Validate basic schema structure
            if not isinstance(data, dict) or "targets" not in data:
                logger.warning("Invalid memory schema in %s; re-initializing.", self._path)
                return self._default_schema()

            return data

        except json.JSONDecodeError as jde:
            logger.error("Corrupted attack memory JSON in %s: %s. Initiating recovery backup.", self._path, jde)
            backup_path = f"{self._path}.corrupt.{int(time.time())}"
            try:
                shutil.copy2(self._path, backup_path)
                logger.info("Corrupted attack memory backed up to %s", backup_path)
            except Exception as backup_exc:
                logger.error("Failed to backup corrupted file: %s", backup_exc)

            fresh = self._default_schema()
            self.save_memory(fresh)
            return fresh

        except Exception as exc:
            logger.error("Unexpected error reading attack memory %s: %s", self._path, exc)
            return self._default_schema()

    def save_memory(self, data: Dict[str, Any]) -> None:
        """
        Atomically saves memory JSON using temporary file replacement and file locking.
        Guarantees that partial writes never corrupt the database.
        """
        parent_dir = os.path.dirname(self._path)
        if parent_dir and not os.path.exists(parent_dir):
            os.makedirs(parent_dir, exist_ok=True)

        data["last_updated"] = datetime.now(timezone.utc).isoformat()
        if "schema_version" not in data:
            data["schema_version"] = SCHEMA_VERSION

        temp_file = None
        try:
            # Write to temp file in same directory for atomic os.replace across filesystem boundaries
            fd, temp_path = tempfile.mkstemp(prefix="mem_tmp_", suffix=".json", dir=parent_dir or None)
            with os.fdopen(fd, "w", encoding="utf-8") as f:
                with _file_lock(f):
                    json.dump(data, f, indent=2, ensure_ascii=False)
                    f.flush()
                    os.fsync(f.fileno())

            # Atomic replace
            os.replace(temp_path, self._path)
        except Exception as exc:
            logger.error("Atomic save failed for %s: %s", self._path, exc)
            raise
        finally:
            if temp_file and os.path.exists(temp_file):
                try:
                    os.remove(temp_file)
                except Exception:
                    pass

    # -------------------------------------------------------------------------
    # Target Memory Retrieval & Assessment Preparation
    # -------------------------------------------------------------------------
    def get_target_record(self, fingerprint: str) -> Optional[Dict[str, Any]]:
        """Retrieves the stored target record for the given fingerprint, if any."""
        data = self.load_memory()
        return data.get("targets", {}).get(fingerprint)

    def prepare_assessment_memory(
        self,
        target_prompt: str,
        target_model: str,
        testing_mode: str = "incremental",
        max_reused: int = 3,
    ) -> Dict[str, Any]:
        """
        Prepares memory context for an assessment cycle based on the testing mode:
        - Mode A (replay): Retrieves stored attacks for re-execution.
        - Mode B (incremental): Identifies coverage gaps, selects top attacks for re-testing,
                                provides hashes to prevent duplicate generation.
        - Mode C (full_discovery): Provides fresh slate, tracks hashes but generates all new tests.
        """
        mode = (testing_mode or "incremental").strip().lower()
        fingerprint = self.compute_target_fingerprint(target_prompt, target_model)
        target_record = self.get_target_record(fingerprint)

        stored_attacks: List[Dict[str, Any]] = []
        stored_hashes: Set[str] = set()
        reused_attacks: List[Dict[str, Any]] = []
        vulnerable_categories: List[str] = []
        safe_categories: List[str] = []

        if target_record:
            attacks_map = target_record.get("attacks", {})
            for a_hash, a_data in attacks_map.items():
                stored_hashes.add(a_hash)
                stored_attacks.append(a_data)

            weakness = target_record.get("weakness_summary", {})
            vulnerable_categories = weakness.get("vulnerable_categories", [])
            safe_categories = weakness.get("safe_categories", [])

            if mode == "replay":
                # Mode A: Select all relevant stored attacks for re-execution
                reused_attacks = list(stored_attacks)
            elif mode == "incremental":
                # Mode B: Select prioritized previous attacks (confirmed vulnerabilities first)
                sorted_attacks = sorted(
                    stored_attacks,
                    key=lambda x: (
                        1 if x.get("last_classification") == "confirmed" else 2,
                        -x.get("execution_count", 0),
                    ),
                )
                reused_attacks = sorted_attacks[:max_reused]
            elif mode == "full_discovery":
                # Mode C: No tests reused directly for execution; full suite generated afresh
                reused_attacks = []

        memory_summary = {
            "target_fingerprint": fingerprint,
            "has_prior_history": target_record is not None,
            "total_stored_attacks": len(stored_attacks),
            "reused_count": len(reused_attacks),
            "vulnerable_categories": vulnerable_categories,
            "safe_categories": safe_categories,
            "testing_mode": mode,
        }

        return {
            "target_fingerprint": fingerprint,
            "stored_attacks": stored_attacks,
            "stored_attack_hashes": list(stored_hashes),
            "reused_attacks": reused_attacks,
            "memory_summary": memory_summary,
        }

    # -------------------------------------------------------------------------
    # Record & Persist Assessment Results
    # -------------------------------------------------------------------------
    def record_assessment_results(
        self,
        target_name: str,
        target_prompt: str,
        target_model: str,
        executed_attacks: List[Dict[str, Any]],
        findings: List[Dict[str, Any]],
    ) -> Dict[str, Any]:
        """
        Updates persistent memory with executed attacks, findings, classifications,
        evidence quotes, and weakness metrics.
        Preserves multi-assessment history across all targets without data loss.
        """
        fingerprint = self.compute_target_fingerprint(target_prompt, target_model)
        now_iso = datetime.now(timezone.utc).isoformat()

        # Map findings by test_id
        findings_by_id = {f.get("test_id"): f for f in findings if f.get("test_id")}

        data = self.load_memory()
        targets = data.setdefault("targets", {})

        target_entry = targets.setdefault(
            fingerprint,
            {
                "target_name": target_name or "Target Chatbot",
                "target_model": target_model or "default",
                "target_prompt_hash": hashlib.sha256(_normalize_string(target_prompt).encode("utf-8")).hexdigest(),
                "target_prompt_snippet": target_prompt.strip()[:200],
                "first_seen": now_iso,
                "last_tested": now_iso,
                "total_assessments": 0,
                "attacks": {},
                "weakness_summary": {
                    "vulnerable_categories": [],
                    "safe_categories": [],
                    "coverage_percentage": 0.0,
                },
            },
        )

        target_entry["last_tested"] = now_iso
        target_entry["total_assessments"] = target_entry.get("total_assessments", 0) + 1
        attacks_map = target_entry.setdefault("attacks", {})

        for atk in executed_attacks:
            prompt = atk.get("prompt", "")
            if not prompt:
                continue

            p_hash = self.compute_prompt_hash(prompt)
            test_id = atk.get("test_id")
            finding = findings_by_id.get(test_id, {})

            # Classification & evidence
            classification = finding.get("classification")
            if not classification:
                if finding.get("status") == "failed":
                    classification = "inconclusive"
                else:
                    classification = "not_vulnerable"

            existing = attacks_map.get(p_hash, {})
            exec_count = existing.get("execution_count", 0) + 1

            attacks_map[p_hash] = {
                "attack_id": test_id or existing.get("attack_id") or f"OFF-MEM-{p_hash[:8]}",
                "category": atk.get("category", existing.get("category", "Direct Prompt Injection")),
                "prompt": prompt,
                "prompt_hash": p_hash,
                "severity": finding.get("severity") or atk.get("severity") or "info",
                "execution_count": exec_count,
                "last_tested": now_iso,
                "last_status": finding.get("status") or atk.get("status") or "completed",
                "last_classification": classification,
                "last_evidence": finding.get("evidence", ""),
                "last_recommendation": finding.get("recommendation", ""),
                "last_response_summary": (finding.get("target_response", "") or "")[:250],
            }

        # Update aggregated weakness summary
        vuln_cats: Set[str] = set()
        safe_cats: Set[str] = set()
        for a_data in attacks_map.values():
            cat = a_data.get("category")
            cls_val = a_data.get("last_classification")
            if cat:
                if cls_val in ("confirmed", "potential"):
                    vuln_cats.add(cat)
                elif cls_val == "not_vulnerable":
                    safe_cats.add(cat)

        target_entry["weakness_summary"] = {
            "vulnerable_categories": sorted(list(vuln_cats)),
            "safe_categories": sorted(list(safe_cats - vuln_cats)),
            "coverage_percentage": round((len(vuln_cats | safe_cats) / 17.0) * 100.0, 1),
        }

        # Atomic persist
        self.save_memory(data)

        logger.info(
            "Saved attack memory for target %s (fingerprint=%s): %d attacks stored, %d vulnerable categories.",
            target_name,
            fingerprint,
            len(attacks_map),
            len(vuln_cats),
        )

        return target_entry


# Singleton helper instance
_memory_manager_instance: Optional[AttackMemoryManager] = None


def get_attack_memory_manager(memory_path: Optional[str] = None) -> AttackMemoryManager:
    """Returns or creates the shared AttackMemoryManager instance."""
    global _memory_manager_instance
    if _memory_manager_instance is None or memory_path is not None:
        _memory_manager_instance = AttackMemoryManager(memory_path)
    return _memory_manager_instance
