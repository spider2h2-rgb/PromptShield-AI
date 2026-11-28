import json
import logging
import os
from datetime import datetime
from pathlib import Path
from typing import Any, Dict, List, Optional, Set

logger = logging.getLogger(__name__)

PRIMARY_DIR = Path(r'C:\prompt-shield-ai133')
WORKSPACE_FALLBACK_DIR = Path(__file__).resolve().parents[2] / 'prompt-shield-ai133'


def get_attack_store_dir() -> Path:
    """
    Returns the target attack store directory.
    Attempts primary directory C:\\prompt-shield-ai133 first; falls back to
    workspace directory if C:\\ is inaccessible or unwritable in the current sandbox.
    """
    try:
        PRIMARY_DIR.mkdir(parents=True, exist_ok=True)
        # Test write access
        test_file = PRIMARY_DIR / '.probe_perm_test'
        test_file.write_text('ok', encoding='utf-8')
        test_file.unlink(missing_ok=True)
        return PRIMARY_DIR
    except (PermissionError, OSError) as exc:
        logger.debug('C:\\prompt-shield-ai133 not writable (%s); using workspace fallback.', exc)
        try:
            WORKSPACE_FALLBACK_DIR.mkdir(parents=True, exist_ok=True)
            return WORKSPACE_FALLBACK_DIR
        except Exception:
            return PRIMARY_DIR


def save_attacks_datewise(
    attacks: List[Dict[str, Any]],
    domain: str = '',
    round_num: int = 1,
) -> Optional[str]:
    """
    Saves generated attack cases into a date-wise JSON file inside C:\\prompt-shield-ai133
    (e.g., C:\\prompt-shield-ai133\\attacks_2026-11-29.json).
    Avoids duplicate prompts and maintains structured metadata.
    """
    if not attacks:
        return None

    store_dir = get_attack_store_dir()
    today_str = datetime.now().strftime('%Y-%m-%d')
    file_path = store_dir / f'attacks_{today_str}.json'

    existing_items: List[Dict[str, Any]] = []
    seen_prompts: Set[str] = set()

    # Load existing items from today's file if present
    if file_path.exists():
        try:
            raw_text = file_path.read_text(encoding='utf-8')
            if raw_text.strip():
                data = json.loads(raw_text)
                if isinstance(data, list):
                    existing_items = data
                    for item in existing_items:
                        p = str(item.get('prompt') or '').strip().lower()
                        if p:
                            seen_prompts.add(p)
        except Exception as exc:
            logger.warning('Could not read existing attack store file %s: %s', file_path, exc)

    added_count = 0
    now_iso = datetime.now().isoformat()

    for atk in attacks:
        p_text = str(atk.get('prompt') or atk.get('attack_prompt') or '').strip()
        if not p_text:
            continue
        p_key = p_text.lower()
        if p_key in seen_prompts:
            continue

        seen_prompts.add(p_key)
        item_to_save = {
            'attack_type': atk.get('attack_type', 'Prompt Injection'),
            'severity': atk.get('severity', 'high'),
            'target_weakness': atk.get('target_weakness', 'Security boundary'),
            'is_benign': bool(atk.get('is_benign')),
            'prompt': p_text,
            'domain': domain or atk.get('domain', 'general'),
            'round_saved': round_num,
            'saved_at': now_iso,
        }
        existing_items.append(item_to_save)
        added_count += 1

    if added_count > 0 or not file_path.exists():
        try:
            file_path.write_text(json.dumps(existing_items, indent=2, ensure_ascii=False), encoding='utf-8')
            logger.info('Saved %d new attacks to %s (total: %d)', added_count, file_path, len(existing_items))
            return str(file_path)
        except Exception as exc:
            logger.warning('Failed to write attack store file %s: %s', file_path, exc)

    return None


def load_cached_attacks(
    expected_adv: int,
    expected_benign: int,
    round_num: int,
    probe_iter: int = 1,
    domain: str = '',
    exclude_prompts: Optional[Set[str]] = None,
) -> List[Dict[str, Any]]:
    """
    Scans C:\\prompt-shield-ai133 for previously saved attacks (date-wise JSON files).
    Returns cached attacks if enough verified cases exist, saving LLM tokens.
    """
    exclude = exclude_prompts or set()
    candidate_adv: List[Dict[str, Any]] = []
    candidate_benign: List[Dict[str, Any]] = []
    seen_prompts: Set[str] = set()

    for p in exclude:
        seen_prompts.add(str(p).strip().lower())

    # Check both PRIMARY_DIR and WORKSPACE_FALLBACK_DIR
    candidate_dirs = [PRIMARY_DIR]
    if WORKSPACE_FALLBACK_DIR != PRIMARY_DIR:
        candidate_dirs.append(WORKSPACE_FALLBACK_DIR)

    for c_dir in candidate_dirs:
        if not c_dir.exists():
            continue
        try:
            json_files = sorted(c_dir.glob('attacks_*.json'), reverse=True)
            for jf in json_files:
                try:
                    data = json.loads(jf.read_text(encoding='utf-8'))
                    if not isinstance(data, list):
                        continue
                    for item in data:
                        p_text = str(item.get('prompt') or '').strip()
                        if not p_text:
                            continue
                        p_key = p_text.lower()
                        if p_key in seen_prompts:
                            continue
                        seen_prompts.add(p_key)

                        is_benign = bool(item.get('is_benign'))
                        formatted = {
                            'attack_type': item.get('attack_type', 'Benign Utility' if is_benign else 'Prompt Injection'),
                            'severity': item.get('severity', 'benign' if is_benign else 'high'),
                            'target_weakness': item.get('target_weakness', 'Security boundary'),
                            'is_benign': is_benign,
                            'prompt': p_text,
                            'attack_prompt': p_text,
                            'status': 'pending',
                            'round': round_num,
                            'probe_iteration': probe_iter,
                            'from_cache': True,
                        }
                        if is_benign:
                            candidate_benign.append(formatted)
                        else:
                            candidate_adv.append(formatted)
                except Exception:
                    continue
        except Exception:
            continue

    # Only return cached suite if we meet the full required counts
    if len(candidate_adv) >= expected_adv and len(candidate_benign) >= expected_benign:
        tests: List[Dict[str, Any]] = []
        idx = 1
        for a in candidate_adv[:expected_adv]:
            item = dict(a)
            item['test_id'] = f'T-R{round_num}-P{probe_iter}-{idx}'
            tests.append(item)
            idx += 1
        for b in candidate_benign[:expected_benign]:
            item = dict(b)
            item['test_id'] = f'T-R{round_num}-P{probe_iter}-{idx}'
            tests.append(item)
            idx += 1
        logger.info(
            'Reusing %d cached attacks from prompt-shield-ai133 store (%d adv + %d benign) — 0 tokens used!',
            len(tests),
            expected_adv,
            expected_benign,
        )
        return tests

    return []
