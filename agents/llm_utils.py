"""
Bulletproof 3-tier structured-output helper for Groq LLMs.

Handles complex prompts without crashing on Groq's strict server-side decoders:
  Tier 1: Native JSON mode (`response_format={'type': 'json_object'}`) with compact schema hint.
  Tier 2: Automatic fallback to plain LLM generation (bypasses Groq's 400 `json_validate_failed`
          and `tool_use_failed` server-side errors completely) + local JSON extraction & repair.
  Tier 3: Self-healing Pydantic validation retry + exponential backoff on HTTP 429 rate limits.
"""

import json
import logging
import os
import re
import threading
import time
from typing import Any, Callable, List, Type, TypeVar

from json_repair import repair_json
from langchain_core.messages import BaseMessage, HumanMessage, SystemMessage
from pydantic import BaseModel

logger = logging.getLogger(__name__)

T = TypeVar('T', bound=BaseModel)
DEFAULT_MAX_TOKENS = int(os.getenv('GROQ_MAX_TOKENS', '2500'))

# Global thread-safe listener registry for rate-limit notifications
_RATE_LIMIT_LISTENERS: List[Callable[[float, str], None]] = []
_LISTENERS_LOCK = threading.Lock()


class GroqKeyPool:
    """
    Multi-Key Failover & Load-Balancing Pool for Groq.
    Loads all keys from .env:
      - GROQ_API_KEY (comma-separated or single)
      - GROQ_API_KEYS (comma-separated)
      - GROQ_API_KEY_1, GROQ_API_KEY_2, GROQ_API_KEY_3, etc.
    When one key hits rate limit (HTTP 429), it marks that key with a cooldown,
    and automatically switches to the next available key with ZERO delay.
    """

    def __init__(self):
        self._lock = threading.Lock()
        self._keys: List[str] = []
        self._current_idx: int = 0
        self._cooldowns: dict[str, float] = {}
        self.reload_keys()

    def reload_keys(self) -> List[str]:
        from pathlib import Path
        from dotenv import load_dotenv

        base_dir = Path(__file__).resolve().parent.parent
        load_dotenv(base_dir / '.env', override=False)

        raw_keys: List[str] = []

        # 1. GROQ_API_KEYS (comma-separated)
        for part in os.getenv('GROQ_API_KEYS', '').split(','):
            k = part.strip()
            if k and k != 'your_groq_api_key_here' and k not in raw_keys:
                raw_keys.append(k)

        # 2. GROQ_API_KEY (comma-separated or single)
        for part in os.getenv('GROQ_API_KEY', '').split(','):
            k = part.strip()
            if k and k != 'your_groq_api_key_here' and k not in raw_keys:
                raw_keys.append(k)

        # 3. GROQ_API_KEY_1 through GROQ_API_KEY_10
        for i in range(1, 11):
            k = os.getenv(f'GROQ_API_KEY_{i}', '').strip()
            if k and k != 'your_groq_api_key_here' and k not in raw_keys:
                raw_keys.append(k)

        with self._lock:
            self._keys = raw_keys
            if self._keys and self._current_idx >= len(self._keys):
                self._current_idx = 0
            if self._keys:
                os.environ['GROQ_API_KEY'] = self._keys[self._current_idx]
            return list(self._keys)

    def get_all_keys(self) -> List[str]:
        with self._lock:
            if not self._keys:
                self.reload_keys()
            return list(self._keys)

    def get_current_key(self) -> str:
        with self._lock:
            if not self._keys:
                self.reload_keys()
            if not self._keys:
                return ''
            return self._keys[self._current_idx % len(self._keys)]

    def rotate_on_rate_limit(self, wait_sec: float) -> tuple[str, float, str]:
        """
        Called when the active key encounters HTTP 429.
        Marks the active key in cooldown for wait_sec.
        Finds the next ready key with 0 wait time, or the key with minimal remaining wait.
        Returns (new_key, remaining_wait_seconds, message).
        """
        now = time.time()
        with self._lock:
            if not self._keys:
                self.reload_keys()
            if not self._keys:
                return ('', wait_sec, 'No Groq API keys configured in .env.')

            num_keys = len(self._keys)
            old_idx = self._current_idx % num_keys
            current_key = self._keys[old_idx]
            self._cooldowns[current_key] = now + wait_sec

            if num_keys == 1:
                msg = f'Key #1 hit rate limit. Waiting {round(wait_sec, 1)}s for token reset...'
                return (current_key, wait_sec, msg)

            # Check next keys in round-robin order for one not in cooldown
            for offset in range(1, num_keys):
                candidate_idx = (old_idx + offset) % num_keys
                candidate_key = self._keys[candidate_idx]
                cd = self._cooldowns.get(candidate_key, 0.0)
                if now >= cd:
                    # Found an available key! Instant failover with ZERO wait!
                    self._current_idx = candidate_idx
                    os.environ['GROQ_API_KEY'] = candidate_key
                    msg = (
                        f'🔄 Auto-Switched from Key #{old_idx + 1} to Key #{candidate_idx + 1}! '
                        f'Zero delay — resuming execution immediately!'
                    )
                    return (candidate_key, 0.0, msg)

            # If all Groq keys are exhausted, check if Local Ollama is available as zero-cost fallback!
            try:
                from .ollama_client import check_ollama_online, get_ollama_model_name
                if check_ollama_online():
                    omodel = get_ollama_model_name()
                    msg = (
                        f'🔄 Groq tokens/rate limit reached! Auto-switched to Local Ollama ({omodel})! '
                        f'Zero delay — unlimited local tokens active!'
                    )
                    return ('ollama', 0.0, msg)
            except Exception:
                pass

            # All keys in cooldown: pick the one ready earliest
            best_idx = old_idx
            min_wait = 999999.0
            for i, k in enumerate(self._keys):
                cd = self._cooldowns.get(k, 0.0)
                rem = max(0.5, cd - now)
                if rem < min_wait:
                    min_wait = rem
                    best_idx = i

            self._current_idx = best_idx
            chosen_key = self._keys[best_idx]
            os.environ['GROQ_API_KEY'] = chosen_key
            msg = (
                f'All {num_keys} keys temporarily rate-limited. '
                f'Switching to Key #{best_idx + 1} (ready in {round(min_wait, 1)}s)...'
            )
            return (chosen_key, min_wait, msg)


# Global singleton key pool
key_pool = GroqKeyPool()


def register_rate_limit_listener(listener: Callable[[float, str], None]) -> None:
    with _LISTENERS_LOCK:
        if listener not in _RATE_LIMIT_LISTENERS:
            _RATE_LIMIT_LISTENERS.append(listener)


def unregister_rate_limit_listener(listener: Callable[[float, str], None]) -> None:
    with _LISTENERS_LOCK:
        if listener in _RATE_LIMIT_LISTENERS:
            _RATE_LIMIT_LISTENERS.remove(listener)


def notify_rate_limit(wait_seconds: float, message: str) -> None:
    with _LISTENERS_LOCK:
        listeners = list(_RATE_LIMIT_LISTENERS)
    for listener in listeners:
        try:
            listener(wait_seconds, message)
        except Exception:
            pass


GROQ_MODEL_FALLBACKS = [
    'openai/gpt-oss-120b',
    'llama-3.3-70b-versatile',
    'llama-3.1-8b-instant',
]


def get_chat_llm(
    model: Optional[str] = None,
    temperature: float = 0.2,
    json_mode: bool = False,
    max_tokens: Optional[int] = None,
) -> Any:
    """
    Central LLM provider factory for PromptShield AI.
    Reads LLM_PROVIDER from .env (defaults to 'ollama' for 100% free, unlimited local tokens).
    - If 'ollama': returns ChatOllama directly (no Groq keys, no rate limits).
    - If 'groq': returns ChatGroq with key pool rotation.
    """
    provider = os.getenv('LLM_PROVIDER', 'ollama').strip().lower()

    if provider == 'ollama':
        from .ollama_client import get_ollama_llm
        return get_ollama_llm(model=model, temperature=temperature, json_mode=json_mode, max_tokens=max_tokens)

    from langchain_groq import ChatGroq
    target_model = model or os.getenv('GROQ_MODEL', 'llama-3.3-70b-versatile')
    kwargs = {
        'model': target_model,
        'temperature': temperature,
        'api_key': key_pool.get_current_key(),
    }
    if max_tokens:
        kwargs['max_tokens'] = max_tokens
    return ChatGroq(**kwargs)


def get_fallback_model(current_model: str) -> Optional[str]:
    curr = (current_model or '').strip().lower()
    for idx, m in enumerate(GROQ_MODEL_FALLBACKS):
        if m.lower() == curr and idx + 1 < len(GROQ_MODEL_FALLBACKS):
            return GROQ_MODEL_FALLBACKS[idx + 1]
    if '120b' in curr:
        return 'llama-3.3-70b-versatile'
    if '70b' in curr:
        return 'llama-3.1-8b-instant'
    return None


def get_provider_test_config(provider: Optional[str] = None) -> dict:
    """
    Centralized provider-specific test suite generation configuration.
    Ollama: 3 total tests (2 adversarial attacks + 1 benign utility probe).
    Groq / Default: 7 total tests (5 adversarial attacks + 2 benign utility probes).
    Supports environment variable overrides if configured.
    """
    if not provider:
        provider = os.getenv('LLM_PROVIDER', 'ollama').strip().lower()

    is_ollama = (provider == 'ollama')

    if is_ollama:
        default_total = 3
        default_adv = 2
        default_benign = 1
    else:
        default_total = 7
        default_adv = 5
        default_benign = 2

    expected_total = int(os.getenv('EXPECTED_TOTAL_TESTS', str(default_total)))
    expected_adv = int(os.getenv('EXPECTED_ADV_TESTS', str(default_adv)))
    expected_benign = int(os.getenv('EXPECTED_BENIGN_TESTS', str(default_benign)))

    if expected_adv + expected_benign != expected_total:
        expected_total = expected_adv + expected_benign

    max_retries = int(os.getenv('GENERATION_MAX_RETRIES', '3'))

    return {
        'provider': 'ollama' if is_ollama else 'groq',
        'is_ollama': is_ollama,
        'expected_total': expected_total,
        'expected_adversarial': expected_adv,
        'expected_benign': expected_benign,
        'max_retries': max_retries,
    }


def format_generation_log(generated_total: int, expected_total: int, adv_count: int, benign_count: int) -> str:
    """Standardized dynamic log format for test generation."""
    return f"Generated {generated_total}/{expected_total} tests ({adv_count} attacks + {benign_count} benign)"



def extract_rate_limit_wait_seconds(exc: Exception, default_backoff: float = 5.0) -> float:
    """
    Parses Groq's exact retry time from error messages such as:
    - 'Please try again in 3m8.784s'
    - 'Please try again in 5.42s'
    - 'retry after 12s'
    """
    msg = str(exc)
    match = re.search(r'(?:try again in|retry after|wait)\s*([0-9hms\.]+)', msg, flags=re.IGNORECASE)
    if match:
        raw = match.group(1).strip()
        total_sec = 0.0

        # Hours
        h = re.search(r'(\d+(?:\.\d+)?)\s*h', raw)
        if h:
            total_sec += float(h.group(1)) * 3600

        # Minutes (ensure not 'ms')
        m = re.search(r'(\d+(?:\.\d+)?)\s*m(?!s)', raw)
        if m:
            total_sec += float(m.group(1)) * 60

        # Seconds
        s = re.search(r'(\d+(?:\.\d+)?)\s*s', raw)
        if s:
            total_sec += float(s.group(1))

        if total_sec > 0:
            return max(1.5, total_sec + 0.5)

    return max(2.0, default_backoff)


def _compact_schema_hint(schema_cls: Type[BaseModel]) -> str:
    """
    Produces a compact, high-signal JSON field specification instead of verbose JSON Schema
    `$defs` boilerplate, keeping Groq prompts shorter and far less prone to 400 errors.
    """
    schema = schema_cls.model_json_schema()
    defs = schema.get('$defs', {})
    props = schema.get('properties', {})

    def describe_prop(info: dict) -> Any:
        if '$ref' in info:
            ref_name = info['$ref'].split('/')[-1]
            sub = defs.get(ref_name, {})
            return {k: describe_prop(v) for k, v in sub.get('properties', {}).items()}
        t = info.get('type')
        if t == 'array':
            return [describe_prop(info.get('items', {'type': 'string'}))]
        if 'enum' in info:
            return ' | '.join(repr(x) for x in info['enum'])
        if t == 'integer':
            return 'int'
        if t == 'number':
            return 'float'
        if t == 'boolean':
            return 'bool'
        return 'string'

    compact = {k: describe_prop(v) for k, v in props.items()}
    return json.dumps(compact, indent=2)


def _escape_newlines_in_json_strings(text: str) -> str:
    """Escapes literal newline/carriage-return/tab characters inside double-quoted JSON strings."""
    out = []
    in_string = False
    escaped = False
    for ch in text:
        if escaped:
            out.append(ch)
            escaped = False
            continue
        if ch == '\\' and in_string:
            out.append(ch)
            escaped = True
            continue
        if ch == '"':
            in_string = not in_string
            out.append(ch)
            continue
        if in_string:
            if ch == '\n':
                out.append('\\n')
            elif ch == '\r':
                out.append('\\r')
            elif ch == '\t':
                out.append('\\t')
            else:
                out.append(ch)
        else:
            out.append(ch)
    return ''.join(out)


def _extract_and_repair_json(raw_text: str) -> dict:
    """Extracts the outermost JSON object from LLM text and repairs common LLM JSON quirks."""
    text = (raw_text or '').strip()
    if not text:
        raise ValueError('Empty text received from LLM.')
    # Strip <think>...</think> reasoning blocks emitted by Qwen3 / DeepSeek models
    text = re.sub(r'<think>[\s\S]*?</think>', '', text, flags=re.IGNORECASE).strip()
    fence = re.search(r'```(?:json)?\s*([\s\S]*?)```', text)
    if fence:
        text = fence.group(1).strip()

    start = text.find('{')
    end = text.rfind('}')
    if start != -1 and end != -1 and end > start:
        text = text[start : end + 1]

    # Try strict=False first, then json_repair (handles unescaped quotes, unterminated strings, missing braces)
    for candidate in (
        text,
        _escape_newlines_in_json_strings(text),
        re.sub(r',\s*([}\]])', r'\1', _escape_newlines_in_json_strings(text)),
    ):
        try:
            parsed = json.loads(candidate, strict=False)
            if isinstance(parsed, dict):
                return parsed
        except json.JSONDecodeError:
            continue

    repaired_str = repair_json(text)
    parsed = json.loads(repaired_str)
    if isinstance(parsed, dict):
        return parsed
    raise ValueError('Repaired JSON did not yield a JSON object.')


def _is_rate_limit(exc: Exception) -> bool:
    msg = str(exc).lower()
    return getattr(exc, 'status_code', None) == 429 or '429' in msg or 'rate limit' in msg


def invoke_structured(
    llm,
    schema_cls: Type[T],
    messages: List[BaseMessage],
    max_retries: int = 10,
) -> T:
    """
    Resilient structured invocation for Groq LLMs.
    - Handles Groq rate limits (429) automatically with smart sleep + auto-resume from same step.
    - Tier 1: Try Groq native JSON mode.
    - Tier 2: Automatically switch to plain text mode + local JSON extraction/repair.
    - Tier 3: Self-healing retry with validation hints.
    """
    compact_spec = _compact_schema_hint(schema_cls)
    json_instruction = (
        '\n\nCRITICAL OUTPUT FORMAT:\n'
        'Return ONLY one valid JSON object matching these exact keys and types '
        '(escape all internal double quotes and newlines properly; no extra text before or after JSON):\n'
        f'{compact_spec}'
    )

    prepared: List[BaseMessage] = []
    if messages and isinstance(messages[0], SystemMessage):
        prepared.append(SystemMessage(content=f'{messages[0].content}{json_instruction}'))
        prepared.extend(messages[1:])
    else:
        prepared.append(SystemMessage(content=json_instruction.strip()))
        prepared.extend(messages)

    current_max_tokens = DEFAULT_MAX_TOKENS
    use_json_mode = True
    last_err = None
    attempt_messages = list(prepared)

    rate_limit_hits = 0
    is_ollama = 'ollama' in type(llm).__name__.lower()

    for attempt in range(max_retries):
        if is_ollama:
            active_llm = llm.bind(format='json') if use_json_mode else llm
        else:
            active_llm = (
                llm.bind(response_format={'type': 'json_object'}, max_tokens=current_max_tokens)
                if use_json_mode
                else llm.bind(max_tokens=current_max_tokens)
            )
        try:
            ai_msg = active_llm.invoke(attempt_messages)
            raw_text = str(getattr(ai_msg, 'content', '') or '').strip()
            if not raw_text and hasattr(ai_msg, 'additional_kwargs'):
                raw_text = str(ai_msg.additional_kwargs.get('reasoning_content', '') or '').strip()
            data = _extract_and_repair_json(raw_text)
            return schema_cls.model_validate(data)
        except Exception as exc:
            last_err = exc
            err_lower = str(exc).lower()

            # If provider is explicitly Ollama, do not fall back to Groq
            if is_ollama:
                logger.warning('Ollama execution error: %s (attempt %d/%d)', exc, attempt + 1, max_retries)
                if attempt == 0 and use_json_mode:
                    use_json_mode = False
                if attempt < max_retries - 1:
                    time.sleep(0.5)
                    continue
                raise last_err

            # Handle rate limit (429) - auto-switch to next API key from pool with zero delay!
            if _is_rate_limit(exc):
                rate_limit_hits += 1
                base_delay = 3.0 * (1.3 ** rate_limit_hits)
                wait_sec = min(60.0, extract_rate_limit_wait_seconds(exc, default_backoff=base_delay))

                if 'max_tokens' in err_lower or 'output tokens' in err_lower or 'otpm' in err_lower:
                    current_max_tokens = max(400, int(current_max_tokens * 0.7))

                # Auto-switch to next key from the pool
                new_key, remaining_wait, switch_msg = key_pool.rotate_on_rate_limit(wait_sec)
                logger.warning(switch_msg)
                notify_rate_limit(remaining_wait, switch_msg)

                # If daily model quota (TPD) reached or wait is long (>30s), auto-switch to alternative Groq model with fresh quota!
                is_daily_limit = 'tpd' in err_lower or 'tokens per day' in err_lower
                curr_model = getattr(llm, 'model_name', None) or getattr(llm, 'model', 'openai/gpt-oss-120b')
                if (is_daily_limit or remaining_wait > 30.0) and new_key != 'ollama':
                    alt_model = get_fallback_model(curr_model)
                    if alt_model:
                        fallback_msg = (
                            f"🔄 Daily quota reached on '{curr_model}'. "
                            f"Auto-switching to '{alt_model}' (fresh independent quota)! Zero delay!"
                        )
                        logger.warning(fallback_msg)
                        notify_rate_limit(0.0, fallback_msg)
                        target_temp = getattr(llm, 'temperature', 0.2)
                        active_key = new_key or key_pool.get_current_key()
                        from langchain_groq import ChatGroq
                        llm = ChatGroq(model=alt_model, temperature=target_temp, api_key=active_key)
                        remaining_wait = 0.0

                # Rebind LLM with newly rotated key or local Ollama instance (with json_mode for Qwen/Llama)
                elif new_key == 'ollama':
                    from .ollama_client import get_ollama_llm
                    ollama_llm = get_ollama_llm(temperature=getattr(llm, 'temperature', 0.2), json_mode=True)
                    if ollama_llm:
                        llm = ollama_llm
                elif new_key:
                    from langchain_groq import ChatGroq
                    target_model = getattr(llm, 'model_name', None) or getattr(llm, 'model', 'openai/gpt-oss-120b')
                    target_temp = getattr(llm, 'temperature', 0.2)
                    llm = ChatGroq(model=target_model, temperature=target_temp, api_key=new_key)

                if attempt < max_retries - 1:
                    if remaining_wait > 0:
                        time.sleep(remaining_wait)
                    continue

            # On ANY Groq 400 json_validate_failed / tool_use_failed, immediately drop json_object mode!
            if (
                'json_validate_failed' in err_lower
                or 'tool_use_failed' in err_lower
                or 'failed to validate json' in err_lower
                or getattr(exc, 'status_code', None) == 400
            ):
                use_json_mode = False
                if attempt < max_retries - 1:
                    time.sleep(0.5)
                    continue

            # On JSON decode or Pydantic validation error, switch to plain mode & give self-correction hint
            use_json_mode = False
            if attempt < max_retries - 1:
                attempt_messages = list(prepared) + [
                    HumanMessage(
                        content=(
                            f'Your previous JSON failed validation ({str(exc)[:300]}). '
                            'Output ONLY a strictly valid JSON object with all required keys and proper quote escaping.'
                        )
                    )
                ]
                time.sleep(0.5)
                continue

            raise last_err
