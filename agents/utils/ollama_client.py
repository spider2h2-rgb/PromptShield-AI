import logging
import os
import shutil
import socket
import subprocess
from pathlib import Path
from typing import Any, Optional
from urllib.parse import urlparse

logger = logging.getLogger(__name__)


def is_ollama_fallback_enabled() -> bool:
    """Checks if Ollama fallback is toggled ON in .env."""
    return os.getenv('USE_OLLAMA_FALLBACK', 'True').lower() in ('true', '1', 'yes')


def get_ollama_base_url() -> str:
    return os.getenv('OLLAMA_BASE_URL', 'http://127.0.0.1:11434').rstrip('/')


def get_ollama_model_name() -> str:
    return os.getenv('OLLAMA_MODEL', 'qwen2.5:3b').strip()


def get_available_models() -> list[str]:
    """Queries running Ollama instance to list all installed models."""
    base_url = get_ollama_base_url()
    try:
        import json
        import urllib.request
        req = urllib.request.Request(f'{base_url}/api/tags', headers={'User-Agent': 'PromptShield/1.0'})
        with urllib.request.urlopen(req, timeout=1.5) as resp:
            data = json.loads(resp.read().decode())
            return [m.get('name', '') for m in data.get('models', []) if m.get('name')]
    except Exception:
        return []


def resolve_ollama_model(preferred_name: Optional[str] = None) -> str:
    """
    Finds the exact model name. If 'qwen3' is specified but not found,
    automatically detects any installed Qwen model (e.g. 'qwen2.5:3b', 'qwen2.5:7b', 'qwen:4b')
    or falls back to the first installed model so it never crashes with 404!
    """
    configured = (preferred_name or get_ollama_model_name()).strip()
    installed = get_available_models()

    if not installed:
        return configured

    # 1. Exact match or model:latest match
    for m in installed:
        if m.lower() == configured.lower() or m.lower() == f'{configured.lower()}:latest':
            return m

    # 2. If configured is 'qwen3' or contains 'qwen', find any installed Qwen variant
    if 'qwen' in configured.lower():
        for m in installed:
            if 'qwen' in m.lower():
                logger.info("Auto-mapped Ollama model '%s' -> '%s'", configured, m)
                return m

    # 3. If any model is installed, use the first one
    if installed:
        logger.info("Configured Ollama model '%s' not found. Using installed model '%s'", configured, installed[0])
        return installed[0]

    return configured


def check_ollama_online(timeout: float = 0.3) -> bool:
    """
    Ultra-fast non-blocking TCP socket probe on 127.0.0.1:11434.
    If Ollama is not running, fails cleanly in 0.002s without hanging or timing out.
    """
    if not is_ollama_fallback_enabled():
        return False

    base_url = get_ollama_base_url()
    try:
        parsed = urlparse(base_url)
        host = parsed.hostname or '127.0.0.1'
        port = parsed.port or 11434

        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        sock.settimeout(timeout)
        try:
            sock.connect((host, port))
            sock.close()
            return True
        except (socket.timeout, ConnectionRefusedError, OSError):
            return False
    except Exception:
        return False


def _is_debug_enabled() -> bool:
    try:
        from django.conf import settings as dj_settings

        if getattr(dj_settings, 'configured', False):
            return bool(dj_settings.DEBUG)
    except Exception:
        pass
    return os.getenv('DEBUG', 'False').strip().lower() in ('true', '1', 'yes')


def _is_ollama_autostart_allowed() -> bool:
    return (
        _is_debug_enabled()
        and os.getenv('OLLAMA_AUTOSTART', 'false').strip().lower() in ('true', '1', 'yes')
    )


def try_autostart_ollama() -> bool:
    """
    Attempts to launch the Ollama executable in the background ONLY when
    DEBUG=True and OLLAMA_AUTOSTART=true. Disabled by default for safety.
    """
    if check_ollama_online(timeout=0.2):
        return True

    if not _is_ollama_autostart_allowed():
        logger.warning(
            'Ollama is not running and subprocess autostart is disabled '
            '(requires DEBUG=True and OLLAMA_AUTOSTART=true). Start Ollama manually.'
        )
        return False

    candidates: list[Path] = []
    which_exe = shutil.which('ollama')
    if which_exe:
        candidates.append(Path(which_exe))
    local_app_data = os.environ.get('LOCALAPPDATA', '').strip()
    if local_app_data:
        candidates.extend([
            Path(local_app_data) / 'Programs' / 'Ollama' / 'ollama.exe',
            Path(local_app_data) / 'Programs' / 'Ollama' / 'ollama app.exe',
        ])

    for exe in candidates:
        if exe.exists():
            try:
                subprocess.Popen(
                    [str(exe), 'serve'],
                    stdout=subprocess.DEVNULL,
                    stderr=subprocess.DEVNULL,
                    creationflags=getattr(subprocess, 'CREATE_NO_WINDOW', 0),
                )
                logger.info('Attempted to launch Ollama from %s', exe)
                break
            except Exception as exc:
                logger.debug('Failed to launch %s: %s', exe, exc)

    return check_ollama_online(timeout=0.5)


def get_ollama_llm(
    model: Optional[str] = None,
    temperature: float = 0.2,
    json_mode: bool = False,
    max_tokens: Optional[int] = None,
) -> Any:
    """
    Returns an initialized ChatOllama LLM instance ready for zero-cost,
    unlimited local inference (supports Qwen, Llama, Mistral, etc.).
    Uses Ollama's native `num_predict` parameter (not `max_tokens`).
    """
    try:
        from langchain_ollama import ChatOllama
    except ImportError:
        logger.warning('langchain_ollama is not installed.')
        return None

    base_url = get_ollama_base_url()
    target_model = resolve_ollama_model(model)

    kwargs = {
        'base_url': base_url,
        'model': target_model,
        'temperature': temperature,
        'timeout': 180.0,
        'num_ctx': 4096,
        'keep_alive': '30m',
        'reasoning': False,
    }
    if max_tokens:
        kwargs['num_predict'] = int(max_tokens)
    if json_mode:
        kwargs['format'] = 'json'

    return ChatOllama(**kwargs)
