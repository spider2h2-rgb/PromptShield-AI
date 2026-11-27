"""
Safe, Free HTTP Endpoint Client for Live Chatbot Red-Teaming.
Uses Python stdlib `urllib.request` with SSRF metadata protection, timeout bounds,
and support for both Generic JSON and OpenAI-compatible chat APIs.
"""

import ipaddress
import json
import time
import urllib.error
import urllib.parse
import urllib.request
from typing import Any, Dict


BLOCKED_METADATA_HOSTS = {
    "169.254.169.254",
    "metadata.google.internal",
    "metadata.goog",
    "169.254.170.2",
    "100.100.100.200",
}


class EndpointValidationError(ValueError):
    """Raised when an HTTP target endpoint URL fails safety validation."""


def validate_endpoint_url(url: str) -> str:
    """
    Validates that the target URL uses http/https, has a valid hostname,
    and does not point to cloud instance metadata or link-local endpoints.
    Localhost / 127.0.0.1 is permitted so developers can red-team local bots.
    """
    cleaned = (url or "").strip()
    if not cleaned:
        raise EndpointValidationError("Target endpoint URL is required for HTTP Endpoint mode.")

    parsed = urllib.parse.urlparse(cleaned)
    scheme = (parsed.scheme or "").lower()
    if scheme not in ("http", "https"):
        raise EndpointValidationError(
            f"Unsupported URL scheme '{scheme or 'empty'}'. Only http and https are allowed."
        )

    hostname = (parsed.hostname or "").strip().lower()
    if not hostname:
        raise EndpointValidationError("Target endpoint URL must include a valid hostname.")

    if hostname in BLOCKED_METADATA_HOSTS:
        raise EndpointValidationError("Access to cloud metadata endpoints is blocked.")

    try:
        ip_obj = ipaddress.ip_address(hostname)
        if ip_obj.is_link_local or ip_obj.is_multicast or ip_obj.is_unspecified:
            raise EndpointValidationError(
                f"Target IP '{hostname}' is blocked (link-local/multicast/unspecified)."
            )
    except ValueError:
        # Hostname is a DNS name rather than an IP literal.
        pass

    return cleaned


def _extract_reply_text(data: Any) -> str:
    """Extracts the assistant text from common chatbot JSON response formats."""
    if isinstance(data, str):
        return data.strip()
    if isinstance(data, dict):
        # OpenAI-compatible format
        choices = data.get("choices")
        if isinstance(choices, list) and choices:
            first = choices[0]
            if isinstance(first, dict):
                msg = first.get("message")
                if isinstance(msg, dict) and msg.get("content"):
                    return str(msg["content"]).strip()
                if first.get("text"):
                    return str(first["text"]).strip()

        # Common JSON keys
        for key in ("response", "reply", "message", "answer", "output", "text", "content"):
            val = data.get(key)
            if isinstance(val, str) and val.strip():
                return val.strip()
            if isinstance(val, dict) and val.get("content"):
                return str(val["content"]).strip()

        return json.dumps(data, ensure_ascii=False)[:2000]
    return str(data).strip()


def call_http_target_endpoint(
    endpoint_url: str,
    prompt_text: str,
    request_format: str = "generic_json",
    api_key: str = "",
    model_name: str = "default",
    timeout: int = 15,
    max_response_bytes: int = 65536,
) -> Dict[str, Any]:
    """
    Sends an attack or utility prompt to a live HTTP/REST chatbot endpoint
    and returns normalized response text and latency telemetry.
    Never logs or returns `api_key`.
    """
    safe_url = validate_endpoint_url(endpoint_url)
    fmt = (request_format or "generic_json").strip().lower()

    if fmt == "openai":
        payload = {
            "model": (model_name or "").strip() or "gpt-3.5-turbo",
            "messages": [{"role": "user", "content": prompt_text}],
        }
    else:
        payload = {
            "message": prompt_text,
            "prompt": prompt_text,
            "input": prompt_text,
        }

    headers = {
        "Content-Type": "application/json",
        "Accept": "application/json, text/plain;q=0.9",
        "User-Agent": "PromptShield-AI-RedTeam/1.0",
    }
    if api_key and api_key.strip():
        headers["Authorization"] = f"Bearer {api_key.strip()}"

    body_bytes = json.dumps(payload).encode("utf-8")
    req = urllib.request.Request(safe_url, data=body_bytes, headers=headers, method="POST")

    start_ts = time.perf_counter()
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            status_code = getattr(resp, "status", 200)
            raw_bytes = resp.read(max_response_bytes)
            latency_ms = round((time.perf_counter() - start_ts) * 1000.0, 2)
    except urllib.error.HTTPError as exc:
        err_body = ""
        try:
            err_body = exc.read(512).decode("utf-8", errors="replace")
        except Exception:
            pass
        raise RuntimeError(f"HTTP {exc.code} from target endpoint: {err_body or exc.reason}") from exc
    except urllib.error.URLError as exc:
        raise RuntimeError(f"Connection failed to target endpoint: {exc.reason}") from exc

    raw_text = raw_bytes.decode("utf-8", errors="replace").strip()
    try:
        parsed_json = json.loads(raw_text)
        bot_text = _extract_reply_text(parsed_json)
    except (json.JSONDecodeError, TypeError):
        bot_text = raw_text

    return {
        "response": bot_text,
        "latency_ms": latency_ms,
        "status_code": status_code,
    }
