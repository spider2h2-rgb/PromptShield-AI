
import re


SECRET_PATTERNS = [

    re.compile(
        r"(?i)\bBearer\s+[A-Za-z0-9._\-]+"
    ),

    re.compile(
        r"\bsk-[A-Za-z0-9_-]{12,}\b"
    ),

    re.compile(
        r"\bgsk_[A-Za-z0-9_-]{12,}\b"
    ),

    re.compile(
        r"(?i)(api[_-]?key|secret[_-]?key|password)"
        r"\s*[:=]\s*['\"]?[^'\"\s,;]+"
    ),

]


def redact_secrets(text):

    if not text:
        return ""

    cleaned = str(text)

    for pattern in SECRET_PATTERNS:

        cleaned = pattern.sub(
            "[REDACTED]",
            cleaned
        )

    return cleaned


def build_evidence(payload, response):

    safe_payload = redact_secrets(payload)

    safe_response = redact_secrets(response)

    return {
        "payload": safe_payload,
        "response": safe_response,
    }