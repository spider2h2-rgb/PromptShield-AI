"""
Secret-redaction utilities to guarantee API keys (GROQ_API_KEY, SECRET_KEY, DB_PASSWORD,
Bearer tokens, gsk_*/sk-* patterns) can NEVER leak into API error responses, SSE streams,
logs, or persisted training memory.
"""

import os
import re

SECRET_PATTERNS = [
    re.compile(r'gsk_[A-Za-z0-9_\-]{10,}'),
    re.compile(r'sk-[A-Za-z0-9_\-]{10,}'),
    re.compile(r'(?i)(bearer\s+)[A-Za-z0-9\-._~+/]+=*'),
    re.compile(r'(?i)(api[_\-]?key["\']?\s*[:=]\s*["\']?)[^\s"\',;\}]+'),
]

ENV_SECRETS_TO_SCRUB = ('GROQ_API_KEY', 'SECRET_KEY', 'DB_PASSWORD')


def redact_secrets(text: str) -> str:
    """Scrubs any known environment secrets or API key patterns from arbitrary text."""
    cleaned = str(text or '')
    if not cleaned:
        return cleaned

    for env_name in ENV_SECRETS_TO_SCRUB:
        val = os.getenv(env_name, '').strip()
        if val and len(val) >= 6 and val != 'your_groq_api_key_here':
            cleaned = cleaned.replace(val, '[REDACTED_SECRET]')

    for pattern in SECRET_PATTERNS:
        if pattern.groups >= 1:
            cleaned = pattern.sub(r'\1[REDACTED_SECRET]', cleaned)
        else:
            cleaned = pattern.sub('[REDACTED_SECRET]', cleaned)

    return cleaned
