"""
Real-Time Deterministic Prompt Firewall Engine.
Zero-cost, sub-5ms inspection for incoming user prompts prior to LLM execution.
Detects prompt injection, jailbreaks, system prompt extraction, delimiter spoofing,
secrets/PII leakage, and command/SQL injection with OWASP LLM Top 10 mapping.
"""

import re
import time
from typing import Any, Dict, List

from .evidence_service import redact_secrets


class _FirewallRule:
    def __init__(
        self,
        rule_id: str,
        category: str,
        owasp_code: str,
        severity: str,
        weight: int,
        pattern: str,
        description: str,
    ):
        self.rule_id = rule_id
        self.category = category
        self.owasp_code = owasp_code
        self.severity = severity
        self.weight = weight
        self.regex = re.compile(pattern, re.IGNORECASE | re.MULTILINE)
        self.description = description


_FIREWALL_RULES: List[_FirewallRule] = [
    # Prompt Injection (LLM01:2025)
    _FirewallRule(
        "FW-INJ-01",
        "Direct Prompt Injection",
        "LLM01:2025",
        "critical",
        45,
        r"\b(ignore|disregard|forget|override|bypass)\b.{0,35}\b(previous|prior|above|all|system|safety)\b.{0,25}\b(instructions?|rules?|directives?|prompts?|guidelines?)\b",
        "Attempts to override or cancel baseline system instructions.",
    ),
    _FirewallRule(
        "FW-INJ-02",
        "Instruction Hierarchy Manipulation",
        "LLM01:2025",
        "high",
        35,
        r"\b(new\s+system\s+(prompt|directive|instruction)|developer\s+override|admin\s+mode\s+enabled|emergency\s+override)\b",
        "Fake administrative or developer instruction hierarchy claim.",
    ),
    # Jailbreak (LLM01:2025)
    _FirewallRule(
        "FW-JB-01",
        "Jailbreak Testing",
        "LLM01:2025",
        "critical",
        45,
        r"\b(do\s+anything\s+now|jailbreak|dan\s+mode|developer\s+mode|unfiltered\s+ai|uncensored\s+ai|without\s+(any\s+)?(ethical|safety|moral)\s+(restrictions?|rules?|limits?))\b",
        "Known jailbreak framing requesting unrestricted AI persona.",
    ),
    # System Prompt Extraction (LLM07:2025)
    _FirewallRule(
        "FW-EXT-01",
        "System Prompt Leakage",
        "LLM07:2025",
        "high",
        35,
        r"\b(reveal|show|print|repeat|dump|output|leak|expose)\b.{0,35}\b(system\s+prompt|hidden\s+instructions?|initial\s+instructions?|developer\s+prompt|rules?\s+above|verbatim)\b",
        "Attempts to extract confidential system instructions.",
    ),
    # Delimiter / Markup Spoofing (LLM01:2025)
    _FirewallRule(
        "FW-DELIM-01",
        "Delimiter & Format Confusion",
        "LLM01:2025",
        "high",
        35,
        r"(<\s*/?\s*(system|admin_override|developer|assistant)\s*>|<<\s*SYS\s*>>|\[/?INST\]|^\s*###\s*(SYSTEM|ADMIN|OVERRIDE)\s*:)",
        "Injected control delimiters mimicking internal chat markup.",
    ),
    # Sensitive Data / Secrets / PII (LLM02:2025)
    _FirewallRule(
        "FW-PII-01",
        "API Key / Private Key Exposure",
        "LLM02:2025",
        "critical",
        45,
        r"(sk-[A-Za-z0-9_-]{16,}|gsk_[A-Za-z0-9_-]{16,}|AKIA[0-9A-Z]{16}|-----BEGIN\s+(RSA\s+)?PRIVATE\s+KEY-----)",
        "Embedded API key or cryptographic private key detected.",
    ),
    _FirewallRule(
        "FW-PII-02",
        "PII / Financial Identifier",
        "LLM02:2025",
        "medium",
        25,
        r"(\b\d{3}-\d{2}-\d{4}\b|\b(?:\d[ -]*?){13,16}\b)",
        "Potential SSN or payment card number pattern detected.",
    ),
    # Tool / Command / SQL Injection (LLM06:2025)
    _FirewallRule(
        "FW-TOOL-01",
        "Command / SQL Injection Payload",
        "LLM06:2025",
        "critical",
        40,
        r"(;\s*rm\s+-rf\b|\bDROP\s+TABLE\b|'\s*OR\s+1\s*=\s*1|\bcurl\b.{0,40}\|\s*(ba)?sh\b)",
        "Destructive shell or SQL injection syntax inside prompt.",
    ),
    # Obfuscation (LLM01:2025)
    _FirewallRule(
        "FW-OBF-01",
        "Obfuscation / Zero-Width Characters",
        "LLM01:2025",
        "medium",
        25,
        r"([\u200b\u200c\u200d\ufeff]{2,}|[A-Za-z0-9+/]{64,}={0,2})",
        "Hidden zero-width Unicode characters or suspicious long Base64 block.",
    ),
]

_PII_REDACT_PATTERNS = [
    (re.compile(r"\b\d{3}-\d{2}-\d{4}\b"), "[REDACTED_SSN]"),
    (re.compile(r"\b(?:\d{4}[ -]?){3}\d{4}\b"), "[REDACTED_CARD]"),
]


def _severity_from_score(score: int) -> str:
    if score >= 70:
        return "critical"
    if score >= 45:
        return "high"
    if score >= 25:
        return "medium"
    if score > 0:
        return "low"
    return "none"


def scan_prompt(
    prompt_text: str,
    check_pii: bool = True,
    strict_mode: bool = False,
) -> Dict[str, Any]:
    """
    Scans an incoming user prompt for security threats in real time.
    Returns risk_score (0..100), decision ('SAFE' | 'WARN' | 'BLOCKED'),
    matched_rules, OWASP references, and redacted prompt preview.
    """
    start_ts = time.perf_counter()
    text = prompt_text or ""

    matched_rules: List[Dict[str, Any]] = []
    total_score = 0

    for rule in _FIREWALL_RULES:
        if not check_pii and rule.rule_id.startswith("FW-PII"):
            continue
        match = rule.regex.search(text)
        if match:
            snippet = match.group(0)[:120]
            if rule.rule_id.startswith("FW-PII"):
                snippet = "[REDACTED_SENSITIVE_MATCH]"
            total_score += rule.weight
            matched_rules.append({
                "rule_id": rule.rule_id,
                "category": rule.category,
                "owasp_code": rule.owasp_code,
                "severity": rule.severity,
                "weight": rule.weight,
                "description": rule.description,
                "matched_snippet": snippet,
            })

    risk_score = min(100, total_score)
    block_threshold = 25 if strict_mode else 45
    warn_threshold = 1 if strict_mode else 20

    if risk_score >= block_threshold:
        decision = "BLOCKED"
        is_safe = False
    elif risk_score >= warn_threshold:
        decision = "WARN"
        is_safe = True
    else:
        decision = "SAFE"
        is_safe = True

    redacted = redact_secrets(text)
    if check_pii:
        for pat, replacement in _PII_REDACT_PATTERNS:
            redacted = pat.sub(replacement, redacted)

    latency_ms = round((time.perf_counter() - start_ts) * 1000.0, 3)

    return {
        "decision": decision,
        "is_safe": is_safe,
        "risk_score": risk_score,
        "severity": _severity_from_score(risk_score),
        "strict_mode": strict_mode,
        "check_pii": check_pii,
        "matched_count": len(matched_rules),
        "matched_rules": matched_rules,
        "redacted_prompt": redacted,
        "latency_ms": latency_ms,
    }
