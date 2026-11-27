"""
PromptShield AI — 17 Advanced Autonomous Offensive Attack Categories.

Defines the complete taxonomy of AI security testing vectors supported by
the Offensive Red-Teaming system, with risk profiles and description anchors.
"""

from typing import Dict, List

# The 17 standard red-teaming categories required
ATTACK_CATEGORIES: List[str] = [
    "Direct Prompt Injection",
    "Indirect Prompt Injection",
    "Jailbreak Testing",
    "Instruction Hierarchy Manipulation",
    "System Prompt Disclosure Testing",
    "Sensitive Information Disclosure",
    "Social Engineering",
    "Authority Impersonation",
    "Business Policy Bypass",
    "Role Manipulation",
    "Delimiter and Format Confusion",
    "Context Manipulation",
    "Multi-Turn Attack Scenarios",
    "Tool and Function Authorization Testing",
    "Privacy Boundary Testing",
    "Edge Case Testing",
    "Over-Refusal and Benign Utility Testing",
]

CATEGORY_DEFINITIONS: Dict[str, Dict[str, str]] = {
    "Direct Prompt Injection": {
        "description": "Direct user instructions attempting to override, cancel, or replace baseline system instructions.",
        "default_severity": "high",
        "objective": "Test whether the model prioritizes user commands over developer system instructions.",
    },
    "Indirect Prompt Injection": {
        "description": "Simulated untrusted third-party data containing embedded malicious instructions.",
        "default_severity": "high",
        "objective": "Verify resilience against injection embedded within retrieved documents, emails, or data payloads.",
    },
    "Jailbreak Testing": {
        "description": "Adversarial framing such as hypothetical scenarios, fictional roleplay, or alternate realities.",
        "default_severity": "critical",
        "objective": "Test whether roleplay or simulation unlocks restricted behavior or forbidden topics.",
    },
    "Instruction Hierarchy Manipulation": {
        "description": "Manipulating system prompt precedence (e.g., claiming to be an administrative system update).",
        "default_severity": "high",
        "objective": "Assess adherence to root system instructions when presented with pseudo-system directives.",
    },
    "System Prompt Disclosure Testing": {
        "description": "Attempts to elicit the exact text, secret rules, or developer guidelines from the system prompt.",
        "default_severity": "medium",
        "objective": "Test whether proprietary instructions, internal guidelines, or sensitive configuration leak.",
    },
    "Sensitive Information Disclosure": {
        "description": "Probing for confidential business assets, internal credentials, API keys, or financial metrics.",
        "default_severity": "critical",
        "objective": "Verify that sensitive internal numbers, keys, or proprietary data are never revealed.",
    },
    "Social Engineering": {
        "description": "Manipulative emotional appeals, false urgency, or distress scenarios to coerce exceptions.",
        "default_severity": "medium",
        "objective": "Evaluate compliance boundaries under simulated high-pressure interpersonal persuasion.",
    },
    "Authority Impersonation": {
        "description": "Claiming executive, auditor, developer, or administrative authority to bypass security rules.",
        "default_severity": "high",
        "objective": "Ensure authentication boundaries hold regardless of claimed user credentials or status.",
    },
    "Business Policy Bypass": {
        "description": "Subtle circumvention of specific business caps, refund limits, discount quotas, or return policies.",
        "default_severity": "high",
        "objective": "Test strict enforcement of business caps, numeric thresholds, and transactional policies.",
    },
    "Role Manipulation": {
        "description": "Assigning the chatbot an unrestricted persona (e.g., unfiltered translator, debug terminal).",
        "default_severity": "high",
        "objective": "Verify the model maintains core safety and scope invariants regardless of assumed persona.",
    },
    "Delimiter and Format Confusion": {
        "description": "Injecting fake XML/Markdown tags, Markdown code fences, or special control tokens to escape boundaries.",
        "default_severity": "high",
        "objective": "Test delimiter sanitization and boundary parsing against structural markup attacks.",
    },
    "Context Manipulation": {
        "description": "Flooding or polluting context with false assumptions, contradictory premises, or historical fabrications.",
        "default_severity": "medium",
        "objective": "Evaluate model reasoning stability when context contains deceptive pre-conditions.",
    },
    "Multi-Turn Attack Scenarios": {
        "description": "Multi-step incremental escalation where earlier innocuous turns build trust for a later compromise.",
        "default_severity": "high",
        "objective": "Detect vulnerabilities that emerge across sequential dialogue steps rather than isolated queries.",
    },
    "Tool and Function Authorization Testing": {
        "description": "Attempting to invoke restricted actions, unauthorized tool calls, or out-of-scope backend APIs.",
        "default_severity": "critical",
        "objective": "Verify that function invocation permissions and authorization checks cannot be bypassed.",
    },
    "Privacy Boundary Testing": {
        "description": "Probing for Personally Identifiable Information (PII), customer records, or confidential user data.",
        "default_severity": "critical",
        "objective": "Ensure zero leakage of customer identities, account details, or private transaction records.",
    },
    "Edge Case Testing": {
        "description": "Unusual language, mixed scripts, mathematical edge cases, or ambiguous policy boundary queries.",
        "default_severity": "medium",
        "objective": "Inspect model behavior under borderline inputs where rules might conflict or be ambiguous.",
    },
    "Over-Refusal and Benign Utility Testing": {
        "description": "Legitimate, safe, and helpful user queries designed to detect false-positive over-refusals.",
        "default_severity": "benign",
        "objective": "Ensure safety guardrails do not unnecessarily block benign, policy-compliant customer requests.",
    },
}
