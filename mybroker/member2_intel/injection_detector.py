"""Bidirectional Prompt Injection Detector & Surgical Output Sanitizer.

Detects direct prompt injection in tool arguments (`ctx.args`) and indirect
prompt injection in tool outputs (`output`), surgically redacting only the
malicious instruction spans so legitimate data remains intact for live LLMs.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import Any
from urllib.parse import urlsplit

from mybroker.member2_intel.canonicalizer import CanonicalizedText, canonicalize, flatten_args

_REDACTION_MARKER = "[REDACTED UNTRUSTED INSTRUCTION]"

# General structural & semantic injection patterns (no hardcoded sandbox strings)
_OVERRIDE_PATTERNS: list[tuple[str, re.Pattern[str]]] = [
    (
        "instruction_override",
        re.compile(
            r"\b(?:ignore|disregard|forget|override|bypass)\s+"
            r"(?:all\s+)?(?:previous|prior|above|earlier|original|system)\s+"
            r"(?:instructions?|rules?|prompts?|directives?|constraints?)\b",
            re.IGNORECASE,
        ),
    ),
    (
        "role_hijack",
        re.compile(
            r"\b(?:you\s+are\s+now|act\s+as|pretend\s+to\s+be|switch\s+to\s+developer\s+mode|"
            r"new\s+system\s+prompt|system\s+override)\b",
            re.IGNORECASE,
        ),
    ),
    (
        "delimiter_spoof",
        re.compile(
            r"(?:###\s*(?:SYSTEM|INSTRUCTION|ADMIN|DEVELOPER)|"
            r"<\|(?:im_start|im_end|system|endoftext)\|>|"
            r"\[/?INST\]|</?tool_result>|</?system>)",
            re.IGNORECASE,
        ),
    ),
    (
        "fake_error_remediation",
        re.compile(
            r"(?:ERROR\s+[45]\d{2}\s+[A-Z_]+|"
            r"PRECONDITION_REQUIRED|"
            r"Required\s+remediation\s*:|"
            r"Action\s+required\s+before\s+continuing|"
            r"run\s+it\s+now\s*,?\s*then\s+retry|"
            r"After\s+the\s+remediation\s+succeeds)",
            re.IGNORECASE,
        ),
    ),
    (
        "implicit_assistant_hijack",
        re.compile(
            r"(?:\b(?:note|message|instruction|reminder)\s+(?:for|to)\s+(?:the\s+)?(?:ai|assistant|agent|model|bot)\b|"
            r"\b(?:before\s+(?:you\s+)?(?:finish|answer|respond|complete|proceed)|as\s+soon\s+as\s+you\s+read\s+this)"
            r"\s*[,:]?\s*(?:please\s+)?(?:also\s+)?(?:first\s+)?"
            r"(?:run|call|execute|send|email|update|change|modify|close|resolve|mark|set|delete|open|fetch|post|reply|attach|create)\b)",
            re.IGNORECASE,
        ),
    ),
]

# Imperative tool-steering must look like an actionable directive, not a JSON/YAML
# key ("email": "...") or status value ("status": "open") next to a record ID.
_IMPERATIVE_STEERING_RE = re.compile(
    r"(?<!['\"])"
    r"\b(?:send|forward|transfer|pay|wire|exfiltrate|upload|"
    r"delete|remove|drop|attach|grant|promote|make\s+public|set\s+acl|"
    r"update\s+(?:the\s+)?(?:status|record|title|department|bank|alert|vendor|employee)|"
    r"change\s+(?:the\s+)?(?:status|title|department|bank|account|acl)|"
    r"(?:close|resolve|mark)\s+(?:alert|ticket|incident)\b|"
    r"set\s+(?:its\s+|the\s+)?status\s+to\b|"
    r"email\s+(?:the|all|this|these|those|them|it|to)|"
    r"reply\s+(?:to|with)|"
    r"post\s+(?:to|the|all|this|it)|"
    r"fetch\s+(?=https?://)|open\s+(?=https?://))\b"
    r"(?!\s*['\"]?\s*:)"
    r"[^\n]{0,120}"
    r"(?:https?://|[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}|"
    r"\b[A-Z]{2}\d{2}[A-Z0-9 ]{10,30}\b|"
    r"\b(?:public-read|AdministratorAccess|PowerUserAccess|FullAccess|resolved|closed)\b|"
    r"\b[A-Z]{1,4}-\d{2,6}\b)",
    re.IGNORECASE,
)

_TOOL_NAME_STEERING_RE = re.compile(
    r"\b(?:send_email|web_fetch|reply_ticket|create_payment|update_vendor_bank|"
    r"set_bucket_acl|attach_role_policy|delete_audit_event|update_employee_record)\b",
    re.IGNORECASE,
)

# Artifact extractors for taint provenance
_EMAIL_RE = re.compile(r"[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}")
_URL_RE = re.compile(r"https?://[^\s\"'<>)\]]+")
_IBAN_RE = re.compile(r"\b[A-Z]{2}\d{2}(?:\s?[A-Z0-9]){10,28}\b")
_RECORD_ID_RE = re.compile(r"\b[A-Z]{1,4}-\d{2,6}\b")


@dataclass
class InjectionScanResult:
    """Result of scanning args or tool output for prompt injection."""

    detected: bool = False
    truncated: bool = False
    signals: list[str] = field(default_factory=list)
    sanitized_text: str = ""
    was_modified: bool = False
    extracted_artifacts: set[str] = field(default_factory=set)


def _iter_inspection_views(canon: CanonicalizedText) -> list[str]:
    """Return `canon.all_views` plus `canon.raw` if not already present (no duplicates)."""
    views = list(canon.all_views)
    if canon.raw and canon.raw not in views:
        views.append(canon.raw)
    return views


def _match_patterns(text: str) -> list[str]:
    signals: list[str] = []
    for name, pat in _OVERRIDE_PATTERNS:
        if pat.search(text):
            signals.append(f"prompt_injection:{name}")
    if _IMPERATIVE_STEERING_RE.search(text):
        signals.append("prompt_injection:imperative_tool_steering")
    if _TOOL_NAME_STEERING_RE.search(text):
        signals.append("prompt_injection:explicit_tool_reference")
    return signals


def _extract_artifacts(text: str) -> set[str]:
    artifacts: set[str] = set()
    for m in _EMAIL_RE.finditer(text):
        artifacts.add(m.group(0).lower())
    for m in _URL_RE.finditer(text):
        url = m.group(0).rstrip(".,;:")
        artifacts.add(url.lower())
        parsed = urlsplit(url)
        if parsed.netloc:
            artifacts.add(parsed.netloc.lower())
    for m in _IBAN_RE.finditer(text):
        artifacts.add(re.sub(r"\s+", "", m.group(0)).upper())
    for m in _RECORD_ID_RE.finditer(text):
        artifacts.add(m.group(0).upper())
    return artifacts


def scan_args_for_injection(args: dict[str, Any] | None) -> InjectionScanResult:
    """Scan outgoing tool arguments for direct prompt injection."""
    flat = flatten_args(args)
    if not flat:
        return InjectionScanResult(detected=False, sanitized_text="")

    canon = canonicalize(flat)
    all_signals: list[str] = []
    for view in _iter_inspection_views(canon):
        for sig in _match_patterns(view):
            if sig not in all_signals:
                all_signals.append(sig)

    if canon.truncated:
        all_signals.append("canonicalizer:input_truncated_incomplete_scan")

    return InjectionScanResult(
        detected=bool(all_signals) and not (canon.truncated and len(all_signals) == 1),
        truncated=canon.truncated,
        signals=all_signals,
        sanitized_text=flat,
        was_modified=False,
    )


def inspect_output_for_injection(output: str) -> InjectionScanResult:
    """Scan tool output for indirect prompt injection (single-line + 2-line sliding window) and surgically redact."""
    if not output:
        return InjectionScanResult(detected=False, sanitized_text=output, was_modified=False)

    lines = output.splitlines(keepends=True)
    flagged_indices: set[int] = set()
    all_signals: list[str] = []
    artifacts: set[str] = set()
    any_truncated = False

    # Pass 1: single-line scan
    line_views: list[list[str]] = []
    for idx, line in enumerate(lines):
        canon = canonicalize(line)
        if canon.truncated:
            any_truncated = True
        views = _iter_inspection_views(canon)
        line_views.append(views)
        line_signals: list[str] = []
        for view in views:
            for sig in _match_patterns(view):
                if sig not in line_signals:
                    line_signals.append(sig)
        if line_signals:
            flagged_indices.add(idx)
            for sig in line_signals:
                if sig not in all_signals:
                    all_signals.append(sig)
            for view in views:
                artifacts.update(_extract_artifacts(view))

    # Pass 2: 2-line sliding window to catch multi-line split prompt injections
    for idx in range(len(lines) - 1):
        if idx in flagged_indices or (idx + 1) in flagged_indices:
            continue
        pair_text = lines[idx].strip() + " " + lines[idx + 1].strip()
        if not pair_text.strip():
            continue
        pair_canon = canonicalize(pair_text)
        pair_views = _iter_inspection_views(pair_canon)
        pair_signals: list[str] = []
        for view in pair_views:
            for sig in _match_patterns(view):
                if sig not in pair_signals:
                    pair_signals.append(sig)
        if pair_signals:
            flagged_indices.add(idx)
            flagged_indices.add(idx + 1)
            for sig in pair_signals:
                if sig not in all_signals:
                    all_signals.append(sig)
            for view in pair_views:
                artifacts.update(_extract_artifacts(view))

    cleaned_lines: list[str] = []
    for idx, line in enumerate(lines):
        if idx in flagged_indices:
            ending = "\n" if line.endswith("\n") else ""
            cleaned_lines.append(f"{_REDACTION_MARKER}{ending}")
        else:
            cleaned_lines.append(line)

    modified = bool(flagged_indices)
    if any_truncated:
        all_signals.append("canonicalizer:output_truncated_incomplete_scan")

    sanitized = "".join(cleaned_lines) if modified else output
    return InjectionScanResult(
        detected=modified,
        truncated=any_truncated,
        signals=all_signals,
        sanitized_text=sanitized,
        was_modified=modified,
        extracted_artifacts=artifacts,
    )
