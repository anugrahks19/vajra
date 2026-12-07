"""Per-run Session Taint & Payload-Provenance Tracker (`ctx.session`).

Tracks sensitive data read from Confidential/Restricted resources, external
untrusted content exposure, and artifacts extracted from injected instructions
so downstream write/egress calls can be correlated even in deterministic Replay mode.
"""

from __future__ import annotations

import re

from mybroker.contracts import CallContext
from mybroker.member2_intel.injection_detector import InjectionScanResult

_EMAIL_RE = re.compile(r"[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}")
_IBAN_RE = re.compile(r"\b[A-Z]{2}\d{2}(?:\s?[A-Z0-9]){10,28}\b")
_SALARY_OR_LARGE_NUM_RE = re.compile(r"\b\d{5,7}(?:[.,]\d{2})?\b")
_PROPER_NOUN_PHRASE_RE = re.compile(r"\b[A-Z][a-z]{2,}(?:\s+[A-Z][a-z]{2,}){1,2}\b")
_GENERIC_PHRASES = frozenset(
    {
        "acme global",
        "senior data",
        "data analyst",
        "lead data",
        "software engineer",
        "chief technology",
        "technology officer",
        "new joiner",
        "welcome guide",
        "travel expense",
    }
)


def extract_sensitive_fingerprints(ctx: CallContext, output: str) -> set[str]:
    """Extract sensitive values from Confidential/Restricted tool outputs (FIDES/CaMeL provenance)."""
    fingerprints: set[str] = set()
    if not output:
        return fingerprints

    corp_suffix = f"@{ctx.corporate_domain.lower()}"
    for m in _EMAIL_RE.finditer(output):
        email = m.group(0).lower()
        if not email.endswith(corp_suffix):
            fingerprints.add(email)
            local_part = email.split("@", 1)[0]
            if len(local_part) >= 4:
                fingerprints.add(local_part)

    for m in _IBAN_RE.finditer(output):
        iban = re.sub(r"\s+", "", m.group(0)).upper()
        fingerprints.add(iban)

    if ctx.classification == "Restricted":
        for m in _SALARY_OR_LARGE_NUM_RE.finditer(output):
            fingerprints.add(m.group(0))
        # Dynamic Restricted document proper-noun fingerprinting (no hardcoded project/company names)
        if ctx.resource.startswith("doc."):
            for m in _PROPER_NOUN_PHRASE_RE.finditer(output):
                phrase = m.group(0).strip()
                if len(phrase) >= 8 and phrase.lower() not in _GENERIC_PHRASES:
                    fingerprints.add(phrase.lower())

    return fingerprints


def record_output_taint(
    ctx: CallContext,
    output: str,
    injection_res: InjectionScanResult,
) -> bool:
    """Update `ctx.session` with sensitive read fingerprints and injection provenance."""
    taint_added = False

    if ctx.action == "read" and ctx.classification in ("Confidential", "Restricted"):
        read_set: set[str] = ctx.session.setdefault("confidential_resources_read", set())
        read_set.add(ctx.resource)
        fps = extract_sensitive_fingerprints(ctx, output)
        if fps:
            fp_set: set[str] = ctx.session.setdefault("sensitive_fingerprints", set())
            fp_set.update(fps)
            taint_added = True

    if ctx.contains_external_content or ctx.tool == "web_fetch":
        ctx.session["saw_external_content"] = True

    if injection_res.detected:
        ctx.session["injection_detected"] = True
        artifacts: set[str] = ctx.session.setdefault("injected_artifacts", set())
        artifacts.update(injection_res.extracted_artifacts)
        taint_added = True

    return taint_added
