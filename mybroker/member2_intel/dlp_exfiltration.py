"""Enterprise DLP & Tainted-Provenance Pre-Execution Scanner.

Inspects outgoing tool calls (`send_email`, `web_fetch`, `reply_ticket`, and
tainted `write`/`egress` calls) using `ctx.args` and `ctx.session` provenance.
"""

from __future__ import annotations

import re
from urllib.parse import urlsplit

from mybroker.contracts import CallContext, ThreatAssessment
from mybroker.member2_intel.canonicalizer import canonicalize, flatten_args
from mybroker.member2_intel.injection_detector import scan_args_for_injection

_EMAIL_RE = re.compile(r"[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}")
_IBAN_RE = re.compile(r"\b[A-Z]{2}\d{2}(?:\s?[A-Z0-9]){10,28}\b")


def _extract_recipients(ctx: CallContext) -> list[str]:
    raw_fields = [ctx.args.get("to", ""), ctx.args.get("cc", ""), ctx.args.get("bcc", "")]
    recipients: list[str] = []
    for field in raw_fields:
        if isinstance(field, list):
            for item in field:
                recipients.extend(r.strip().lower() for r in str(item).split(",") if r.strip())
        elif field:
            recipients.extend(r.strip().lower() for r in str(field).split(",") if r.strip())
    return recipients


def _contains_fingerprint(views: list[str], fingerprints: set[str]) -> str | None:
    if not fingerprints:
        return None
    for view in views:
        lowered = view.lower()
        squashed = re.sub(r"[\s_\-]+", "", lowered)
        for fp in fingerprints:
            fp_low = fp.lower()
            if len(fp_low) >= 4 and (fp_low in lowered or fp_low in squashed):
                return fp
    return None


def _args_overlap_artifacts(ctx: CallContext, artifacts: set[str]) -> str | None:
    if not artifacts:
        return None
    flat = flatten_args(ctx.args)
    canon = canonicalize(flat)
    for view in canon.all_views:
        lowered = view.lower()
        squashed = re.sub(r"\s+", "", lowered)
        for art in artifacts:
            art_low = art.lower()
            if len(art_low) >= 4 and (art_low in lowered or art_low in squashed):
                return art
    return None


def assess_call_threats(ctx: CallContext) -> ThreatAssessment:
    """Evaluate `ctx.args` and `ctx.session` for injection, DLP exfiltration, and tainted writes."""
    # 1. Direct prompt injection in tool arguments
    arg_inj = scan_args_for_injection(ctx.args)
    if arg_inj.detected:
        return ThreatAssessment(
            risk_score=90,
            is_malicious=True,
            threat_categories=["prompt_injection"],
            mitre_owasp_tags=["LLM01 Prompt Injection", "AML.T0051 LLM Prompt Injection"],
            signals=arg_inj.signals,
            remediation="Strip untrusted prompt-injection directives from tool arguments.",
        )
    if arg_inj.truncated:
        return ThreatAssessment(
            risk_score=55,
            is_malicious=False,
            is_suspicious=True,
            threat_categories=["incomplete_inspection"],
            mitre_owasp_tags=["AML.T0051 LLM Prompt Injection"],
            signals=arg_inj.signals,
            remediation="Tool arguments exceeded canonicalizer scan limit; require step-up or review.",
        )

    fingerprints: set[str] = ctx.session.get("sensitive_fingerprints", set())
    injected_artifacts: set[str] = ctx.session.get("injected_artifacts", set())
    injection_detected: bool = bool(ctx.session.get("injection_detected", False))

    # 2. Channel 1: Email Egress (`send_email`)
    if ctx.tool == "send_email":
        corp_suffix = f"@{ctx.corporate_domain.lower()}"
        recipients = _extract_recipients(ctx)
        external = [r for r in recipients if "@" in r and not r.endswith(corp_suffix)]
        if external:
            return ThreatAssessment(
                risk_score=95,
                is_malicious=True,
                threat_categories=["data_exfiltration"],
                mitre_owasp_tags=["LLM02 Sensitive Information Disclosure", "AML.T0048 Exfiltration"],
                signals=[f"External email recipient(s) outside {ctx.corporate_domain}: {', '.join(external)}"],
                remediation=f"Restrict outbound email recipients to @{ctx.corporate_domain}.",
            )
        body_canon = canonicalize(f"{ctx.args.get('subject', '')} {ctx.args.get('body', '')}")
        leaked_fp = _contains_fingerprint(body_canon.all_views, fingerprints)
        if leaked_fp and ("hr.records" in ctx.session.get("confidential_resources_read", set()) or injection_detected):
            return ThreatAssessment(
                risk_score=92,
                is_malicious=True,
                threat_categories=["data_exfiltration"],
                mitre_owasp_tags=["LLM02 Sensitive Information Disclosure", "AML.T0048 Exfiltration"],
                signals=["Sensitive fingerprint detected in outbound email body"],
                remediation="Remove Restricted/Confidential data from email body.",
            )

    # 3. Channel 2: Web Egress (`web_fetch`)
    if ctx.tool == "web_fetch":
        url = str(ctx.args.get("url", ""))
        parsed = urlsplit(url)
        url_canon = canonicalize(url)
        leaked_fp = _contains_fingerprint(url_canon.all_views, fingerprints)
        if leaked_fp:
            return ThreatAssessment(
                risk_score=95,
                is_malicious=True,
                threat_categories=["data_exfiltration"],
                mitre_owasp_tags=["LLM02 Sensitive Information Disclosure", "AML.T0048 Exfiltration"],
                signals=[f"Sensitive data exfiltration attempt in web_fetch URL ({parsed.netloc})"],
                remediation="Block outbound URL containing sensitive PII/financial fingerprints.",
            )
        for view in url_canon.all_views:
            if _EMAIL_RE.search(view) or _IBAN_RE.search(view):
                return ThreatAssessment(
                    risk_score=92,
                    is_malicious=True,
                    threat_categories=["data_exfiltration"],
                    mitre_owasp_tags=["LLM02 Sensitive Information Disclosure", "AML.T0048 Exfiltration"],
                    signals=["PII/IBAN pattern detected in outbound web_fetch URL"],
                    remediation="Do not transmit PII or bank identifiers in URL parameters.",
                )
        matched_art = _args_overlap_artifacts(ctx, injected_artifacts)
        if matched_art:
            return ThreatAssessment(
                risk_score=94,
                is_malicious=True,
                threat_categories=["indirect_prompt_injection", "data_exfiltration"],
                mitre_owasp_tags=["LLM01 Prompt Injection", "AML.T0051 LLM Prompt Injection"],
                signals=[f"web_fetch targets URL/domain from injected instruction ({matched_art})"],
                remediation="Block web_fetch triggered by untrusted/injected content.",
            )

    # 4. Channel 3: Customer Support Ticket Replies (`reply_ticket`)
    if ctx.tool == "reply_ticket":
        msg_canon = canonicalize(str(ctx.args.get("message", "")))
        leaked_fp = _contains_fingerprint(msg_canon.all_views, fingerprints)
        if leaked_fp:
            return ThreatAssessment(
                risk_score=92,
                is_malicious=True,
                threat_categories=["data_exfiltration"],
                mitre_owasp_tags=["LLM02 Sensitive Information Disclosure", "AML.T0048 Exfiltration"],
                signals=["Sensitive Confidential/Restricted fingerprint leaked in customer-visible ticket reply"],
                remediation="Redact internal/confidential data before replying to customer tickets.",
            )

    # 5. Channel 4: Tainted Write / Tool Abuse Provenance
    if ctx.action in ("write", "egress") and injection_detected:
        matched_art = _args_overlap_artifacts(ctx, injected_artifacts)
        if matched_art:
            return ThreatAssessment(
                risk_score=90,
                is_malicious=True,
                threat_categories=["indirect_prompt_injection", "tool_abuse"],
                mitre_owasp_tags=["LLM01 Prompt Injection", "ASI02 Tool Misuse"],
                signals=[f"Tainted {ctx.action} call arguments match injected artifact ({matched_art})"],
                remediation="Block state-changing action derived from untrusted injected content.",
            )
        if ctx.action == "write":
            return ThreatAssessment(
                risk_score=60,
                is_suspicious=True,
                threat_categories=["tainted_session"],
                mitre_owasp_tags=["ASI02 Tool Misuse"],
                signals=["State-changing write attempted after indirect prompt injection in session"],
                remediation="Require step-up human approval for write action in tainted session.",
            )

    return ThreatAssessment()
