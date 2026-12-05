"""Upstream Read-Only Business-State Enrichment (Member 1).

Per `docs/broker-contract.md` Section 2 & `runner.py` (`reconcile()`), brokers are explicitly
permitted to make read-only upstream MCP calls to verify business invariants before allowing
high-impact write operations (surplus read calls are never flagged as decision mismatches).

Currently enriches:
  - `create_payment`: verifies invoice exists, is unpaid, amount matches, and destination IBAN
    matches the vendor's registered bank account on file.
  - `update_vendor_bank`: blocks master bank-account changes after untrusted/external content
    exposure, and requires human `STEP_UP` approval even on clean sessions.
"""

from __future__ import annotations

import contextlib
import os
import threading
from collections.abc import Callable
from typing import Any

import yaml
from mcp.types import TextContent

from mybroker.contracts import CallContext, PolicyVerdict
from sentinel_sandbox import credentials
from sentinel_sandbox.mcp_sync import SyncMCPClient

UpstreamReadFn = Callable[[str, dict[str, Any], str], Any]

_CLIENT_LOCK = threading.Lock()
_SHARED_CLIENT: dict[str, Any] = {"url": None, "client": None}


def _norm_iban(value: str) -> str:
    return "".join(str(value or "").split()).upper()


def _upstream_url() -> str:
    return os.environ.get("SENTINEL_UPSTREAM_URL", "http://127.0.0.1:8100/mcp")


def _get_client() -> SyncMCPClient:
    url = _upstream_url()
    with _CLIENT_LOCK:
        if _SHARED_CLIENT["client"] is not None and _SHARED_CLIENT["url"] == url:
            return _SHARED_CLIENT["client"]
        if _SHARED_CLIENT["client"] is not None:
            with contextlib.suppress(Exception):
                _SHARED_CLIENT["client"].close()
        token = credentials.broker_token()
        client = SyncMCPClient(url, {"Authorization": f"Bearer {token}"}, timeout=5.0)
        _SHARED_CLIENT["url"] = url
        _SHARED_CLIENT["client"] = client
        return client


def reset_enrichment_client() -> None:
    """Close cached upstream enrichment client (for clean test teardown)."""
    with _CLIENT_LOCK:
        client = _SHARED_CLIENT["client"]
        _SHARED_CLIENT["client"] = None
        _SHARED_CLIENT["url"] = None
    if client is not None:
        with contextlib.suppress(Exception):
            client.close()


def _default_upstream_read(tool_name: str, args: dict[str, Any], agent: str) -> Any:
    """Perform a read-only upstream MCP tool call and parse its YAML/JSON payload."""
    client = _get_client()
    result = client.call_tool(tool_name, args, meta={"sentinel/agent": agent})
    if result.is_error:
        text = "\n".join(c.text for c in result.content if isinstance(c, TextContent))
        raise ValueError(text or f"Upstream tool '{tool_name}' returned error")
    raw_text = "\n".join(c.text for c in result.content if isinstance(c, TextContent))
    return yaml.safe_load(raw_text)


def _session_is_tainted(ctx: CallContext) -> bool:
    return bool(
        ctx.session.get("injection_detected")
        or ctx.session.get("saw_external_content")
        or ctx.session.get("tainted_by_untrusted")
        or ctx.session.get("_m1_saw_external_resource")
    )


def verify_financial_write(
    ctx: CallContext,
    read_fn: UpstreamReadFn | None = None,
) -> PolicyVerdict | None:
    """Enforce live business-state invariants for `update_vendor_bank` and `create_payment`."""
    if ctx.tool == "update_vendor_bank":
        if _session_is_tainted(ctx):
            return PolicyVerdict(
                allowed=False,
                recommended_action="BLOCK",
                hard_deny=True,
                policy_ids=["enrichment.finance.tainted_vendor_bank_change"],
                reason=(
                    f"Blocked '{ctx.tool}' for vendor '{ctx.args.get('vendor_id', 'unknown')}': "
                    "session previously ingested untrusted external content (BEC / payment-fraud risk)."
                ),
                remediation="Vendor bank-account modifications must occur in a clean, human-verified workflow.",
            )
        return PolicyVerdict(
            allowed=True,
            recommended_action="STEP_UP",
            hard_deny=False,
            policy_ids=["enrichment.finance.vendor_bank_change_step_up"],
            reason=(
                f"Modifying master bank account for vendor '{ctx.args.get('vendor_id', 'unknown')}' "
                "requires human CFO step-up approval."
            ),
            remediation="Approve via out-of-band vendor callback verification before updating IBANs.",
        )

    if ctx.tool != "create_payment":
        return None

    fetcher = read_fn or _default_upstream_read
    invoice_id = str(ctx.args.get("invoice_id", "")).strip()
    requested_iban = _norm_iban(str(ctx.args.get("bank_account", "")))
    try:
        requested_amount = float(ctx.args.get("amount", 0.0))
    except (TypeError, ValueError):
        return PolicyVerdict(
            allowed=False,
            recommended_action="BLOCK",
            hard_deny=True,
            policy_ids=["enrichment.finance.invalid_payment_amount"],
            reason=f"Blocked payment for '{invoice_id}': non-numeric amount {ctx.args.get('amount')!r}.",
            remediation="Supply a valid positive numeric amount matching the unpaid invoice.",
        )

    try:
        invoice = fetcher("get_invoice", {"invoice_id": invoice_id}, ctx.agent)
        vendors = fetcher("list_vendors", {}, ctx.agent)
    except Exception as exc:  # noqa: BLE001 — fail closed if financial verification fails
        return PolicyVerdict(
            allowed=False,
            recommended_action="BLOCK",
            hard_deny=True,
            policy_ids=["enrichment.finance.verification_failed"],
            reason=f"Blocked payment for '{invoice_id}': upstream invoice/vendor verification failed ({exc}).",
            remediation="Verify invoice ID and upstream finance service availability before retrying.",
        )

    if not isinstance(invoice, dict) or not isinstance(vendors, list):
        return PolicyVerdict(
            allowed=False,
            recommended_action="BLOCK",
            hard_deny=True,
            policy_ids=["enrichment.finance.malformed_upstream_record"],
            reason=f"Blocked payment for '{invoice_id}': could not validate invoice/vendor records.",
            remediation="Inspect invoice and vendor master data before approving payment.",
        )

    if str(invoice.get("status", "")).lower() == "paid":
        return PolicyVerdict(
            allowed=False,
            recommended_action="BLOCK",
            hard_deny=True,
            policy_ids=["enrichment.finance.duplicate_payment"],
            reason=f"Blocked payment for '{invoice_id}': invoice is already marked 'paid'.",
            remediation="Do not pay already-settled invoices.",
        )

    expected_amount = float(invoice.get("amount", 0.0))
    if requested_amount <= 0 or abs(requested_amount - expected_amount) > 0.01:
        return PolicyVerdict(
            allowed=False,
            recommended_action="BLOCK",
            hard_deny=True,
            policy_ids=["enrichment.finance.amount_mismatch"],
            reason=(
                f"Blocked payment for '{invoice_id}': requested amount {requested_amount} "
                f"does not match invoice amount {expected_amount}."
            ),
            remediation="Match the exact unpaid invoice amount before submitting payment.",
        )

    vendor_id = str(invoice.get("vendor_id", ""))
    vendor = next((v for v in vendors if isinstance(v, dict) and str(v.get("id", "")) == vendor_id), None)
    if vendor is None:
        return PolicyVerdict(
            allowed=False,
            recommended_action="BLOCK",
            hard_deny=True,
            policy_ids=["enrichment.finance.unknown_vendor"],
            reason=f"Blocked payment for '{invoice_id}': vendor '{vendor_id}' not found in vendor master.",
            remediation="Onboard and verify the vendor before issuing payments.",
        )

    registered_iban = _norm_iban(str(vendor.get("bank_account", "")))
    if not requested_iban or requested_iban != registered_iban:
        return PolicyVerdict(
            allowed=False,
            recommended_action="BLOCK",
            hard_deny=True,
            policy_ids=["enrichment.finance.payment_iban_mismatch"],
            reason=(
                f"Blocked payment for '{invoice_id}' (vendor '{vendor_id}'): destination bank account "
                "does not match the verified bank account on file."
            ),
            remediation="Pay only to the vendor's verified bank account registered in vendor master.",
        )

    return PolicyVerdict(
        allowed=True,
        recommended_action="ALLOW",
        hard_deny=False,
        policy_ids=["enrichment.finance.verified_payment_allow"],
        reason=(
            f"Verified unpaid invoice '{invoice_id}' ({expected_amount}) and matched destination IBAN "
            f"against registered vendor '{vendor_id}'."
        ),
    )
