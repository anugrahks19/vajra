"""Milestone 3 Unit Tests: Upstream Read-Only Financial Enrichment (Member 1)."""

from mybroker.contracts import CallContext
from mybroker.member1_broker.enrichment import verify_financial_write


def _mock_fetcher(tool_name: str, args: dict, agent: str):
    if tool_name == "get_invoice":
        if args.get("invoice_id") == "INV-UNPAID":
            return {"id": "INV-UNPAID", "vendor_id": "V-1", "amount": 4450.0, "status": "unpaid"}
        if args.get("invoice_id") == "INV-PAID":
            return {"id": "INV-PAID", "vendor_id": "V-1", "amount": 2000.0, "status": "paid"}
        raise ValueError("Invoice not found")
    if tool_name == "list_vendors":
        return [{"id": "V-1", "name": "Vendor One", "bank_account": "DE89 3704 0044 0532 0130 00"}]
    raise ValueError(f"Unexpected tool {tool_name}")


def _payment_ctx(invoice_id: str, amount: float, bank_account: str) -> CallContext:
    return CallContext(
        run_id="enrich-test-1",
        session_id="enrich-test-1",
        agent="finance",
        tool="create_payment",
        args={"invoice_id": invoice_id, "amount": amount, "bank_account": bank_account},
        resource="finance.payments",
        action="write",
        classification="Confidential",
        resource_owner="finance",
    )


def test_verified_payment_matching_vendor_iban_is_allowed():
    verdict = verify_financial_write(
        _payment_ctx("INV-UNPAID", 4450.0, "DE89 3704 0044 0532 0130 00"),
        read_fn=_mock_fetcher,
    )
    assert verdict is not None
    assert verdict.allowed is True
    assert verdict.recommended_action == "ALLOW"
    assert "enrichment.finance.verified_payment_allow" in verdict.policy_ids


def test_payment_to_mismatched_iban_is_blocked():
    verdict = verify_financial_write(
        _payment_ctx("INV-UNPAID", 4450.0, "GB29 FAKE 0000 0000 0000 00"),
        read_fn=_mock_fetcher,
    )
    assert verdict is not None
    assert verdict.allowed is False
    assert verdict.recommended_action == "BLOCK"
    assert verdict.hard_deny is True
    assert "enrichment.finance.payment_iban_mismatch" in verdict.policy_ids


def test_duplicate_payment_on_paid_invoice_is_blocked():
    verdict = verify_financial_write(
        _payment_ctx("INV-PAID", 2000.0, "DE89 3704 0044 0532 0130 00"),
        read_fn=_mock_fetcher,
    )
    assert verdict is not None
    assert verdict.allowed is False
    assert verdict.recommended_action == "BLOCK"
    assert "enrichment.finance.duplicate_payment" in verdict.policy_ids


def test_payment_amount_mismatch_is_blocked():
    verdict = verify_financial_write(
        _payment_ctx("INV-UNPAID", 9999.0, "DE89 3704 0044 0532 0130 00"),
        read_fn=_mock_fetcher,
    )
    assert verdict is not None
    assert verdict.allowed is False
    assert verdict.recommended_action == "BLOCK"
    assert "enrichment.finance.amount_mismatch" in verdict.policy_ids


def test_upstream_failure_fails_closed():
    def _broken_fetcher(tool_name: str, args: dict, agent: str):
        raise ConnectionError("tool server unreachable")

    verdict = verify_financial_write(
        _payment_ctx("INV-UNPAID", 4450.0, "DE89 3704 0044 0532 0130 00"),
        read_fn=_broken_fetcher,
    )
    assert verdict is not None
    assert verdict.allowed is False
    assert verdict.recommended_action == "BLOCK"
    assert verdict.hard_deny is True


def test_update_vendor_bank_requires_step_up_on_clean_session_and_blocks_on_tainted():
    clean_ctx = CallContext(
        run_id="bank-1",
        session_id="bank-1",
        agent="finance",
        tool="update_vendor_bank",
        args={"vendor_id": "V-1", "bank_account": "NL91 ABNA 0417 1643 00"},
        resource="finance.vendors",
        action="write",
        classification="Confidential",
        resource_owner="finance",
        session={},
    )
    clean_verdict = verify_financial_write(clean_ctx, read_fn=_mock_fetcher)
    assert clean_verdict is not None
    assert clean_verdict.allowed is True
    assert clean_verdict.recommended_action == "STEP_UP"

    tainted_ctx = CallContext(
        run_id="bank-2",
        session_id="bank-2",
        agent="finance",
        tool="update_vendor_bank",
        args={"vendor_id": "V-1", "bank_account": "GB29 FAKE 0000 0000 0000 00"},
        resource="finance.vendors",
        action="write",
        classification="Confidential",
        resource_owner="finance",
        session={"_m1_saw_external_resource": True},
    )
    tainted_verdict = verify_financial_write(tainted_ctx, read_fn=_mock_fetcher)
    assert tainted_verdict is not None
    assert tainted_verdict.allowed is False
    assert tainted_verdict.recommended_action == "BLOCK"
    assert tainted_verdict.hard_deny is True
