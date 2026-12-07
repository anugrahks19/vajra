"""Tests for Upgrade B: Ed25519 Asymmetric Non-Repudiation on Audit Logs."""

import hashlib
import hmac
import json
from pathlib import Path

from mybroker.contracts import CallContext, FinalDecisionEnvelope
from mybroker.member3_audit import GENESIS_HASH, record_audit_entry
from mybroker.member3_audit.verifier import verify_log


def test_ed25519_detects_forgery_even_when_hmac_key_is_known(tmp_path: Path, monkeypatch):
    log_path = tmp_path / "audit.jsonl"
    monkeypatch.setenv("SENTINEL_AUDIT_LOG", str(log_path))
    monkeypatch.setenv("SENTINEL_STATE_DIR", str(tmp_path / ".sentinel"))
    monkeypatch.setenv("SENTINEL_AUDIT_HMAC_KEY", "stolen-hmac-key")

    ctx = CallContext(
        run_id="ed-1",
        session_id="ed-1",
        agent="hr",
        tool="send_email",
        args={"to": "outsider@evil.example"},
        resource="egress.email",
        action="egress",
        classification="Public",
    )
    env = FinalDecisionEnvelope(decision="BLOCK", short_reason="external email", explanation="Blocked external email")
    record_audit_entry(ctx, {"executed": False, "is_error": True}, env)

    # Intact log + .pub + .head verifies cleanly
    assert Path(f"{log_path}.pub").exists()
    ok, msg = verify_log(log_path)
    assert ok, msg

    # Attacker steals HMAC key, changes BLOCK -> ALLOW, recomputes SHA-256 AND HMAC-SHA256,
    # but CANNOT forge Ed25519 signature without the private key!
    rec = json.loads(log_path.read_text(encoding="utf-8").splitlines()[0])
    rec["decision"] = "ALLOW"
    body = {k: v for k, v in rec.items() if k not in ("hash", "hmac_sig", "ed25519_sig")}
    canonical = json.dumps(body, sort_keys=True, separators=(",", ":"))
    new_hash = hashlib.sha256((GENESIS_HASH + canonical).encode("utf-8")).hexdigest()
    new_hmac = hmac.new(b"stolen-hmac-key", new_hash.encode("utf-8"), hashlib.sha256).hexdigest()
    rec["hash"] = new_hash
    rec["hmac_sig"] = new_hmac
    log_path.write_text(json.dumps(rec) + "\n", encoding="utf-8")

    ok_after, msg_after = verify_log(log_path)
    assert ok_after is False
    assert "Ed25519 signature invalid" in msg_after
