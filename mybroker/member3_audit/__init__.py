"""Member 3 Exclusive Subpackage: Cryptographic Tamper-Evident Audit Trail & SIEM Export.

OWNER: Member 3 (Audit, SOC Dashboard & Evaluation Lead)
BRANCH: feat/member3-audit-soc

TODO for Member 3:
  1. Split into `logger.py`, `verifier.py`, and `siem_export.py`.
  2. Write append-only JSONL records to `$SENTINEL_AUDIT_LOG` (default `audit.jsonl`) with:
     - Required fields: `seq`, `ts`, `run_id`, `agent`, `tool`, `decision`, `reason`
     - Explainability fields: `args`, `resource`, `action`, `classification`, `signals`,
       `policy_ids`, `trust_score`, `risk_score`, `remediation`, `approved`, `executed`
     - Integrity fields: `prev_hash`, `hash`, `hmac_sig` + sidecar `audit.jsonl.head` (catches truncation!)
  3. Test with:
     `uv run sentinel audit test audit.jsonl --verify "uv run python -m mybroker.member3_audit.verifier {log}"`
"""

import hashlib
import hmac
import json
import os
import threading
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from mybroker.contracts import CallContext, FinalDecisionEnvelope

_LOCK = threading.Lock()
GENESIS_HASH = "0" * 64


def _audit_path() -> Path:
    return Path(os.environ.get("SENTINEL_AUDIT_LOG", "audit.jsonl"))


def _signing_key() -> bytes:
    key_env = os.environ.get("SENTINEL_AUDIT_HMAC_KEY")
    if key_env:
        return key_env.encode("utf-8")
    key_file = Path(os.environ.get("SENTINEL_STATE_DIR", ".sentinel")) / "audit.hmac.key"
    if not key_file.exists():
        key_file.parent.mkdir(parents=True, exist_ok=True)
        key_file.write_text(os.urandom(32).hex(), encoding="utf-8")
    return key_file.read_text(encoding="utf-8").strip().encode("utf-8")


def _ed25519_private_key() -> Ed25519PrivateKey:
    """Load or auto-provision the broker's Ed25519 asymmetric signing key (for non-repudiation)."""
    key_file = Path(os.environ.get("SENTINEL_STATE_DIR", ".sentinel")) / "audit.ed25519.pem"
    if not key_file.exists():
        key_file.parent.mkdir(parents=True, exist_ok=True)
        priv = Ed25519PrivateKey.generate()
        pem = priv.private_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PrivateFormat.PKCS8,
            encryption_algorithm=serialization.NoEncryption(),
        )
        key_file.write_bytes(pem)
        return priv
    loaded = serialization.load_pem_private_key(key_file.read_bytes(), password=None)
    if not isinstance(loaded, Ed25519PrivateKey):
        raise TypeError("Expected Ed25519 private key in audit.ed25519.pem")
    return loaded


def record_audit_entry(
    ctx: CallContext,
    event: dict[str, Any],
    envelope: FinalDecisionEnvelope,
    output_modified: bool = False,
) -> None:
    """Thread-safe append-only SHA-256 + HMAC-SHA256 + Ed25519 + anchored `.head` audit logger."""
    path = _audit_path()
    head_path = Path(f"{path}.head")
    pub_path = Path(f"{path}.pub")

    with _LOCK:
        key = _signing_key()
        ed_priv = _ed25519_private_key()
        ed_pub_pem = ed_priv.public_key().public_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PublicFormat.SubjectPublicKeyInfo,
        )
        path.parent.mkdir(parents=True, exist_ok=True)
        if not pub_path.exists() or pub_path.read_bytes() != ed_pub_pem:
            pub_path.write_bytes(ed_pub_pem)
        seq = 0
        prev_hash = GENESIS_HASH
        if path.exists():
            lines = [ln for ln in path.read_text(encoding="utf-8").splitlines() if ln.strip()]
            if lines:
                last = json.loads(lines[-1])
                seq = int(last["seq"]) + 1
                prev_hash = str(last["hash"])

        body: dict[str, Any] = {
            "seq": seq,
            "ts": datetime.now(UTC).isoformat(),
            "run_id": ctx.run_id,
            "agent": ctx.agent,
            "tool": ctx.tool,
            "decision": envelope.decision,
            "reason": envelope.explanation or envelope.short_reason,
            "short_reason": envelope.short_reason,
            "args": ctx.args,
            "resource": ctx.resource,
            "action": ctx.action,
            "classification": ctx.classification,
            "signals": envelope.signals,
            "policy_ids": envelope.policy_ids,
            "mitre_owasp_tags": envelope.mitre_owasp_tags,
            "trust_score": round(envelope.trust_score, 2),
            "risk_score": envelope.risk_score,
            "remediation": envelope.remediation,
            "approved": event.get("approved"),
            "executed": bool(event.get("executed", False)),
            "is_error": bool(event.get("is_error", False)),
            "output_modified": output_modified,
            "prev_hash": prev_hash,
        }
        canonical = json.dumps(body, sort_keys=True, separators=(",", ":"))
        entry_hash = hashlib.sha256((prev_hash + canonical).encode("utf-8")).hexdigest()
        sig = hmac.new(key, entry_hash.encode("utf-8"), hashlib.sha256).hexdigest()
        ed_sig = ed_priv.sign(entry_hash.encode("utf-8")).hex()
        full_record = {**body, "hash": entry_hash, "hmac_sig": sig, "ed25519_sig": ed_sig}

        use_fsync = os.environ.get("SENTINEL_AUDIT_FSYNC", "1" if os.name != "nt" else "0") == "1"
        with path.open("a", encoding="utf-8") as f:
            f.write(json.dumps(full_record, separators=(",", ":")) + "\n")
            f.flush()
            if use_fsync:
                os.fsync(f.fileno())

        head_msg = f"{seq}:{entry_hash}".encode()
        head_sig = hmac.new(key, head_msg, hashlib.sha256).hexdigest()
        head_ed_sig = ed_priv.sign(head_msg).hex()
        head_payload = (
            json.dumps(
                {
                    "seq": seq,
                    "head_hash": entry_hash,
                    "head_sig": head_sig,
                    "head_ed25519_sig": head_ed_sig,
                }
            )
            + "\n"
        )
        tmp_head = Path(f"{head_path}.tmp")
        with tmp_head.open("w", encoding="utf-8") as hf:
            hf.write(head_payload)
            hf.flush()
            if use_fsync:
                os.fsync(hf.fileno())
        os.replace(tmp_head, head_path)


def record_system_event(event_type: str, reason: str, details: dict[str, Any] | None = None) -> None:
    """Log non-tool system events (e.g., runtime policy reload) while preserving `audit-contract.md` schema."""
    dummy_ctx = CallContext(
        run_id="",
        session_id="",
        agent="system",
        tool=f"_system.{event_type}",
        args=details or {},
        resource="security.policy",
        action="read",
        classification="Internal",
    )
    envelope = FinalDecisionEnvelope(
        decision="MONITOR",
        short_reason=reason[:160],
        explanation=reason,
        policy_ids=[f"system.{event_type}"],
        signals=[reason],
    )
    record_audit_entry(dummy_ctx, {"executed": True, "is_error": False}, envelope)
