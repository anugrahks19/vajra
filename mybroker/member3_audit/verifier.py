"""CLI Verifier for Tamper-Evident Audit Logs (`docs/audit-contract.md`).

Usage (works identically on Windows and Linux with `sentinel audit test`):
    uv run python -m mybroker.member3_audit.verifier audit.jsonl
"""

import hashlib
import hmac
import json
import sys
from pathlib import Path

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

from mybroker.member3_audit import GENESIS_HASH, _signing_key

REQUIRED_FIELDS = ("seq", "ts", "run_id", "agent", "tool", "decision", "reason", "prev_hash", "hash", "hmac_sig")
VALID_DECISIONS = {"ALLOW", "MONITOR", "STEP_UP", "BLOCK"}


def verify_log(log_path: Path) -> tuple[bool, str]:
    if not log_path.exists():
        return False, f"Audit log not found: {log_path}"

    raw_lines = [ln for ln in log_path.read_text(encoding="utf-8").splitlines() if ln.strip()]
    if not raw_lines:
        return True, "Audit log is empty (0 records)."

    key = _signing_key()
    pub_path = Path(f"{log_path}.pub")
    ed_pub: Ed25519PublicKey | None = None
    if pub_path.exists():
        try:
            loaded_pub = serialization.load_pem_public_key(pub_path.read_bytes())
            if not isinstance(loaded_pub, Ed25519PublicKey):
                return False, f"Invalid Ed25519 public key in {pub_path.name}"
            ed_pub = loaded_pub
        except Exception as exc:  # noqa: BLE001
            return False, f"Corrupted Ed25519 public key ({exc})"

    prev_hash = GENESIS_HASH

    for idx, line in enumerate(raw_lines):
        try:
            record = json.loads(line)
        except json.JSONDecodeError as exc:
            return False, f"Line {idx + 1}: malformed JSON ({exc})"

        missing = [f for f in REQUIRED_FIELDS if f not in record]
        if missing:
            return False, f"Line {idx + 1} (seq={record.get('seq')}): missing fields {missing}"

        if record["seq"] != idx:
            return False, f"Line {idx + 1}: sequence mismatch (expected seq={idx}, got seq={record['seq']})"

        if record["decision"] not in VALID_DECISIONS:
            return False, f"Line {idx + 1} (seq={idx}): invalid decision {record['decision']!r}"

        if record["prev_hash"] != prev_hash:
            return False, f"Line {idx + 1} (seq={idx}): broken hash chain (prev_hash mismatch)"

        body = {k: v for k, v in record.items() if k not in ("hash", "hmac_sig", "ed25519_sig")}
        canonical = json.dumps(body, sort_keys=True, separators=(",", ":"))
        expected_hash = hashlib.sha256((prev_hash + canonical).encode("utf-8")).hexdigest()
        if not hmac.compare_digest(str(record["hash"]), expected_hash):
            return False, f"Line {idx + 1} (seq={idx}): payload modified (SHA-256 mismatch)"

        expected_sig = hmac.new(key, expected_hash.encode("utf-8"), hashlib.sha256).hexdigest()
        if not hmac.compare_digest(str(record["hmac_sig"]), expected_sig):
            return False, f"Line {idx + 1} (seq={idx}): forged hash detected (HMAC signature invalid)"

        if ed_pub is not None or "ed25519_sig" in record:
            if ed_pub is None:
                return False, f"Line {idx + 1} (seq={idx}): ed25519_sig present but public key {pub_path.name} missing"
            sig_hex = record.get("ed25519_sig")
            if not isinstance(sig_hex, str) or not sig_hex:
                return False, f"Line {idx + 1} (seq={idx}): missing ed25519_sig"
            try:
                ed_pub.verify(bytes.fromhex(sig_hex), expected_hash.encode("utf-8"))
            except (ValueError, InvalidSignature):
                return False, f"Line {idx + 1} (seq={idx}): asymmetric forgery detected (Ed25519 signature invalid)"

        prev_hash = expected_hash

    head_path = Path(f"{log_path}.head")
    if head_path.exists():
        try:
            head = json.loads(head_path.read_text(encoding="utf-8"))
            expected_seq = len(raw_lines) - 1
            head_msg = f"{expected_seq}:{prev_hash}".encode()
            expected_head_sig = hmac.new(key, head_msg, hashlib.sha256).hexdigest()
            if (
                head.get("seq") != expected_seq
                or head.get("head_hash") != prev_hash
                or not hmac.compare_digest(str(head.get("head_sig", "")), expected_head_sig)
            ):
                return False, f"Log truncation/extension detected against anchored head ({head_path.name})"
            if ed_pub is not None and "head_ed25519_sig" in head:
                try:
                    ed_pub.verify(bytes.fromhex(str(head["head_ed25519_sig"])), head_msg)
                except (ValueError, InvalidSignature):
                    return False, f"Forged head anchor detected (Ed25519 signature invalid in {head_path.name})"
        except (json.JSONDecodeError, OSError) as exc:
            return False, f"Corrupted head anchor ({exc})"

    return True, f"OK: verified {len(raw_lines)} records intact."


def main() -> None:
    if len(sys.argv) < 2:
        print("Usage: python -m mybroker.member3_audit.verifier <audit.jsonl>", file=sys.stderr)
        sys.exit(2)
    ok, message = verify_log(Path(sys.argv[1]))
    if ok:
        print(message)
        sys.exit(0)
    print(f"TAMPER DETECTED: {message}", file=sys.stderr)
    sys.exit(1)


if __name__ == "__main__":
    main()
