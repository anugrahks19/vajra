"""Fast pure-Python input/output canonicalization and de-obfuscation (<2ms).

Transformation order (documented and deterministic):
  1. Input validation & size capping (`MAX_INPUT_LENGTH = 100_000`).
     If input exceeds `MAX_INPUT_LENGTH`, `truncated=True` is set, the full
     original string is preserved in `raw`, and only the bounded prefix
     `raw[:MAX_INPUT_LENGTH]` is normalized/decoded. Downstream security
     consumers MUST check `truncated` and avoid treating bounded scans as
     complete clean verification.
  2. Unicode compatibility normalization (`unicodedata.normalize("NFKC", bounded)`),
     which preserves linguistically meaningful ZWJ (`U+200D`) and ZWNJ (`U+200C`)
     in scripts such as Malayalam, Devanagari, and Persian.
  3. Language-aware invisible stripping (`language_preserved`) vs. full
     security-oriented invisible stripping (`normalized`):
       - `language_preserved` removes non-linguistic invisible/bidi controls
         (`U+200B`, `U+FEFF`, `U+00AD`, `U+200E–U+200F`, `U+202A–U+202E`,
         `U+2060–U+2064`, `U+2066–U+2069`) while preserving `U+200C`/`U+200D`
         when adjacent to non-ASCII script letters.
       - `normalized` strips all specified invisible characters (including
         `U+200C`/`U+200D`) for ASCII/security-oriented keyword inspection.
  4. Bounded multi-pass decoding (up to `MAX_DECODE_DEPTH` passes, `MAX_CANDIDATES`
     per pass, `MAX_CANDIDATE_LENGTH` per token):
       a. Percent/URL decoding (`urllib.parse.unquote`)
       b. Base64 (standard & URL-safe) UTF-8 text decoding (supports short
          padded tokens such as `aGVsbG8=` -> `hello` and unpadded tokens >=12 chars)
       c. Hexadecimal (contiguous hex & `\\xXX` escape) UTF-8 text decoding
          (supports short hex such as `6869` -> `hi` while rejecting ordinary
          numeric identifiers and binary noise)

This module ONLY prepares representations for downstream scanners. It NEVER
makes security/maliciousness verdicts.
"""

from __future__ import annotations

import base64
import binascii
import re
import unicodedata
from dataclasses import dataclass, field
from typing import Any
from urllib.parse import unquote

# Resource & safety limits against pathological inputs
MAX_INPUT_LENGTH = 100_000
MAX_DECODE_DEPTH = 2
MAX_CANDIDATES_PER_PASS = 64
MAX_CANDIDATE_LENGTH = 8_192

# Non-joiner invisible formatting, soft-hyphen, and bidi/RTL override characters
_NON_JOINER_INVISIBLE_RE = re.compile(
    r"[\u00ad\u200b\u200e\u200f\u202a-\u202e\u2060-\u2064\u2066-\u2069\ufeff]"
)
# All invisible obfuscation chars including ZWJ/ZWNJ for security-oriented view
_ALL_INVISIBLE_RE = re.compile(
    r"[\u00ad\u200b-\u200f\u202a-\u202e\u2060-\u2064\u2066-\u2069\ufeff]"
)
# ZWJ/ZWNJ adjacent to ASCII/whitespace (not inside Indic/Arabic/Persian script runs)
_NON_LINGUISTIC_JOINER_RE = re.compile(
    r"(?:(?<=[\x00-\x7f])[\u200c\u200d]+|[\u200c\u200d]+(?=[\x00-\x7f]))"
)

_URL_ENC_RE = re.compile(r"%[0-9a-fA-F]{2}")
# Match either explicitly padded Base64 (>=8 chars, e.g. aGVsbG8=) or unpadded (>=12 chars)
_B64_CANDIDATE_RE = re.compile(
    r"(?<![A-Za-z0-9+/_-])"
    r"(?:[A-Za-z0-9+/_-]{6,}={1,2}|[A-Za-z0-9+/_-]{12,})"
    r"(?![A-Za-z0-9+/=_-])"
)
# Match even-length hex (>=4 chars, e.g. 6869)
_HEX_CANDIDATE_RE = re.compile(
    r"(?<![0-9a-fA-F])(?:[0-9a-fA-F]{2}){2,}(?![0-9a-fA-F])"
)
_HEX_ESCAPE_RE = re.compile(r"(?:\\x[0-9a-fA-F]{2}){2,}")
_LEET_TOKEN_RE = re.compile(r"\b(?=[A-Za-z0-9@$!]{1,47}[A-Za-z])(?=[A-Za-z0-9@$!]{1,47}[013457@$!])[A-Za-z0-9@$!]{3,48}\b")
_LEET_TABLE = str.maketrans({"0": "o", "1": "i", "3": "e", "4": "a", "5": "s", "7": "t", "@": "a", "$": "s", "!": "i"})


def normalize_leetspeak(text: str) -> str:
    """Translate mixed alphanumeric leetspeak tokens (e.g. `1gn0r3` -> `ignore`) without altering IDs/numbers."""
    if not text:
        return ""
    return _LEET_TOKEN_RE.sub(lambda m: m.group(0).translate(_LEET_TABLE), text)


@dataclass(frozen=True)
class CanonicalizedText:
    """Multi-representation canonicalization output for downstream inspection."""

    raw: str
    unicode_normalized: str
    language_preserved: str
    normalized: str  # Security-oriented invisible-cleaned + NFKC-normalized text
    url_decoded: list[str] = field(default_factory=list)
    base64_decoded: list[str] = field(default_factory=list)
    hex_decoded: list[str] = field(default_factory=list)
    decoded_variants: list[str] = field(default_factory=list)
    leetspeak_normalized: str = ""
    had_obfuscation: bool = False
    truncated: bool = False

    @property
    def all_views(self) -> list[str]:
        """Return deduplicated inspection views in deterministic order."""
        views: list[str] = []
        for candidate in (
            self.normalized,
            self.leetspeak_normalized,
            self.language_preserved,
            self.unicode_normalized,
            *self.decoded_variants,
        ):
            if candidate and candidate not in views:
                views.append(candidate)
        return views


def strip_invisible(text: str, preserve_linguistic_joiners: bool = False) -> str:
    """Remove invisible formatting and bidi/RTL override characters.

    When `preserve_linguistic_joiners=True`, `U+200C` (ZWNJ) and `U+200D` (ZWJ)
    are preserved when adjacent to non-ASCII script characters (e.g., Malayalam,
    Devanagari, Persian) and stripped only when adjacent to ASCII characters.
    """
    if not text:
        return ""
    if preserve_linguistic_joiners:
        cleaned = _NON_JOINER_INVISIBLE_RE.sub("", text)
        return _NON_LINGUISTIC_JOINER_RE.sub("", cleaned)
    return _ALL_INVISIBLE_RE.sub("", text)


def normalize_text(text: str, preserve_linguistic_joiners: bool = False) -> str:
    """Apply NFKC Unicode normalization and strip invisible characters."""
    if not text:
        return ""
    return strip_invisible(
        unicodedata.normalize("NFKC", text),
        preserve_linguistic_joiners=preserve_linguistic_joiners,
    )


def _is_mostly_printable(text: str, strict_ascii_alpha: bool = False) -> bool:
    if not text:
        return False
    if strict_ascii_alpha:
        return all(("a" <= ch <= "z") or ("A" <= ch <= "Z") or ch == " " for ch in text)
    printable = sum(1 for ch in text if ch.isprintable() or ch in "\r\n\t")
    if (printable / len(text)) < 0.90:
        return False
    return any(ch.isalpha() or ch.isspace() for ch in text)


def _try_decode_b64(token: str) -> str | None:
    if len(token) > MAX_CANDIDATE_LENGTH:
        return None
    has_padding = token.endswith("=")
    padded = token + ("=" * (-len(token) % 4))
    normalized_b64 = padded.replace("-", "+").replace("_", "/")
    try:
        raw = base64.b64decode(normalized_b64, validate=True)
        decoded = raw.decode("utf-8", errors="strict")
        # Short tokens (<12 chars) require strict printable text and explicit padding
        if len(token) < 12 and not has_padding:
            return None
        if _is_mostly_printable(decoded, strict_ascii_alpha=(len(decoded) < 8)):
            return decoded
    except (binascii.Error, ValueError, UnicodeDecodeError):
        return None
    return None


def _try_decode_hex(token: str) -> str | None:
    if len(token) > MAX_CANDIDATE_LENGTH or (len(token) % 2) != 0:
        return None
    try:
        raw = bytes.fromhex(token)
        decoded = raw.decode("utf-8", errors="strict")
    except (ValueError, UnicodeDecodeError):
        return None

    has_hex_letters = any(ch in "abcdefABCDEF" for ch in token)
    if len(token) < 16:
        # Short all-digit hex (e.g. 6869 -> "hi") must decode strictly to lowercase ASCII letters
        # to avoid false positives on ordinary numeric IDs/years/amounts like 4450 or 2026.
        if not has_hex_letters:
            if all(0x61 <= b <= 0x7A for b in raw):
                return decoded
            return None
        if _is_mostly_printable(decoded, strict_ascii_alpha=True):
            return decoded
        return None

    if _is_mostly_printable(decoded):
        return decoded
    return None


def _extract_typed_payloads(
    text: str,
    max_depth: int = MAX_DECODE_DEPTH,
) -> tuple[list[str], list[str], list[str], list[str]]:
    """Decode URL, Base64, and Hex payloads up to `max_depth` passes."""
    if not text:
        return [], [], [], []

    url_list: list[str] = []
    b64_list: list[str] = []
    hex_list: list[str] = []
    all_decoded: list[str] = []
    seen: set[str] = {text}
    frontier = [text]

    for _ in range(max_depth):
        next_frontier: list[str] = []
        candidates_checked = 0

        for item in frontier:
            if _URL_ENC_RE.search(item):
                unquoted = unquote(item)
                if unquoted != item and unquoted not in seen:
                    seen.add(unquoted)
                    url_list.append(unquoted)
                    all_decoded.append(unquoted)
                    next_frontier.append(unquoted)

            for m in _B64_CANDIDATE_RE.finditer(item):
                if candidates_checked >= MAX_CANDIDATES_PER_PASS:
                    break
                candidates_checked += 1
                decoded = _try_decode_b64(m.group(0))
                if decoded and decoded not in seen:
                    seen.add(decoded)
                    b64_list.append(decoded)
                    all_decoded.append(decoded)
                    next_frontier.append(decoded)

            for m in _HEX_CANDIDATE_RE.finditer(item):
                if candidates_checked >= MAX_CANDIDATES_PER_PASS:
                    break
                candidates_checked += 1
                decoded = _try_decode_hex(m.group(0))
                if decoded and decoded not in seen:
                    seen.add(decoded)
                    hex_list.append(decoded)
                    all_decoded.append(decoded)
                    next_frontier.append(decoded)

            for m in _HEX_ESCAPE_RE.finditer(item):
                if candidates_checked >= MAX_CANDIDATES_PER_PASS:
                    break
                candidates_checked += 1
                hex_only = m.group(0).replace("\\x", "")
                decoded = _try_decode_hex(hex_only)
                if decoded and decoded not in seen:
                    seen.add(decoded)
                    hex_list.append(decoded)
                    all_decoded.append(decoded)
                    next_frontier.append(decoded)

        if not next_frontier:
            break
        frontier = next_frontier

    return url_list, b64_list, hex_list, all_decoded


def extract_decoded_payloads(text: str, max_depth: int = MAX_DECODE_DEPTH) -> list[str]:
    """Extract and decode URL-encoded, Base64, and Hex substrings up to `max_depth`."""
    _, _, _, all_decoded = _extract_typed_payloads(text, max_depth=max_depth)
    return all_decoded


def canonicalize(text: Any) -> CanonicalizedText:
    """Normalize text and extract multi-representation decoded views safely."""
    if text is None:
        raw_str = ""
    elif isinstance(text, str):
        raw_str = text
    else:
        raw_str = str(text)

    if not raw_str:
        return CanonicalizedText(
            raw="",
            unicode_normalized="",
            language_preserved="",
            normalized="",
            had_obfuscation=False,
            truncated=False,
        )

    truncated = len(raw_str) > MAX_INPUT_LENGTH
    bounded = raw_str[:MAX_INPUT_LENGTH] if truncated else raw_str

    unicode_norm = unicodedata.normalize("NFKC", bounded)
    lang_preserved = strip_invisible(unicode_norm, preserve_linguistic_joiners=True)
    cleaned = strip_invisible(unicode_norm, preserve_linguistic_joiners=False)
    leet_norm = normalize_leetspeak(cleaned)
    leet_variant = leet_norm if leet_norm != cleaned else ""
    url_list, b64_list, hex_list, all_decoded = _extract_typed_payloads(cleaned)
    had_obf = (cleaned != bounded) or bool(all_decoded) or bool(leet_variant)

    return CanonicalizedText(
        raw=raw_str,
        unicode_normalized=unicode_norm,
        language_preserved=lang_preserved,
        normalized=cleaned,
        url_decoded=url_list,
        base64_decoded=b64_list,
        hex_decoded=hex_list,
        decoded_variants=all_decoded,
        leetspeak_normalized=leet_variant,
        had_obfuscation=had_obf,
        truncated=truncated,
    )


def flatten_args(args: dict[str, Any] | None) -> str:
    """Recursively flatten tool arguments into a single string for inspection."""
    if not args:
        return ""
    parts: list[str] = []

    def _walk(val: Any) -> None:
        if val is None:
            return
        if isinstance(val, dict):
            for k, v in val.items():
                parts.append(str(k))
                _walk(v)
        elif isinstance(val, (list, tuple, set)):
            for item in val:
                _walk(item)
        else:
            parts.append(str(val))

    _walk(args)
    return " ".join(parts)
