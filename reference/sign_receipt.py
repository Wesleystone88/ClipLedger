#!/usr/bin/env python3
"""Sign and verify ClipLedger Ed25519 receipt provenance (SPEC section 7.3).

The signature covers the UTF-8 bytes of seven fields joined by one LF and no
trailing newline:

    clipledger/0.1
    <clip_id>
    <captured_at>
    <author_id>
    <license>
    <payload_sha256>
    <signed_at>

``payload_sha256`` is the lowercase hex SHA-256 of the canonical JSON of
``payload`` (the same bytes ``redactor.payload_sha256`` hashes, SPEC section
6.4). ``provenance.signature`` and ``provenance.public_key`` are ``ed25519:``
plus unpadded base64url. ``provenance.key_id``, when this tool writes it, is
the lowercase hex SHA-256 of the raw 32-byte public key. It is checked
against that digest and is not part of the signing input.

Signing a ledger JSONL file signs each export entry's receipt, replaces
``exported_bytes``, and rebuilds ``envelope_sha256`` and the
``prev_entry_sha256`` chain from those exact bytes — the same hashes
``verify_ledger.py`` checks. ``verify_ledger.py --verify-sigs`` checks a
signature only when one is present, so an unsigned ledger still verifies.

Private keys load from PKCS8 PEM, a raw 32-byte seed, a raw 64-byte
seed||public key, or text (``ed25519:`` base64url, hex, or base64).

Usage:
  python3 reference/sign_receipt.py keygen --private author.pem --public author.pub
  python3 reference/sign_receipt.py sign receipt.json --private-key author.pem \\
      --author-id github:example --license CC-BY-4.0 \\
      --signed-at 2026-12-21T16:06:00Z --out signed.json
  python3 reference/sign_receipt.py verify signed.json --public-key author.pub
  python3 reference/sign_receipt.py sign ledger.jsonl --private-key author.pem \\
      --author-id github:example --license CC-BY-4.0 --out signed.jsonl
"""
import argparse
import base64
import hashlib
import hmac
import json
import os
import pathlib
import re
import sys

import jsonschema
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)

import redactor

ROOT = pathlib.Path(__file__).resolve().parent.parent
SPEC = "clipledger/0.1"
_FORMAT = jsonschema.Draft202012Validator.FORMAT_CHECKER
_ENVELOPE = jsonschema.Draft202012Validator(
    json.loads((ROOT / "schemas" / "clip-envelope.json").read_text(encoding="utf-8")),
    format_checker=_FORMAT,
)
_LEDGER = jsonschema.Draft202012Validator(
    json.loads((ROOT / "schemas" / "ledger-entry.json").read_text(encoding="utf-8")),
    format_checker=_FORMAT,
)
_HEX = re.compile(r"[0-9a-fA-F]+")
_B64 = re.compile(r"[A-Za-z0-9+/=_-]+")


class SignatureError(Exception):
    """A key, receipt, or ledger signature is missing, malformed, or invalid."""


def generate_keypair():
    """Return ``(private_key, raw_public_key)`` for a new Ed25519 keypair."""
    private = Ed25519PrivateKey.generate()
    return private, public_bytes(private)


def public_bytes(private):
    """Raw 32-byte public key for an Ed25519 private key."""
    return private.public_key().public_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PublicFormat.Raw,
    )


def seed_bytes(private):
    """Raw 32-byte Ed25519 seed."""
    return private.private_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PrivateFormat.Raw,
        encryption_algorithm=serialization.NoEncryption(),
    )


def key_id_for(public):
    """Lowercase hex SHA-256 of the raw 32-byte public key."""
    if len(public) != 32:
        raise SignatureError("Ed25519 public key must be 32 bytes")
    return hashlib.sha256(public).hexdigest()


def format_public_key(public):
    """``ed25519:`` plus unpadded base64url of a raw public key."""
    return "ed25519:" + b64url_encode(public)


def format_signature(signature):
    """``ed25519:`` plus unpadded base64url of a 64-byte signature."""
    if len(signature) != 64:
        raise SignatureError("Ed25519 signature must be 64 bytes")
    return "ed25519:" + b64url_encode(signature)


def b64url_encode(data):
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def b64url_decode(text):
    pad = "=" * (-len(text) % 4)
    return base64.urlsafe_b64decode(text + pad)


def signing_message(clip_id, captured_at, author_id, license, payload_sha256, signed_at):
    """UTF-8 signing input from SPEC section 7.3, with no trailing newline."""
    parts = [SPEC, clip_id, captured_at, author_id, license, payload_sha256, signed_at]
    if any(not isinstance(part, str) or part == "" for part in parts):
        raise SignatureError("signing input fields must be non-empty strings")
    if any("\n" in part for part in parts):
        raise SignatureError("signing input fields must not contain newlines")
    return "\n".join(parts).encode("utf-8")


def sign_envelope(envelope, private_key, author_id=None, license=None, signed_at=None):
    """Attach a schema-valid Ed25519 provenance to a receipt. Mutates ``envelope``."""
    if not isinstance(envelope, dict):
        raise SignatureError("receipt must be a JSON object")
    if envelope.get("scope_tier") == "mechanics-only" or not isinstance(envelope.get("payload"), dict):
        raise SignatureError("only a receipt with an object payload can be signed")
    private = load_private_key(private_key)
    public = public_bytes(private)
    signed = dict(envelope)
    signed["payload_sha256"] = redactor.payload_sha256(signed["payload"])
    current = signed.get("provenance") if isinstance(signed.get("provenance"), dict) else {}
    author_id = author_id or current.get("author_id")
    license = license or current.get("license")
    signed_at = signed_at or current.get("signed_at") or signed.get("captured_at")
    message = signing_message(
        signed.get("clip_id"),
        signed.get("captured_at"),
        author_id,
        license,
        signed["payload_sha256"],
        signed_at,
    )
    signature = private.sign(message)
    signed["provenance"] = {
        "author_id": author_id,
        "license": license,
        "signature": format_signature(signature),
        "public_key": format_public_key(public),
        "signed_at": signed_at,
        "key_id": key_id_for(public),
    }
    _require_valid(_ENVELOPE, signed, "receipt")
    envelope.clear()
    envelope.update(signed)
    return envelope


def verify_envelope(envelope, public_key=None):
    """Verify a receipt's provenance signature. Raises ``SignatureError`` on failure."""
    if not isinstance(envelope, dict):
        raise SignatureError("receipt must be a JSON object")
    provenance = envelope.get("provenance")
    if not isinstance(provenance, dict) or "signature" not in provenance:
        raise SignatureError("receipt has no Ed25519 signature")
    payload = envelope.get("payload")
    if not isinstance(payload, dict):
        raise SignatureError("signed receipt payload must be an object")
    digest = redactor.payload_sha256(payload)
    if digest != envelope.get("payload_sha256"):
        raise SignatureError("payload_sha256 does not match the canonical payload")
    embedded = decode_prefixed(provenance.get("public_key"), 32, "public_key")
    if public_key is not None and not hmac.compare_digest(embedded, _as_public_bytes(public_key)):
        raise SignatureError("public key does not match the expected key")
    if provenance.get("key_id") is not None and provenance.get("key_id") != key_id_for(embedded):
        raise SignatureError("key_id does not match the public key")
    signature = decode_prefixed(provenance.get("signature"), 64, "signature")
    message = signing_message(
        envelope.get("clip_id"),
        envelope.get("captured_at"),
        provenance.get("author_id"),
        provenance.get("license"),
        digest,
        provenance.get("signed_at"),
    )
    try:
        Ed25519PublicKey.from_public_bytes(embedded).verify(signature, message)
    except InvalidSignature as exc:
        raise SignatureError("Ed25519 signature is not valid for this receipt") from exc


def sign_ledger(entries, private_key, author_id=None, license=None, signed_at=None):
    """Sign export receipts in a draft ledger and rebuild its hash chain.

    Returns the same list, updated in place. Raises ``SignatureError`` when
    no export has an object payload.
    """
    if not isinstance(entries, list) or not entries:
        raise SignatureError("ledger has no entries")
    private = load_private_key(private_key)
    updated, signed = [], 0
    for entry in entries:
        if not isinstance(entry, dict):
            raise SignatureError("ledger entry must be a JSON object")
        new_entry = dict(entry)
        raw = entry.get("exported_bytes")
        envelope = _export_envelope(raw) if entry.get("entry_type") == "export" else None
        if envelope is not None and isinstance(envelope.get("payload"), dict):
            sign_envelope(
                envelope, private,
                author_id=author_id, license=license, signed_at=signed_at,
            )
            rendered = render_receipt(envelope)
            new_entry["exported_bytes"] = rendered
            new_entry["envelope_sha256"] = hashlib.sha256(rendered.encode("utf-8")).hexdigest()
            new_entry["payload_sha256"] = envelope["payload_sha256"]
            signed += 1
        updated.append(new_entry)
    if signed == 0:
        raise SignatureError("ledger has no export envelope with an object payload to sign")
    rechain(updated)
    for entry in updated:
        _require_valid(_LEDGER, entry, "ledger entry")
    entries[:] = updated
    return entries


def optional_signature_problems(entry, public_key=None):
    """Signature problems for one ledger entry. Unsigned entries produce none."""
    if not isinstance(entry, dict) or entry.get("entry_type") != "export":
        return []
    raw = entry.get("exported_bytes")
    if not isinstance(raw, str):
        return []
    try:
        envelope = json.loads(raw)
    except json.JSONDecodeError:
        return ["signature: exported_bytes is not a JSON receipt"]
    if not isinstance(envelope, dict):
        return ["signature: exported_bytes is not a receipt object"]
    provenance = envelope.get("provenance")
    if not isinstance(provenance, dict) or "signature" not in provenance:
        return []
    problems = []
    try:
        verify_envelope(envelope, public_key=public_key)
    except SignatureError as exc:
        problems.append(f"signature: {exc}")
    if entry.get("payload_sha256") not in (None, envelope.get("payload_sha256")):
        problems.append("signature: ledger payload_sha256 does not match the signed receipt")
    return problems


def assert_signed_problems(doc, public_key=None):
    """Problems from requiring a valid signature on a receipt, entry, or ledger."""
    if isinstance(doc, list):
        problems = []
        saw = 0
        for number, entry in enumerate(doc, 1):
            issues, signed = _required_entry_problems(entry, public_key)
            saw += signed
            problems.extend(f"line {number}: {item}" for item in issues)
        if saw == 0 and not problems:
            problems.append("no Ed25519 signature found")
        return problems
    if isinstance(doc, dict) and "entry_type" in doc:
        issues, signed = _required_entry_problems(doc, public_key)
        if signed == 0 and not issues:
            return ["no Ed25519 signature found"]
        return issues
    try:
        verify_envelope(doc, public_key=public_key)
    except SignatureError as exc:
        return [str(exc)]
    return []


def render_receipt(envelope):
    """Exact receipt text: pretty JSON plus a trailing newline."""
    return json.dumps(envelope, indent=2, ensure_ascii=False) + "\n"


def rechain(entries):
    """Set each ``prev_entry_sha256`` from the prior line's canonical bytes.

    The first entry keeps the ``prev_entry_sha256`` it already has. Returns
    the exact line bytes a writer must persist, in order.
    """
    prev = entries[0].get("prev_entry_sha256") if entries else None
    lines = []
    for entry in entries:
        entry["prev_entry_sha256"] = prev
        raw = _canonical_line(entry)
        lines.append(raw)
        prev = hashlib.sha256(raw).hexdigest()
    return lines


def chain_bytes(entries):
    """Rebuild the hash chain and return the JSONL file bytes."""
    return b"\n".join(rechain(entries)) + b"\n"


def load_private_key(source):
    """Load an Ed25519 private key from a key object, path, PEM, or raw bytes."""
    if isinstance(source, Ed25519PrivateKey):
        return source
    data = _read_key_material(source)
    # Raw seeds are 32 or 64 bytes and may contain whitespace bytes.
    # Stripping those bytes first makes a valid key unloadable.
    if len(data) in (32, 64) and not _textual_private_key(data):
        return _key_from_raw(data, "raw private key")
    stripped = data.strip()
    if stripped.startswith(b"-----BEGIN"):
        try:
            key = serialization.load_pem_private_key(stripped, password=None)
        except (TypeError, ValueError) as exc:
            raise SignatureError(f"invalid PEM private key ({exc})") from exc
        if not isinstance(key, Ed25519PrivateKey):
            raise SignatureError("PEM is not an Ed25519 private key")
        return key
    text = _text_or_none(stripped)
    if text is not None and text.startswith("ed25519:"):
        try:
            decoded = b64url_decode(text.split(":", 1)[1])
        except (ValueError, TypeError) as exc:
            raise SignatureError("ed25519 private key is not valid base64url") from exc
        return _key_from_raw(decoded, "ed25519 private key")
    if text is not None and _HEX.fullmatch(text) and len(text) in (64, 128):
        return _key_from_raw(bytes.fromhex(text), "hex private key")
    if text is not None and _B64.fullmatch(text) and len(stripped) not in (32, 64):
        try:
            decoded = b64url_decode(text)
        except (ValueError, TypeError):
            decoded = b""
        if len(decoded) in (32, 64):
            return _key_from_raw(decoded, "base64 private key")
    if len(stripped) in (32, 64):
        return _key_from_raw(stripped, "raw private key")
    raise SignatureError("unrecognized Ed25519 private key")


def load_public_key(source):
    """Load a raw 32-byte Ed25519 public key from a path, PEM, or text."""
    if isinstance(source, bytes) and len(source) == 32:
        return source
    data = _read_key_material(source)
    stripped = data.strip()
    if stripped.startswith(b"-----BEGIN"):
        try:
            key = serialization.load_pem_public_key(stripped)
        except (TypeError, ValueError) as exc:
            raise SignatureError(f"invalid PEM public key ({exc})") from exc
        if not isinstance(key, Ed25519PublicKey):
            raise SignatureError("PEM is not an Ed25519 public key")
        return key.public_bytes(
            encoding=serialization.Encoding.Raw,
            format=serialization.PublicFormat.Raw,
        )
    text = _text_or_none(stripped)
    if text is not None and text.startswith("ed25519:"):
        try:
            raw = b64url_decode(text.split(":", 1)[1])
        except (ValueError, TypeError) as exc:
            raise SignatureError("ed25519 public key is not valid base64url") from exc
    elif text is not None and _HEX.fullmatch(text) and len(text) == 64:
        raw = bytes.fromhex(text)
    elif text is not None and _B64.fullmatch(text) and len(stripped) != 32:
        try:
            raw = b64url_decode(text)
        except (ValueError, TypeError) as exc:
            raise SignatureError("unrecognized Ed25519 public key") from exc
    elif len(stripped) == 32:
        raw = stripped
    else:
        raise SignatureError("unrecognized Ed25519 public key")
    if len(raw) != 32:
        raise SignatureError("Ed25519 public key must be 32 bytes")
    return raw


def write_private_key(path, private, fmt="pem"):
    """Write a private key as PKCS8 PEM or a raw 32-byte seed."""
    path = pathlib.Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    if fmt == "pem":
        data = private.private_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PrivateFormat.PKCS8,
            encryption_algorithm=serialization.NoEncryption(),
        )
    elif fmt == "raw":
        data = private.private_bytes(
            encoding=serialization.Encoding.Raw,
            format=serialization.PrivateFormat.Raw,
            encryption_algorithm=serialization.NoEncryption(),
        )
    else:
        raise SignatureError("private key format must be pem or raw")
    path.write_bytes(data)
    os.chmod(path, 0o600)
    return path


def write_public_key(path, public, fmt="pem"):
    """Write a public key as SubjectPublicKeyInfo PEM or raw 32 bytes."""
    path = pathlib.Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    if fmt == "pem":
        data = Ed25519PublicKey.from_public_bytes(public).public_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PublicFormat.SubjectPublicKeyInfo,
        )
    elif fmt == "raw":
        if len(public) != 32:
            raise SignatureError("Ed25519 public key must be 32 bytes")
        data = public
    else:
        raise SignatureError("public key format must be pem or raw")
    path.write_bytes(data)
    os.chmod(path, 0o644)
    return path


def load_document(path):
    """Return ``(kind, doc)`` where kind is ``receipt``, ``entry``, or ``ledger``."""
    path = pathlib.Path(path)
    try:
        text = path.read_text(encoding="utf-8")
    except UnicodeError as exc:
        raise SignatureError(f"{path} is not UTF-8") from exc
    if path.suffix == ".jsonl" or _first_line_is_entry(text):
        entries = []
        for number, line in enumerate(text.splitlines(), 1):
            if not line.strip():
                continue
            try:
                entry = json.loads(line)
            except json.JSONDecodeError as exc:
                raise SignatureError(f"{path}:{number}: invalid JSON ({exc})") from exc
            entries.append(entry)
        if not entries:
            raise SignatureError(f"{path} has no ledger entries")
        return "ledger", entries
    try:
        doc = json.loads(text)
    except json.JSONDecodeError as exc:
        raise SignatureError(f"{path}: invalid JSON ({exc})") from exc
    if isinstance(doc, dict) and "entry_type" in doc:
        return "entry", doc
    if isinstance(doc, dict):
        return "receipt", doc
    raise SignatureError(f"{path} is not a receipt or ledger entry")


def main(argv=None):
    parser = argparse.ArgumentParser(description="Sign or verify a ClipLedger Ed25519 receipt.")
    sub = parser.add_subparsers(dest="command", required=True)

    keygen = sub.add_parser("keygen", help="write a new Ed25519 keypair")
    keygen.add_argument("--private", required=True, help="private key path")
    keygen.add_argument("--public", required=True, help="public key path")
    keygen.add_argument("--format", choices=("pem", "raw"), default="pem")

    sign = sub.add_parser("sign", help="sign a receipt JSON file or a ledger JSONL file")
    sign.add_argument("path")
    sign.add_argument("--private-key", required=True)
    sign.add_argument("--author-id", help="namespaced author, for example github:example")
    sign.add_argument("--license", help="license the payload is shared under")
    sign.add_argument("--signed-at", help="RFC 3339 signing time (default: captured_at)")
    sign.add_argument("--out", help="output path (default: stdout)")

    verify = sub.add_parser("verify", help="verify a signed receipt or signed ledger")
    verify.add_argument("path")
    verify.add_argument("--public-key", help="expected public key; must match the embedded key")

    args = parser.parse_args(argv)
    try:
        if args.command == "keygen":
            return _cmd_keygen(args)
        if args.command == "sign":
            return _cmd_sign(args)
        return _cmd_verify(args)
    except SignatureError as exc:
        print(str(exc), file=sys.stderr)
        return 1


def _cmd_keygen(args):
    private, public = generate_keypair()
    write_private_key(args.private, private, fmt=args.format)
    write_public_key(args.public, public, fmt=args.format)
    print(f"public_key: {format_public_key(public)}")
    print(f"key_id: {key_id_for(public)}")
    print(f"wrote {args.private}", file=sys.stderr)
    print(f"wrote {args.public}", file=sys.stderr)
    return 0


def _cmd_sign(args):
    kind, doc = load_document(args.path)
    private = load_private_key(args.private_key)
    kwargs = {"author_id": args.author_id, "license": args.license, "signed_at": args.signed_at}
    if kind == "ledger":
        sign_ledger(doc, private, **kwargs)
        output = chain_bytes(doc)
        provenance = _first_provenance(doc)
    elif kind == "entry":
        signed = sign_ledger([doc], private, **kwargs)
        output = _canonical_line(signed[0]) + b"\n"
        provenance = _first_provenance(signed)
    else:
        sign_envelope(doc, private, **kwargs)
        output = render_receipt(doc).encode("utf-8")
        provenance = doc["provenance"]
    if args.out:
        destination = pathlib.Path(args.out)
        destination.parent.mkdir(parents=True, exist_ok=True)
        destination.write_bytes(output)
        print(f"wrote {destination}", file=sys.stderr)
    else:
        sys.stdout.buffer.write(output)
    print(f"public_key: {provenance['public_key']}", file=sys.stderr)
    print(f"key_id: {provenance['key_id']}", file=sys.stderr)
    return 0


def _cmd_verify(args):
    _kind, doc = load_document(args.path)
    public = load_public_key(args.public_key) if args.public_key else None
    problems = assert_signed_problems(doc, public_key=public)
    if problems:
        print("\n".join(problems))
        return 1
    if isinstance(doc, list):
        print(f"{args.path}: {len(doc)} entries, signatures OK")
    else:
        print(f"{args.path}: signature OK")
    return 0


def _export_envelope(raw):
    if not isinstance(raw, str):
        return None
    try:
        envelope = json.loads(raw)
    except json.JSONDecodeError:
        return None
    if not isinstance(envelope, dict):
        return None
    return envelope


def _required_entry_problems(entry, public_key):
    """Return ``(problems, signed_count)`` for one entry that must be signed when it can be."""
    if not isinstance(entry, dict) or entry.get("entry_type") != "export":
        return [], 0
    raw = entry.get("exported_bytes")
    if not isinstance(raw, str):
        return [], 0
    try:
        envelope = json.loads(raw)
    except json.JSONDecodeError:
        return ["signature: exported_bytes is not a JSON receipt"], 0
    if not isinstance(envelope, dict) or not isinstance(envelope.get("payload"), dict):
        return [], 0
    provenance = envelope.get("provenance")
    if not isinstance(provenance, dict) or "signature" not in provenance:
        return ["export receipt is not signed"], 0
    problems = optional_signature_problems(entry, public_key=public_key)
    return problems, 0 if problems else 1


def _first_provenance(entries):
    for entry in entries:
        envelope = _export_envelope(entry.get("exported_bytes"))
        if isinstance(envelope, dict) and isinstance(envelope.get("provenance"), dict):
            return envelope["provenance"]
    raise SignatureError("signed ledger is missing provenance")


def _canonical_line(entry):
    return json.dumps(entry, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")


def _require_valid(validator, document, label):
    errors = sorted(validator.iter_errors(document), key=lambda err: list(err.absolute_path))
    if not errors:
        return
    detail = "; ".join(" ".join(err.message.split()) for err in errors[:3])
    raise SignatureError(f"{label} is not schema-valid: {detail}")


def decode_prefixed(value, size, label):
    if not isinstance(value, str) or not value.startswith("ed25519:"):
        raise SignatureError(f"{label} must be an ed25519: base64url string")
    try:
        raw = b64url_decode(value.split(":", 1)[1])
    except (ValueError, TypeError) as exc:
        raise SignatureError(f"{label} is not valid base64url") from exc
    if len(raw) != size:
        raise SignatureError(f"{label} must be {size} bytes")
    return raw


def _as_public_bytes(public_key):
    if isinstance(public_key, bytes) and len(public_key) == 32:
        return public_key
    return load_public_key(public_key)


def _key_from_raw(raw, label):
    if len(raw) == 32:
        return Ed25519PrivateKey.from_private_bytes(raw)
    if len(raw) == 64:
        key = Ed25519PrivateKey.from_private_bytes(raw[:32])
        derived = public_bytes(key)
        if not hmac.compare_digest(derived, raw[32:]):
            raise SignatureError(f"{label} public half does not match the seed")
        return key
    raise SignatureError(f"{label} must be 32 or 64 bytes")


def _read_key_material(source):
    if isinstance(source, pathlib.Path):
        return _read_path(source)
    if isinstance(source, str) and "\n" not in source and "\r" not in source and len(source) < 4096:
        path = pathlib.Path(source)
        if path.is_file():
            return _read_path(path)
        if _looks_like_path(source):
            raise SignatureError(f"cannot read {source}")
        return source.encode("utf-8")
    if isinstance(source, str):
        return source.encode("utf-8")
    if isinstance(source, bytes):
        return source
    raise SignatureError("expected a key path or key bytes")


def _looks_like_path(source):
    return "/" in source or source.endswith((".pem", ".pub", ".key", ".hex", ".raw"))


def _read_path(path):
    try:
        return path.read_bytes()
    except OSError as exc:
        raise SignatureError(f"cannot read {path} ({exc})") from exc


def _textual_private_key(data):
    """True when ``data`` is a PEM, ed25519:, hex, or base64 key encoding."""
    stripped = data.strip()
    if stripped.startswith(b"-----BEGIN"):
        return True
    text = _text_or_none(stripped)
    if text is None:
        return False
    if text.startswith("ed25519:"):
        return True
    if _HEX.fullmatch(text) and len(text) in (64, 128):
        return True
    if _B64.fullmatch(text) and len(data) not in (32, 64):
        return True
    return False


def _text_or_none(data):
    try:
        text = data.decode("utf-8")
    except UnicodeError:
        return None
    compact = "".join(text.split())
    return compact or None


def _first_line_is_entry(text):
    for line in text.splitlines():
        if not line.strip():
            continue
        try:
            doc = json.loads(line)
        except json.JSONDecodeError:
            return False
        return isinstance(doc, dict) and "entry_type" in doc
    return False


if __name__ == "__main__":
    sys.exit(main())
