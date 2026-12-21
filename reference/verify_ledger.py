#!/usr/bin/env python3
"""Reference verifier for a ClipLedger local ledger (JSON Lines).

Checks, per SPEC 7.2:
  1. every line conforms to schemas/ledger-entry.json
  2. prev_entry_sha256 is the SHA-256 of the previous line's exact bytes
     (null on the first line), so edits/removals are detectable
  3. for export entries, envelope_sha256 matches the exported_bytes
  4. revocations point at an earlier export entry

With --verify-sigs (SPEC 7.3), an export whose receipt carries Ed25519
provenance is checked. Entries with no signature stay valid, so
examples/ledger.jsonl verifies with or without the flag.

Usage:
  python3 reference/verify_ledger.py examples/ledger.jsonl
  python3 reference/verify_ledger.py --verify-sigs examples/ledger.jsonl
"""
import argparse, hashlib, json, pathlib, sys
import jsonschema

ROOT = pathlib.Path(__file__).resolve().parent.parent
SCHEMA = json.loads((ROOT / "schemas" / "ledger-entry.json").read_text())


def verify(path, verify_sigs=False, public_key=None):
    validator = jsonschema.Draft202012Validator(
        SCHEMA, format_checker=jsonschema.Draft202012Validator.FORMAT_CHECKER)
    prev_hash, seen_exports, problems = None, set(), []
    raw_lines = pathlib.Path(path).read_bytes().split(b"\n")
    if raw_lines and raw_lines[-1] == b"":
        raw_lines.pop()
    entries = []
    for n, raw in enumerate(raw_lines, 1):
        entry = json.loads(raw)
        entries.append(entry)
        for err in validator.iter_errors(entry):
            problems.append(f"line {n}: schema: {err.message[:120]}")
        if entry.get("prev_entry_sha256") != prev_hash:
            problems.append(f"line {n}: hash chain broken")
        if entry["entry_type"] == "export":
            seen_exports.add(entry["entry_id"])
            digest = hashlib.sha256(entry["exported_bytes"].encode()).hexdigest()
            if digest != entry["envelope_sha256"]:
                problems.append(f"line {n}: envelope_sha256 does not match exported_bytes")
        if entry["entry_type"] == "revocation" and entry.get("revokes_entry_id") not in seen_exports:
            problems.append(f"line {n}: revokes an unknown or later export")
        prev_hash = hashlib.sha256(raw).hexdigest()
    if verify_sigs:
        problems.extend(_signature_problems(entries, public_key))
    return len(raw_lines), problems


def _signature_problems(entries, public_key):
    try:
        import sign_receipt
    except ImportError as exc:
        return [f"signature verification needs the cryptography package ({exc})"]
    if public_key is not None and not isinstance(public_key, bytes):
        try:
            public_key = sign_receipt.load_public_key(public_key)
        except sign_receipt.SignatureError as exc:
            return [f"signature: {exc}"]
    problems = []
    for n, entry in enumerate(entries, 1):
        for item in sign_receipt.optional_signature_problems(entry, public_key=public_key):
            problems.append(f"line {n}: {item}")
    return problems


def main(argv=None):
    parser = argparse.ArgumentParser(description="Verify a ClipLedger JSONL ledger.")
    parser.add_argument("path", help="ledger JSONL file")
    parser.add_argument(
        "--verify-sigs",
        action="store_true",
        help="check Ed25519 provenance when an exported receipt has a signature",
    )
    parser.add_argument(
        "--public-key",
        help="expected Ed25519 public key file (PEM, raw 32 bytes, or ed25519: text)",
    )
    args = parser.parse_args(argv)
    count, problems = verify(args.path, verify_sigs=args.verify_sigs, public_key=args.public_key)
    if problems:
        print("\n".join(problems))
        return 1
    print(f"{args.path}: {count} entries OK")
    return 0


if __name__ == "__main__":
    sys.exit(main())
