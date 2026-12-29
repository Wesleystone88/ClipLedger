#!/usr/bin/env python3
"""Reference verifier for a ClipLedger local ledger (JSON Lines).

Checks, per SPEC 7.2 and 7.4:
  1. every line conforms to schemas/ledger-entry.json
  2. prev_entry_sha256 is the SHA-256 of the previous line's exact bytes
     (null on the first line), so edits or removals are detectable
  3. for export entries, envelope_sha256 matches the exported_bytes
  4. a revocation tombstone names an earlier export (revokes_entry_id)
     whose clip_id matches, and does not revoke that export twice

Receipt sets (export entries are receipts; blocked entries never left):
  active  — exports with no valid revocation tombstone
  revoked — exports named by a valid revocation tombstone

verify() returns a VerifyResult that unpacks as (count, problems).
The existing examples/ledger.jsonl stays valid: its one export is revoked.

With --verify-sigs (SPEC 7.3), an export whose receipt carries Ed25519
provenance is checked. Entries with no signature stay valid, so
examples/ledger.jsonl verifies with or without the flag. --summary and
--verify-sigs can be combined.

Usage:
  python3 reference/verify_ledger.py examples/ledger.jsonl
  python3 reference/verify_ledger.py --summary examples/ledger.jsonl
  python3 reference/verify_ledger.py --verify-sigs examples/ledger.jsonl
  python3 reference/verify_ledger.py --expect-tip <sha256> examples/ledger.jsonl
"""
import argparse, hashlib, json, pathlib, sys
import jsonschema

ROOT = pathlib.Path(__file__).resolve().parent.parent
SCHEMA = json.loads((ROOT / "schemas" / "ledger-entry.json").read_text())


class VerifyResult(tuple):
    """Ledger check result. Unpacks as (count, problems).

    active, revoked, and blocked are entry ids in ledger order.
    Only a valid tombstone moves an export from active to revoked.
    """

    def __new__(cls, count, problems, active, revoked, blocked):
        self = super().__new__(cls, (count, problems))
        self.count = count
        self.problems = problems
        self.active = tuple(active)
        self.revoked = tuple(revoked)
        self.blocked = tuple(blocked)
        return self


def tip_sha256(path):
    """SHA-256 of the last ledger line's exact bytes, or None if empty.

    This is the value an external checkpoint records. It is not written
    into the JSONL file, so existing ledger format stays unchanged.
    """
    raw_lines = pathlib.Path(path).read_bytes().split(b"\n")
    if raw_lines and raw_lines[-1] == b"":
        raw_lines.pop()
    if not raw_lines:
        return None
    return hashlib.sha256(raw_lines[-1]).hexdigest()


def verify(path, verify_sigs=False, public_key=None, expect_tip=None):
    validator = jsonschema.Draft202012Validator(
        SCHEMA, format_checker=jsonschema.Draft202012Validator.FORMAT_CHECKER)
    raw_lines = pathlib.Path(path).read_bytes().split(b"\n")
    if raw_lines and raw_lines[-1] == b"":
        raw_lines.pop()

    problems, parsed, prev_hash = [], [], None
    for n, raw in enumerate(raw_lines, 1):
        try:
            entry = json.loads(raw)
        except json.JSONDecodeError:
            problems.append(f"line {n}: invalid JSON")
            parsed.append(None)
            prev_hash = hashlib.sha256(raw).hexdigest()
            continue
        if not isinstance(entry, dict):
            problems.append(f"line {n}: expected a JSON object")
            parsed.append(None)
            prev_hash = hashlib.sha256(raw).hexdigest()
            continue
        for err in validator.iter_errors(entry):
            problems.append(f"line {n}: schema: {err.message[:120]}")
        if entry.get("prev_entry_sha256") != prev_hash:
            problems.append(f"line {n}: hash chain broken")
        if entry.get("entry_type") == "export" and isinstance(entry.get("exported_bytes"), str):
            digest = hashlib.sha256(entry["exported_bytes"].encode()).hexdigest()
            if digest != entry.get("envelope_sha256"):
                problems.append(f"line {n}: envelope_sha256 does not match exported_bytes")
        parsed.append(entry)
        prev_hash = hashlib.sha256(raw).hexdigest()

    active, revoked, blocked = _receipt_sets(parsed, problems)
    if verify_sigs:
        problems.extend(_signature_problems(parsed, public_key))
    if expect_tip is not None:
        actual = hashlib.sha256(raw_lines[-1]).hexdigest() if raw_lines else None
        if actual != expect_tip:
            problems.append("ledger tip does not match the expected checkpoint")
    return VerifyResult(len(raw_lines), problems, active, revoked, blocked)


def _receipt_sets(parsed, problems):
    revoked_ids, seen_revoked = [], set()
    for n, entry in enumerate(parsed, 1):
        if not entry or entry.get("entry_type") != "revocation":
            continue
        target = entry.get("revokes_entry_id")
        if not isinstance(target, str):
            continue
        target_line, target_entry = _find(parsed, target)
        if target_entry is None:
            problems.append(f"line {n}: revokes an unknown export {target}")
            continue
        if target_line > n and target_entry.get("entry_type") == "export":
            problems.append(f"line {n}: revokes a later export {target}")
            continue
        if target_line >= n or target_entry.get("entry_type") != "export":
            problems.append(f"line {n}: revokes {target}, which is not an export")
            continue
        if entry.get("clip_id") != target_entry.get("clip_id"):
            problems.append(f"line {n}: clip_id does not match revoked export {target}")
            continue
        if target in seen_revoked:
            problems.append(f"line {n}: double revocation of {target}")
            continue
        seen_revoked.add(target)
        revoked_ids.append(target)

    active, blocked = [], []
    for entry in parsed:
        if not entry or "entry_id" not in entry:
            continue
        entry_id = entry["entry_id"]
        if entry.get("entry_type") == "export" and entry_id not in seen_revoked:
            active.append(entry_id)
        elif entry.get("entry_type") == "blocked":
            blocked.append(entry_id)
    return active, revoked_ids, blocked


def _find(parsed, entry_id):
    for n, entry in enumerate(parsed, 1):
        if entry and entry.get("entry_id") == entry_id:
            return n, entry
    return None, None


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
        if not entry:
            continue
        for item in sign_receipt.optional_signature_problems(entry, public_key=public_key):
            problems.append(f"line {n}: {item}")
    return problems


def main(argv=None):
    parser = argparse.ArgumentParser(description="Verify a ClipLedger JSONL ledger.")
    parser.add_argument("path", help="ledger JSONL file")
    parser.add_argument(
        "--summary",
        action="store_true",
        help="list active, revoked, and blocked entry ids",
    )
    parser.add_argument(
        "--verify-sigs",
        action="store_true",
        help="check Ed25519 provenance when an exported receipt has a signature",
    )
    parser.add_argument(
        "--public-key",
        help="expected Ed25519 public key file (PEM, raw 32 bytes, or ed25519: text)",
    )
    parser.add_argument(
        "--expect-tip",
        help="fail unless the SHA-256 of the last ledger line equals this checkpoint",
    )
    args = parser.parse_args(argv)
    result = verify(
        args.path,
        verify_sigs=args.verify_sigs or bool(args.public_key),
        public_key=args.public_key,
        expect_tip=args.expect_tip,
    )
    count, problems = result
    if problems:
        print("\n".join(problems))
        return 1
    print(f"{args.path}: {count} entries OK")
    print(
        f"receipts: {len(result.active)} active, "
        f"{len(result.revoked)} revoked, {len(result.blocked)} blocked"
    )
    if args.summary:
        for label, ids in (
            ("active", result.active),
            ("revoked", result.revoked),
            ("blocked", result.blocked),
        ):
            print(f"{label}: {', '.join(ids) if ids else '(none)'}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
