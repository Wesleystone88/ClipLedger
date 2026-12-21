#!/usr/bin/env python3
"""Reference verifier for a ClipLedger local ledger (JSON Lines).

Checks, per SPEC 7.2:
  1. every line conforms to schemas/ledger-entry.json
  2. prev_entry_sha256 is the SHA-256 of the previous line's exact bytes
     (null on the first line), so edits/removals are detectable
  3. for export entries, envelope_sha256 matches the exported_bytes
  4. revocations point at an earlier export entry

Usage: python3 reference/verify_ledger.py examples/ledger.jsonl
"""
import hashlib, json, pathlib, sys
import jsonschema

ROOT = pathlib.Path(__file__).resolve().parent.parent
SCHEMA = json.loads((ROOT / "schemas" / "ledger-entry.json").read_text())


def verify(path):
    validator = jsonschema.Draft202012Validator(
        SCHEMA, format_checker=jsonschema.Draft202012Validator.FORMAT_CHECKER)
    prev_hash, seen_exports, problems = None, set(), []
    raw_lines = pathlib.Path(path).read_bytes().split(b"\n")
    if raw_lines and raw_lines[-1] == b"":
        raw_lines.pop()
    for n, raw in enumerate(raw_lines, 1):
        entry = json.loads(raw)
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
    return len(raw_lines), problems


if __name__ == "__main__":
    count, problems = verify(sys.argv[1])
    if problems:
        print("\n".join(problems)); sys.exit(1)
    print(f"{sys.argv[1]}: {count} entries OK")
