"""Local append-only hash-chained ledger helpers."""
from __future__ import annotations

import hashlib
import json
from pathlib import Path

from clipledger._reference import load_reference
from clipledger.errors import ClipLedgerError
from clipledger.policy import ENTRY_ID, SPEC, mint, utc_now


def prev_hash(path):
    load_reference()
    from clipledger import _reference
    return _reference.clip_builder.ledger_prev_hash(path)


def append_entry(path, entry):
    """Append a schema-shaped ledger entry and continue the hash chain."""
    load_reference()
    from clipledger import _reference
    try:
        return _reference.clip_builder.append_ledger(path, entry)
    except _reference.clip_builder.BuildError as exc:
        raise ClipLedgerError(str(exc)) from exc


def read_entries(path):
    path = Path(path)
    if not path.exists():
        return []
    entries = []
    for number, line in enumerate(path.read_text(encoding="utf-8").splitlines(), 1):
        if not line.strip():
            continue
        try:
            entry = json.loads(line)
        except json.JSONDecodeError as exc:
            raise ClipLedgerError(f"{path}:{number}: invalid JSON ({exc})") from exc
        entries.append(entry)
    return entries


def find_export(path, *, clip_id=None, entry_id=None):
    """Return the latest matching export that is not already revoked."""
    entries = read_entries(path)
    revoked = {
        entry.get("revokes_entry_id")
        for entry in entries
        if entry.get("entry_type") == "revocation"
    }
    matches = []
    for entry in entries:
        if entry.get("entry_type") != "export":
            continue
        if entry_id is not None and entry.get("entry_id") != entry_id:
            continue
        if clip_id is not None and entry.get("clip_id") != clip_id:
            continue
        matches.append(entry)
    if not matches:
        raise ClipLedgerError("no matching export receipt in the ledger")
    target = matches[-1]
    if target.get("entry_id") in revoked:
        raise ClipLedgerError(f"export {target.get('entry_id')} is already revoked")
    return target


def revocation_entry(
    target,
    *,
    reason,
    destination=None,
    revoked_at=None,
    recorded_at=None,
    entry_id=None,
):
    """Build a SPEC 7.4 tombstone for an earlier export. Does not write it."""
    if not isinstance(reason, str) or not reason or len(reason) > 500:
        raise ClipLedgerError("revocation_reason must be a non-empty string of at most 500 characters")
    when = revoked_at or utc_now()
    recorded = recorded_at or when
    dest = destination if destination is not None else target.get("destination")
    return {
        "spec": SPEC,
        "entry_id": mint("le_", entry_id, ENTRY_ID),
        "entry_type": "revocation",
        "clip_id": target["clip_id"],
        "recorded_at": recorded,
        "destination": dest,
        "scope_tier": target.get("scope_tier") or "private",
        "envelope_sha256": target.get("envelope_sha256"),
        "payload_sha256": target.get("payload_sha256"),
        "exported_bytes": None,
        "approved_by_user": True,
        "blocked_by_invariant": None,
        "revoked": True,
        "revoked_at": when,
        "revocation_reason": reason,
        "revokes_entry_id": target["entry_id"],
        "prev_entry_sha256": None,
    }


def envelope_digest(exported_bytes):
    if not isinstance(exported_bytes, str):
        raise ClipLedgerError("exported bytes must be a string")
    return hashlib.sha256(exported_bytes.encode("utf-8")).hexdigest()
