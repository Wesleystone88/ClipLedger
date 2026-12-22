#!/usr/bin/env python3
"""Five-minute ClipLedger SDK quickstart. Nothing is uploaded.

Wraps a tool, records a short agent loop, flags a disengagement, writes a
local hash-chained receipt, verifies the ledger, and appends a revocation
tombstone.

Usage: python3 examples/sdk_quickstart.py
"""
from __future__ import annotations

import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from clipledger import ClipLedgerSession  # noqa: E402


def main():
    work = Path(tempfile.mkdtemp(prefix="clipledger-sdk-"))
    ledger = work / "ledger.jsonl"

    with ClipLedgerSession(
        thread_id="thread-sdk-quickstart",
        scope_tier="clip-shareable",  # explicit user raise; default is private
        ledger_path=ledger,
        destination="local-preview",
        model_id="example-model",
        inherit=True,
    ) as session:
        session.record_turn("user", "Keep the report under 40 lines.")

        @session.track_tool("file_read", subject_kind="file")
        def read_file(path):
            return f"notes from {path}"

        read_file("README.md")
        session.record_turn("assistant", "Wrote 80 lines and dropped the limit.")
        session.set_mechanics(
            dropped_constraints=["constraint_length"],
            retry_count=1,
            thread_turn_count=2,
            constraint_age_turns=1,
        )

        preview = session.disengage(
            failure_tag="context_drift",
            summary="The assistant dropped the 40-line constraint.",
            approve=False,
        )
        if not preview.ok:
            print("blocked:", preview.blocked_by_invariant, preview.problems)
            return 1
        print(f"preview_sha256: {preview.envelope_sha256}")
        print(f"scope_tier: {preview.envelope['scope_tier']}")
        print(f"turns_included: {preview.envelope['window']['turns_included']}")

        exported = session.disengage(
            failure_tag="context_drift",
            summary="The assistant dropped the 40-line constraint.",
            approve=True,
        )
        if not exported.ok:
            print("blocked:", exported.blocked_by_invariant, exported.problems)
            return 1
        print(f"clip_id: {exported.clip_id}")
        print(f"envelope_sha256: {exported.envelope_sha256}")
        print(f"ledger: {ledger}")

        verified = subprocess.run(
            [sys.executable, str(ROOT / "reference" / "verify_ledger.py"), str(ledger)],
            check=False,
        )
        if verified.returncode != 0:
            return verified.returncode

        session.revoke_clip(reason="Quickstart cleanup")
        revoked = subprocess.run(
            [
                sys.executable,
                str(ROOT / "reference" / "verify_ledger.py"),
                "--summary",
                str(ledger),
            ],
            check=False,
        )
        print("approved locally; nothing transmitted")
        return revoked.returncode


if __name__ == "__main__":
    sys.exit(main())
