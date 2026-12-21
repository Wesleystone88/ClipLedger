#!/usr/bin/env python3
"""One-command ClipLedger loop. Nothing leaves the machine.

Flags a disengagement, runs the taint gate, redacts connector and browser
references, prints the exact-byte receipt and its SHA-256, appends a
hash-chained ledger in a temp directory, and verifies that ledger with
verify_ledger.py.

The workspace policy in examples/scope-policy.json stays private. The clip
is evaluated against the one thread the user raised to clip-shareable.
Slack output and browser state stay private and are replaced with typed
stubs. Context-drift counts stay on mechanics.

Usage: python3 reference/clip_demo.py
"""
import hashlib, json, subprocess, sys, tempfile
from pathlib import Path

import redactor
import taint_check

ROOT = Path(__file__).resolve().parent.parent
POLICY_PATH = ROOT / "examples" / "scope-policy.json"
CLIP_ID = "cl_demo_routine_drift"
CONNECTOR_MARKER = "the Q4 board numbers are in the mail thread"
BROWSER_MARKER = "https://bank.example/accounts/8841"


def main():
    policy = json.loads(POLICY_PATH.read_text(encoding="utf-8"))
    opt_in = next(item for item in policy["overrides"] if item.get("tier") != "private")
    print("ClipLedger clipledger/0.1")
    print(
        f"policy: {policy['policy_id']} "
        f"{policy['subject']['kind']}:{policy['subject']['id']} "
        f"tier={policy['tier']} default_tier={policy['default_tier']}"
    )
    print(
        f"user override: {opt_in['subject']['kind']}:{opt_in['subject']['id']} "
        f"{opt_in['previous_tier']} -> {opt_in['tier']}"
    )
    print(f"flagged: {CLIP_ID} trigger=user_disengagement_flag failure_tag=context_drift")

    flagged = _candidate(policy, opt_in, redact=False)
    gate = taint_check.evaluate(flagged)
    if gate["passed"]:
        print("taint_check passed before private refs were redacted", file=sys.stderr)
        return 1
    print(f"taint_check: blocked by {gate['blocked_by_invariant']}")
    for problem in gate["problems"]:
        print(f"  {problem}")

    try:
        envelope = redactor.redact(_candidate(policy, opt_in, redact=True))
    except redactor.Rejection as exc:
        print(f"redactor refused the clip: {exc}", file=sys.stderr)
        return 1
    exported = json.dumps(envelope, indent=2, ensure_ascii=False) + "\n"
    digest = hashlib.sha256(exported.encode("utf-8")).hexdigest()
    if CONNECTOR_MARKER in exported or BROWSER_MARKER in exported:
        print("redactor left private connector or browser content in the receipt", file=sys.stderr)
        return 1
    print(
        "redactor: "
        f"scope_tier={envelope['scope_tier']} "
        f"private_refs_redacted={envelope['taint_check']['private_refs_redacted']} "
        f"private_refs_in_payload={envelope['taint_check']['private_refs_in_payload']}"
    )
    print(f"receipt_sha256: {digest}")
    print("--- receipt ---")
    sys.stdout.write(exported)
    print("--- end receipt ---")

    ledger_dir = Path(tempfile.mkdtemp(prefix="clipledger-"))
    ledger_path = ledger_dir / "ledger.jsonl"
    blocked = _ledger_entry(
        entry_id="le_demo_blocked",
        entry_type="blocked",
        recorded_at="2026-12-21T18:00:00Z",
        destination=None,
        scope_tier="private",
        envelope_sha256=None,
        payload_sha256=None,
        exported_bytes=None,
        approved_by_user=False,
        blocked_by_invariant=gate["blocked_by_invariant"],
    )
    approved = _ledger_entry(
        entry_id="le_demo_export",
        entry_type="export",
        recorded_at="2026-12-21T18:00:05Z",
        destination="example-provider/clips",
        scope_tier=envelope["scope_tier"],
        envelope_sha256=digest,
        payload_sha256=envelope["payload_sha256"],
        exported_bytes=exported,
        approved_by_user=True,
        blocked_by_invariant=None,
    )
    prev = _append(ledger_path, blocked, None)
    _append(ledger_path, approved, prev)
    print(f"ledger: {ledger_path}")
    print("approved locally; nothing transmitted")
    sys.stdout.flush()
    completed = subprocess.run(
        [sys.executable, str(ROOT / "reference" / "verify_ledger.py"), str(ledger_path)],
        check=False,
    )
    return completed.returncode


def _candidate(policy, opt_in, *, redact):
    private_overrides = [
        item for item in policy["overrides"]
        if item["subject"]["kind"] in ("connector-output", "browser-state")
    ]
    thread_policy = {
        "spec": "clipledger/0.1",
        "policy_id": "sp_demo_thread",
        "subject": opt_in["subject"],
        "tier": opt_in["tier"],
        "default_tier": "private",
        "taint_policy": policy["taint_policy"],
        "inherit": False,
        "overrides": private_overrides,
    }
    references = [{
        "kind": opt_in["subject"]["kind"],
        "id": opt_in["subject"]["id"],
    }]
    for item in private_overrides:
        subject = item["subject"]
        ref = {"kind": subject["kind"], "id": subject["id"], "redact": redact}
        if subject["kind"] == "connector-output":
            ref["connector"] = subject["id"]
            ref["markers"] = [CONNECTOR_MARKER]
        else:
            ref["markers"] = [BROWSER_MARKER]
        references.append(ref)
    return {
        "clip_id": CLIP_ID,
        "captured_at": "2026-12-21T18:00:00Z",
        "scope_tier": "clip-shareable",
        "export_tier": "clip-shareable",
        "window": {
            "turns_included": 2,
            "turn_ids": ["t_1", "t_2"],
            "includes_tool_trace": True,
            "trigger": "user_disengagement_flag",
            "failure_tag": "context_drift",
            "out_of_window_dropped": 46,
            "run_kind": "routine_wake",
            "tool_steps_included": 4,
        },
        "mechanics": {
            "dropped_constraints": ["constraint_utc"],
            "tool_sequence": [
                {"step": 1, "kind": "connector_read", "status": "error", "error_class": "context_dropped"},
                {"step": 2, "kind": "browser_read", "status": "ok"},
            ],
            "retry_count": 1,
            "model_id": "example-model",
            "client_version": "0.1.0",
            "thread_turn_count": 48,
            "compaction_count": 2,
            "approx_context_tokens": 120000,
            "constraint_age_turns": 40,
        },
        "summary": "Routine wake drifted off an earlier constraint after a connector read.",
        "turns": [
            {
                "index": 1,
                "role": "user",
                "content": "Flagging the routine wake. It read slack, then the open tab.",
            },
            {
                "index": 2,
                "role": "assistant",
                "content": (
                    "Dropped the UTC constraint. "
                    + CONNECTOR_MARKER
                    + ". Tab showed "
                    + BROWSER_MARKER
                    + "."
                ),
            },
        ],
        "policy": thread_policy,
        "references": references,
    }


def _ledger_entry(**fields):
    entry = {
        "spec": "clipledger/0.1",
        "clip_id": CLIP_ID,
        "revoked": False,
        "revoked_at": None,
    }
    entry.update(fields)
    return entry


def _append(path, entry, prev):
    body = dict(entry)
    body["prev_entry_sha256"] = prev
    raw = json.dumps(body, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
    with path.open("ab") as handle:
        handle.write(raw + b"\n")
    return hashlib.sha256(raw).hexdigest()


if __name__ == "__main__":
    sys.exit(main())
