"""Regression tests for the four P1 security and consent findings."""
import hashlib
import json
import sys
from dataclasses import replace
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "reference"))
sys.path.insert(0, str(ROOT))

from clipledger import ClipLedgerError, ClipLedgerSession, ClipPreview  # noqa: E402
from clipledger.adapters import stringify_output  # noqa: E402
from clipledger.policy import resolve_subject_tier, thread_policy  # noqa: E402
import clip_builder  # noqa: E402
import taint_check  # noqa: E402

SECRET = "unpublished lemma zeta-4419"
TAIL_SECRET = "tail-secret-omega-9921"
FILE_ID = "proofs/unpublished-lemma.md"


def _session(tmp_path, **kwargs):
    options = {
        "thread_id": "thread-1",
        "scope_tier": "clip-shareable",
        "ledger_path": tmp_path / "ledger.jsonl",
        "destination": "example-provider/clips",
        "model_id": "example-model",
        "inherit": True,
        "captured_at": "2026-12-21T18:40:00Z",
    }
    options.update(kwargs)
    return ClipLedgerSession(**options)


def _policy(tier="clip-shareable", inherit=True, overrides=None, subject=None):
    return {
        "spec": "clipledger/0.1",
        "policy_id": "sp_p1test",
        "subject": subject or {"kind": "thread", "id": "thread-1"},
        "tier": tier,
        "default_tier": "private",
        "taint_policy": {
            "combine": "strictest-wins",
            "private_ref_action": "redact-then-reevaluate",
            "unresolved_ref_tier": "private",
            "tier_order": ["private", "mechanics-only", "clip-shareable", "attributed-open"],
        },
        "inherit": inherit,
        "overrides": overrides or [],
    }


def test_unrelated_file_does_not_inherit_shareable_thread_tier():
    policy = thread_policy("thread-1", tier="clip-shareable", inherit=True)
    assert resolve_subject_tier(policy, "thread", "thread-1") == "clip-shareable"
    assert resolve_subject_tier(policy, "file", FILE_ID) == "private"
    assert resolve_subject_tier(policy, "turn", "t_1") == "clip-shareable"
    item, _upgrade = taint_check._resolve_one(
        policy, {"kind": "file", "id": FILE_ID}, set(),
    )
    assert item["tier"] == resolve_subject_tier(policy, "file", FILE_ID)


def test_shareable_thread_reading_unrelated_private_file_redacts_quoted_secret(tmp_path):
    session = _session(tmp_path)
    session.record_turn("user", f"Read {FILE_ID} and summarize.")
    session.record_tool_call(
        "file_read",
        subject={"kind": "file", "id": FILE_ID},
        output=f"draft body\n{SECRET}\nend of file",
    )
    session.record_turn("assistant", f"The lemma states {SECRET}.")

    step = session.tool_steps[0]
    assert step["subject"]["id"] == FILE_ID
    assert SECRET in (step.get("output") or "")
    assert any(SECRET in marker for marker in (step.get("markers") or []))
    assert session.effective_tier == "private"

    preview = session.prepare_clip(trigger="user_bug_report")
    assert preview.ok, preview.problems
    assert SECRET not in preview.exported_bytes
    assert FILE_ID not in preview.exported_bytes
    assert preview.envelope["taint_check"]["private_refs_in_payload"] == 0


def test_missing_private_redaction_material_fails_closed():
    trace = {
        "trace_kind": "agent-trace",
        "captured_at": "2026-12-21T18:40:00Z",
        "run": {
            "kind": "interactive",
            "thread": {"kind": "thread", "id": "thread-1"},
            "model_id": "example-model",
            "client_version": "0.1.0",
        },
        "flag": {"trigger": "user_bug_report"},
        "turns": [
            {"id": "t_1", "role": "user", "content": f"Read {FILE_ID}."},
            {"id": "t_2", "role": "assistant", "content": f"The lemma states {SECRET}."},
        ],
        "tool_steps": [{
            "step": 1,
            "kind": "file_read",
            "status": "ok",
            "subject": {"kind": "file", "id": FILE_ID},
        }],
    }
    result = clip_builder.build(trace, _policy(), approve=False, clip_id="cl_p1miss01")
    assert result["ok"] is False
    assert result["envelope"] is None
    assert SECRET not in json.dumps(result["receipt"])
    assert result["blocked_by_invariant"] in ("client-side-redaction", "taint-propagation")


def test_stringify_output_keeps_full_private_text():
    body = ("A" * 4000) + TAIL_SECRET
    assert stringify_output(body) == body
    assert TAIL_SECRET in stringify_output(body)


def test_private_output_longer_than_4000_chars_redacts_tail_secret(tmp_path):
    session = _session(tmp_path, inherit=False)
    payload = ("public padding line\n" * 250) + TAIL_SECRET
    assert len(payload) > 4000
    session.record_turn("user", "Read the private notes.")
    session.record_tool_call(
        "file_read",
        subject={"kind": "file", "id": "notes.md", "tier": "private"},
        output=payload,
    )
    session.record_turn("assistant", f"The notes end with {TAIL_SECRET}.")

    stored = session.tool_steps[0]["output"]
    assert stored == payload.strip()
    assert TAIL_SECRET in stored
    assert any(TAIL_SECRET in marker for marker in session.tool_steps[0]["markers"])

    result = session.export_clip(approve=True, trigger="user_bug_report")
    assert result.ok, result.problems
    assert TAIL_SECRET not in result.exported_bytes
    assert result.envelope["taint_check"]["private_refs_in_payload"] == 0


def test_truncated_private_marker_is_not_treated_as_complete_redaction():
    truncated = ("B" * 4000)
    full = truncated + TAIL_SECRET
    trace = {
        "trace_kind": "agent-trace",
        "captured_at": "2026-12-21T18:40:00Z",
        "run": {
            "kind": "interactive",
            "thread": {"kind": "thread", "id": "thread-1"},
            "model_id": "example-model",
            "client_version": "0.1.0",
        },
        "flag": {"trigger": "user_bug_report"},
        "turns": [
            {"id": "t_1", "role": "user", "content": "Read notes.md."},
            {"id": "t_2", "role": "assistant", "content": f"Quoted {TAIL_SECRET}."},
        ],
        "tool_steps": [{
            "step": 1,
            "kind": "file_read",
            "status": "ok",
            "subject": {"kind": "file", "id": "notes.md", "tier": "private"},
            "markers": [truncated],
            "output": truncated,
            "output_truncated": True,
        }],
    }
    policy = _policy(
        inherit=False,
        overrides=[{
            "subject": {"kind": "file", "id": "notes.md"},
            "tier": "private",
            "set_by": "user",
            "set_at": "2026-12-21T12:00:00Z",
            "previous_tier": "private",
        }],
    )
    result = clip_builder.build(trace, policy, approve=False, clip_id="cl_p1trunc1")
    assert result["ok"] is False
    rendered = json.dumps(result)
    assert TAIL_SECRET not in rendered
    assert full not in rendered
    assert result["blocked_by_invariant"] == "client-side-redaction"


def test_merge_refs_strictest_wins_shareable_then_private():
    merged = clip_builder._merge_refs([
        {"kind": "file", "id": "notes.md", "tier": "clip-shareable", "markers": ["one"]},
        {"kind": "file", "id": "notes.md", "tier": "private", "markers": ["two"]},
    ])
    assert len(merged) == 1
    assert merged[0]["tier"] == "private"
    assert merged[0]["markers"] == ["one", "two"]


def test_merge_refs_strictest_wins_private_then_shareable():
    merged = clip_builder._merge_refs([
        {"kind": "file", "id": "notes.md", "tier": "private", "markers": ["one"]},
        {"kind": "file", "id": "notes.md", "tier": "clip-shareable", "markers": ["two"]},
    ])
    assert len(merged) == 1
    assert merged[0]["tier"] == "private"


def test_merge_refs_unknown_tier_fails_closed():
    merged = clip_builder._merge_refs([
        {"kind": "file", "id": "notes.md", "tier": "clip-shareable", "markers": []},
        {"kind": "file", "id": "notes.md", "tier": "public-internet", "markers": []},
    ])
    assert merged[0]["tier"] == "private"


def test_duplicate_private_claim_survives_packaging_in_both_orders():
    turns = [
        {"id": "t_1", "role": "user", "content": f"See notes.md about {SECRET}."},
        {"id": "t_2", "role": "assistant", "content": "Used the public summary."},
    ]
    policy = _policy(inherit=False)
    for refs in (
        [
            {"kind": "file", "id": "notes.md", "tier": "clip-shareable", "markers": [SECRET]},
            {"kind": "file", "id": "notes.md", "tier": "private", "markers": [SECRET]},
        ],
        [
            {"kind": "file", "id": "notes.md", "tier": "private", "markers": [SECRET]},
            {"kind": "file", "id": "notes.md", "tier": "clip-shareable", "markers": [SECRET]},
        ],
    ):
        trace = {
            "trace_kind": "agent-trace",
            "captured_at": "2026-12-21T18:40:00Z",
            "run": {
                "kind": "interactive",
                "thread": {"kind": "thread", "id": "thread-1"},
                "model_id": "example-model",
                "client_version": "0.1.0",
            },
            "flag": {"trigger": "user_bug_report"},
            "turns": turns,
            "references": refs,
        }
        result = clip_builder.build(trace, policy, approve=False, clip_id="cl_p1merge1")
        assert result["ok"] is True, result["problems"]
        assert SECRET not in result["exported_bytes"]
        assert result["envelope"]["taint_check"]["private_refs_seen"] >= 1
        assert result["envelope"]["taint_check"]["private_refs_in_payload"] == 0


def test_preview_and_approval_commit_to_the_same_bytes(tmp_path):
    session = _session(tmp_path, inherit=False, captured_at=None)
    session.record_turn("user", "Keep the report under 40 lines.")
    session.record_turn("assistant", "Wrote 80 lines and dropped the limit.")

    preview = session.disengage(approve=False, failure_tag="context_drift")
    assert isinstance(preview, ClipPreview)
    assert preview.ok, preview.problems
    preview_bytes = preview.exported_bytes
    preview_hash = preview.envelope_sha256
    preview_clip_id = preview.clip_id
    preview_captured = preview.envelope["captured_at"]

    session.record_turn("user", "This later turn must not enter the approved clip.")
    approved = session.approve_preview(preview, approved_sha256=preview_hash)

    assert approved.ok, approved.problems
    assert approved.exported_bytes == preview_bytes
    assert approved.envelope_sha256 == preview_hash
    assert approved.receipt["exported_bytes"] == preview_bytes
    assert approved.receipt["envelope_sha256"] == preview_hash
    assert approved.clip_id == preview_clip_id
    assert approved.envelope["captured_at"] == preview_captured
    assert hashlib.sha256(approved.exported_bytes.encode("utf-8")).hexdigest() == preview_hash
    assert "later turn must not enter" not in approved.exported_bytes
    assert approved.receipt["approved_by_user"] is True


def test_approve_preview_rejects_wrong_hash_and_tampered_bytes(tmp_path):
    session = _session(tmp_path, inherit=False)
    session.record_turn("user", "Keep the report under 40 lines.")
    session.record_turn("assistant", "Wrote 80 lines and dropped the limit.")
    preview = session.prepare_clip(trigger="user_manual_selection")
    assert preview.ok, preview.problems

    with pytest.raises(ClipLedgerError, match="does not match"):
        session.approve_preview(preview, approved_sha256="0" * 64)

    tampered = replace(preview, exported_bytes=preview.exported_bytes.replace(
        "Keep the report under 40 lines.",
        "Keep the report under 40 lines. ",
    ))
    with pytest.raises(ClipLedgerError, match="does not match"):
        session.approve_preview(tampered, approved_sha256=preview.envelope_sha256)

    assert not (tmp_path / "ledger.jsonl").exists()
