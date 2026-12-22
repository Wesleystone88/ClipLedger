"""Tests for the ClipLedger drop-in Python SDK."""
import json
import subprocess
import sys
from pathlib import Path

import jsonschema
import pytest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "reference"))
sys.path.insert(0, str(ROOT))

from clipledger import ClipLedgerSession, ClipLedgerError  # noqa: E402
from clipledger._reference import load_signer  # noqa: E402
import redactor  # noqa: E402
import verify_ledger  # noqa: E402

FORMAT = jsonschema.Draft202012Validator.FORMAT_CHECKER
SECRET = "sealed draft alpha"
CONNECTOR_BODY = "board numbers stay here"
HANDOFF_QUOTE = "the secret plan from subagent C"


def _validator(name):
    schema = json.loads((ROOT / name).read_text(encoding="utf-8"))
    return jsonschema.Draft202012Validator(schema, format_checker=FORMAT)


def _session(tmp_path, **kwargs):
    options = {
        "thread_id": "thread-1",
        "scope_tier": "clip-shareable",
        "ledger_path": tmp_path / "ledger.jsonl",
        "destination": "example-provider/clips",
        "model_id": "example-model",
        "inherit": False,
        "captured_at": "2026-12-21T18:40:00Z",
    }
    options.update(kwargs)
    return ClipLedgerSession(**options)


def _turns(session):
    session.record_turn("user", "Keep the report under 40 lines.")
    session.record_turn("assistant", "Wrote 80 lines and dropped the limit.")
    return session


def _verify_cli(path, *extra):
    proc = subprocess.run(
        [sys.executable, str(ROOT / "reference" / "verify_ledger.py"), *extra, str(path)],
        check=False,
        capture_output=True,
        text=True,
    )
    assert proc.returncode == 0, proc.stdout + proc.stderr
    return proc


def test_session_is_a_context_manager_and_defaults_private(tmp_path):
    with ClipLedgerSession(thread_id="thread-private", ledger_path=tmp_path / "ledger.jsonl") as session:
        assert session.scope_tier == "private"
        assert session.effective_tier == "private"
        session.record_turn("user", "Do not share this.")
        session.record_turn("assistant", "Acknowledged.")
        result = session.export_clip(approve=True, trigger="user_bug_report")
    assert result.ok is False
    assert result.envelope is None
    assert result.receipt_kind == "blocked"
    _validator("schemas/ledger-entry.json").validate(result.receipt)
    assert result.receipt["entry_type"] == "blocked"
    _verify_cli(tmp_path / "ledger.jsonl")


def test_record_turn_accepts_duck_typed_messages(tmp_path):
    session = _session(tmp_path)

    class Message:
        def __init__(self, role, content):
            self.role = role
            self.content = content

    session.record_turn(Message("user", "Hello from an object."))
    session.record_messages([{"role": "assistant", "content": [{"type": "text", "text": "Hi."}]}])
    result = session.disengage(approve=True, failure_tag="tool_error", summary="duck typed turns")
    assert result.ok, result.problems
    _validator("schemas/clip-envelope.json").validate(result.envelope)
    assert result.envelope["payload"]["turns"][0]["content"] == "Hello from an object."
    assert result.envelope["payload"]["turns"][1]["content"] == "Hi."
    assert result.envelope["window"]["trigger"] == "user_disengagement_flag"


def test_openai_and_anthropic_responses_are_recorded_without_vendor_sdks(tmp_path):
    session = _session(tmp_path)
    session.record_turn("user", "Use a tool.")

    class OpenAIMessage:
        role = "assistant"
        content = "Calling search."
        tool_calls = []

    class Choice:
        message = OpenAIMessage()

    class OpenAIResponse:
        choices = [Choice()]

    session.record_model_response(OpenAIResponse(), provider="openai")
    session.record_model_response(
        {"type": "message", "role": "assistant", "content": [{"type": "text", "text": "Anthropic reply."}]},
        provider="anthropic",
    )
    result = session.export_clip(approve=True, trigger="user_bug_report")
    assert result.ok, result.problems
    contents = [turn["content"] for turn in result.envelope["payload"]["turns"]]
    assert contents == ["Use a tool.", "Calling search.", "Anthropic reply."]


def test_wrapped_tool_and_dispatcher_record_mechanics(tmp_path):
    session = _session(tmp_path, inherit=True)
    session.record_turn("user", "Read the readme and search.")

    @session.track_tool("file_read", subject_kind="file")
    def read_file(path):
        return f"contents of {path}"

    def dispatch(name, arguments):
        return {"tool": name, "hits": 1}

    wrapped = session.wrap_dispatcher(dispatch)
    assert read_file("README.md") == "contents of README.md"
    assert wrapped("search_docs", {"query": "clip"})["hits"] == 1
    session.record_turn("assistant", "Read the file and searched.")

    result = session.disengage(approve=True, failure_tag="tool_error")
    assert result.ok, result.problems
    sequence = result.envelope["mechanics"]["tool_sequence"]
    assert sequence == [
        {"step": 1, "kind": "file_read", "status": "ok"},
        {"step": 2, "kind": "search_docs", "status": "ok"},
    ]
    assert result.envelope["window"]["tool_steps_included"] == 2
    rendered = result.exported_bytes
    assert "contents of README.md" not in rendered
    _verify_cli(tmp_path / "ledger.jsonl")


def test_wrapped_tool_records_errors_and_reraises(tmp_path):
    session = _session(tmp_path, inherit=True)
    session.record_turn("user", "Run the failing tool.")

    @session.track_tool
    def explode():
        raise RuntimeError("boom")

    with pytest.raises(RuntimeError, match="boom"):
        explode()
    session.record_turn("assistant", "The tool failed.")
    result = session.export_clip(approve=True, trigger="user_bug_report", export_tier="mechanics-only")
    assert result.ok, result.problems
    step = result.envelope["mechanics"]["tool_sequence"][0]
    assert step["kind"] == "explode"
    assert step["status"] == "error"
    assert step["error_class"] == "RuntimeError"
    assert result.envelope["payload"] == "[REDACTED_AT_BOUNDARY]"


def test_private_tool_output_taints_and_is_redacted(tmp_path):
    session = _session(tmp_path)
    session.record_turn("user", f"See notes.md before editing the {SECRET}.")
    session.record_turn("assistant", "Edited the public report only.")
    session.record_tool_call(
        "file_read",
        subject={"kind": "file", "id": "notes.md", "tier": "private"},
        output=SECRET,
    )
    result = session.disengage(approve=True, failure_tag="tool_error")
    assert result.ok, result.problems
    envelope = result.envelope
    _validator("schemas/clip-envelope.json").validate(envelope)
    assert SECRET not in result.exported_bytes
    assert "notes.md" not in result.exported_bytes
    assert "[REDACTED]" in envelope["payload"]["turns"][0]["content"]
    assert envelope["scope_tier"] == "clip-shareable"
    assert envelope["taint_check"]["private_refs_seen"] >= 1
    assert envelope["taint_check"]["private_refs_in_payload"] == 0
    assert envelope["payload_sha256"] == redactor.payload_sha256(envelope["payload"])


def test_private_taint_can_downgrade_to_mechanics_only(tmp_path):
    session = _session(tmp_path, on_taint="mechanics-only")
    session.record_turn("user", f"See notes.md before editing the {SECRET}.")
    session.record_turn("assistant", f"Quoted the {SECRET}.")
    session.record_tool_call(
        "file_read",
        subject={"kind": "file", "id": "notes.md", "tier": "private"},
        output=SECRET,
    )
    session.set_mechanics(
        thread_turn_count=40,
        compaction_count=2,
        approx_context_tokens=9000,
        constraint_age_turns=12,
        dropped_constraints=["constraint_length"],
    )
    result = session.disengage(approve=True, failure_tag="context_drift")
    assert result.ok, result.problems
    envelope = result.envelope
    _validator("schemas/clip-envelope.json").validate(envelope)
    assert envelope["scope_tier"] == "mechanics-only"
    assert envelope["payload"] == "[REDACTED_AT_BOUNDARY]"
    assert envelope["payload_sha256"] is None
    assert envelope["provenance"] is None
    assert envelope["mechanics"]["thread_turn_count"] == 40
    assert envelope["mechanics"]["constraint_age_turns"] == 12
    assert SECRET not in result.exported_bytes


def test_connector_output_stays_private_and_leaves_a_typed_stub(tmp_path):
    session = _session(tmp_path, inherit=True)
    session.record_turn("user", "Read slack.")
    session.record_turn("assistant", f"Slack said {CONNECTOR_BODY}.")
    session.record_tool_call(
        "connector_read",
        subject={"kind": "connector-output", "id": "slack"},
        connector="slack",
        output=CONNECTOR_BODY,
    )
    result = session.export_clip(approve=True, trigger="user_bug_report")
    assert result.ok, result.problems
    rendered = result.exported_bytes
    assert CONNECTOR_BODY not in rendered
    assert "[REDACTED_CONNECTOR: slack]" in rendered
    assert result.envelope["taint_check"]["private_refs_in_payload"] == 0


def test_private_multihop_handoff_taints_the_parent(tmp_path):
    session = _session(tmp_path, on_taint="mechanics-only")
    session.record_turn("user", "Ask the subagent.")
    session.record_turn("assistant", f"Subagent said {HANDOFF_QUOTE}.")
    session.record_handoff(
        "subagent-b",
        "clip-shareable",
        "subagent",
        delegated_from={
            "source_id": "subagent-c",
            "source_scope_tier": "private",
            "kind": "subagent",
            "taint_inherited": True,
        },
        quoted=HANDOFF_QUOTE,
    )
    assert session.effective_tier == "private"
    result = session.disengage(approve=True, failure_tag="tool_error")
    assert result.ok, result.problems
    envelope = result.envelope
    _validator("schemas/clip-envelope.json").validate(envelope)
    assert envelope["scope_tier"] == "mechanics-only"
    assert envelope["payload"] == "[REDACTED_AT_BOUNDARY]"
    assert envelope["handoff"][0]["source_id"] == "subagent-b"
    assert envelope["handoff"][0]["delegated_from"]["source_scope_tier"] == "private"
    assert HANDOFF_QUOTE not in result.exported_bytes
    assert envelope["provenance"] is None


def test_private_handoff_can_be_redacted_then_reevaluated(tmp_path):
    session = _session(tmp_path)
    session.record_turn("user", "Ask the subagent.")
    session.record_turn("assistant", f"Subagent said {HANDOFF_QUOTE}.")
    session.record_handoff(
        "subagent-c",
        "private",
        "subagent",
        quoted=HANDOFF_QUOTE,
    )
    result = session.export_clip(approve=True, trigger="user_bug_report")
    assert result.ok, result.problems
    envelope = result.envelope
    _validator("schemas/clip-envelope.json").validate(envelope)
    assert envelope["scope_tier"] == "clip-shareable"
    assert HANDOFF_QUOTE not in result.exported_bytes
    assert "[REDACTED]" in envelope["payload"]["turns"][1]["content"]
    assert envelope["handoff"][0]["source_id"] == "subagent-c"
    assert envelope["taint_check"]["private_refs_in_payload"] == 0


def test_clean_handoff_does_not_tighten_the_parent(tmp_path):
    session = _session(tmp_path)
    session.record_turn("user", "Ask the subagent why the retry counter reset.")
    session.record_turn("assistant", "Subagent B reported a retry reset after step 2.")
    session.record_handoff(
        "subagent-b",
        "clip-shareable",
        "subagent",
        delegated_from={
            "source_id": "teammate-c",
            "source_scope_tier": "clip-shareable",
            "kind": "teammate",
            "taint_inherited": False,
        },
    )
    assert session.effective_tier == "clip-shareable"
    result = session.export_clip(approve=True, trigger="user_bug_report", summary="clean handoff")
    assert result.ok, result.problems
    envelope = result.envelope
    _validator("schemas/clip-envelope.json").validate(envelope)
    assert envelope["scope_tier"] == "clip-shareable"
    assert envelope["handoff"][0]["taint_inherited"] is False
    assert envelope["payload"]["turns"][1]["content"].startswith("Subagent B")


def test_mechanics_only_hop_lowers_a_shareable_parent(tmp_path):
    session = _session(tmp_path)
    session.record_turn("user", "Ask the teammate.")
    session.record_turn("assistant", "Teammate answered with mechanics only.")
    session.record_handoff("teammate-b", "mechanics-only", "teammate")
    assert session.effective_tier == "mechanics-only"
    result = session.export_clip(approve=True, trigger="user_bug_report")
    assert result.ok, result.problems
    assert result.envelope["scope_tier"] == "mechanics-only"
    assert result.envelope["payload"] == "[REDACTED_AT_BOUNDARY]"
    blocked = session.export_clip(
        approve=True, trigger="user_bug_report", export_tier="clip-shareable",
    )
    assert blocked.ok is False
    assert blocked.blocked_by_invariant == "no-silent-flips"


def test_export_bounds_interactive_window_to_six_turns(tmp_path):
    session = _session(tmp_path)
    for index in range(8):
        session.record_turn("user" if index % 2 == 0 else "assistant", f"turn {index}")
    result = session.disengage(approve=True, failure_tag="context_drift")
    assert result.ok, result.problems
    window = result.envelope["window"]
    assert window["turns_included"] == 6
    assert window["turn_ids"] == ["t_3", "t_4", "t_5", "t_6", "t_7", "t_8"]
    assert window["out_of_window_dropped"] == 2
    assert result.envelope["payload"]["turns"][0]["content"] == "turn 2"
    strict = session.disengage(approve=True, strict_window=True)
    assert strict.ok is False
    assert strict.blocked_by_invariant == "bounded-window"


def test_tool_trace_caps_at_24_steps(tmp_path):
    session = _session(tmp_path, inherit=True)
    session.record_turn("user", "Run many tools.")
    session.record_turn("assistant", "Ran them.")
    for index in range(26):
        session.record_tool_call(
            "file_read",
            subject={"kind": "file", "id": f"doc-{index}.md"},
            output=f"doc {index} body",
        )
    result = session.export_clip(approve=True, trigger="user_bug_report")
    assert result.ok, result.problems
    assert result.envelope["window"]["tool_steps_included"] == 24
    assert len(result.envelope["mechanics"]["tool_sequence"]) == 24
    strict = session.export_clip(approve=True, trigger="user_bug_report", strict_window=True)
    assert strict.ok is False
    assert strict.blocked_by_invariant == "bounded-window"


def test_preview_is_not_appended_and_export_writes_a_verifiable_receipt(tmp_path):
    session = _turns(_session(tmp_path))
    preview = session.disengage(approve=False, failure_tag="context_drift")
    assert preview.ok is True
    assert preview.receipt_kind == "preview"
    assert preview.receipt["approved_by_user"] is False
    assert not (tmp_path / "ledger.jsonl").exists()

    exported = session.approve_preview(
        preview,
        approved_sha256=preview.envelope_sha256,
        entry_id="le_sdktest01",
        recorded_at="2026-12-21T18:41:00Z",
    )
    assert exported.exported_bytes == preview.exported_bytes
    assert exported.envelope_sha256 == preview.envelope_sha256
    assert exported.ok, exported.problems
    _validator("schemas/clip-envelope.json").validate(exported.envelope)
    _validator("schemas/ledger-entry.json").validate(exported.receipt)
    assert exported.receipt["exported_bytes"] == exported.exported_bytes
    assert exported.receipt["envelope_sha256"] == exported.envelope_sha256
    count, problems = verify_ledger.verify(tmp_path / "ledger.jsonl")
    assert problems == []
    assert count == 1
    proc = _verify_cli(tmp_path / "ledger.jsonl", "--summary")
    assert "1 entries OK" in proc.stdout
    assert "active: le_sdktest01" in proc.stdout


def test_revoke_clip_appends_a_tombstone_and_leaves_the_export_bytes(tmp_path):
    session = _turns(_session(tmp_path))
    exported = session.disengage(
        approve=True,
        clip_id="cl_sdkrevk01",
        entry_id="le_sdkrevk01",
        recorded_at="2026-12-21T18:41:00Z",
    )
    assert exported.ok, exported.problems
    before = (tmp_path / "ledger.jsonl").read_bytes().splitlines()[0]
    tombstone = session.revoke_clip(
        reason="Changed my mind",
        tombstone_id="le_sdkrevk02",
        revoked_at="2026-12-21T19:00:00Z",
    )
    _validator("schemas/ledger-entry.json").validate(tombstone)
    assert tombstone["entry_type"] == "revocation"
    assert tombstone["revokes_entry_id"] == "le_sdkrevk01"
    assert tombstone["clip_id"] == "cl_sdkrevk01"
    assert tombstone["revocation_reason"] == "Changed my mind"
    assert tombstone["exported_bytes"] is None
    after_lines = (tmp_path / "ledger.jsonl").read_bytes().splitlines()
    assert after_lines[0] == before
    result = verify_ledger.verify(tmp_path / "ledger.jsonl")
    assert result.problems == []
    assert result.active == ()
    assert result.revoked == ("le_sdkrevk01",)
    proc = _verify_cli(tmp_path / "ledger.jsonl", "--summary")
    assert "revoked: le_sdkrevk01" in proc.stdout
    with pytest.raises(ClipLedgerError, match="already revoked"):
        session.revoke_clip(reason="again")


def test_optional_ed25519_signing_and_ledger_verification(tmp_path):
    signer = load_signer()
    private, public = signer.generate_keypair()
    session = _session(
        tmp_path,
        scope_tier="attributed-open",
        private_key=private,
        author_id="github:example",
        license="CC-BY-4.0",
    )
    session.record_turn("user", "Share this reasoning.")
    session.record_turn("assistant", "Here is the original argument.")
    result = session.export_clip(
        approve=True,
        trigger="user_bug_report",
        export_tier="attributed-open",
        signed_at="2026-12-21T18:42:00Z",
    )
    assert result.ok, result.problems
    envelope = result.envelope
    _validator("schemas/clip-envelope.json").validate(envelope)
    assert envelope["scope_tier"] == "attributed-open"
    assert envelope["provenance"]["author_id"] == "github:example"
    assert envelope["provenance"]["license"] == "CC-BY-4.0"
    signer.verify_envelope(envelope, public_key=public)
    count, problems = verify_ledger.verify(tmp_path / "ledger.jsonl", verify_sigs=True)
    assert problems == []
    assert count == 1
    _verify_cli(tmp_path / "ledger.jsonl", "--verify-sigs")


def test_raise_scope_is_an_explicit_user_action(tmp_path):
    session = ClipLedgerSession(
        thread_id="thread-1",
        ledger_path=tmp_path / "ledger.jsonl",
        inherit=False,
        captured_at="2026-12-21T18:40:00Z",
    )
    session.record_turn("user", "Now this thread may be shared.")
    session.record_turn("assistant", "Ready.")
    blocked = session.export_clip(approve=True, trigger="user_manual_selection")
    assert blocked.ok is False
    session.raise_scope("clip-shareable", reason="user opted this thread in")
    assert session.scope_tier == "clip-shareable"
    exported = session.export_clip(approve=True, trigger="user_manual_selection")
    assert exported.ok, exported.problems
    assert exported.envelope["scope_tier"] == "clip-shareable"


def test_routine_run_may_export_zero_turns(tmp_path):
    session = ClipLedgerSession(
        routine_id="nightly",
        run_kind="routine_wake",
        scope_tier="clip-shareable",
        ledger_path=tmp_path / "ledger.jsonl",
        inherit=True,
        captured_at="2026-12-21T18:40:00Z",
        destination="example-provider/clips",
    )
    session.raise_scope("clip-shareable", kind="routine", subject_id="nightly")
    session.record_tool_call(
        "file_read",
        subject={"kind": "file", "id": "README.md"},
        output="readme notes",
    )
    result = session.disengage(approve=True, failure_tag="tool_error")
    assert result.ok, result.problems
    assert result.envelope["window"]["turns_included"] == 0
    assert result.envelope["window"]["run_kind"] == "routine_wake"
    assert result.envelope["payload"]["turns"] == []
    _validator("schemas/clip-envelope.json").validate(result.envelope)


def test_quickstart_example_runs(tmp_path):
    proc = subprocess.run(
        [sys.executable, str(ROOT / "examples" / "sdk_quickstart.py")],
        check=False,
        capture_output=True,
        text=True,
        cwd=str(tmp_path),
    )
    assert proc.returncode == 0, proc.stdout + proc.stderr
    assert "envelope_sha256:" in proc.stdout
    assert "nothing transmitted" in proc.stdout
