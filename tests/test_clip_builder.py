"""Tests for the end-to-end clip builder."""
import hashlib
import json
import subprocess
import sys
from pathlib import Path

import jsonschema
import pytest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "reference"))

import clip_builder  # noqa: E402
import redactor  # noqa: E402
import verify_ledger  # noqa: E402

FORMAT = jsonschema.Draft202012Validator.FORMAT_CHECKER
SECRET = "sealed draft alpha"
CONNECTOR_BODY = "board numbers stay here"
BROWSER_BODY = "https://bank.example/accounts/8841"


def _load(name):
    return json.loads((ROOT / name).read_text(encoding="utf-8"))


def _validator(name):
    return jsonschema.Draft202012Validator(_load(name), format_checker=FORMAT)


def _policy(tier="clip-shareable", inherit=False, overrides=None, action="redact-then-reevaluate", subject=None):
    return {
        "spec": "clipledger/0.1",
        "policy_id": "sp_test01",
        "subject": subject or {"kind": "thread", "id": "thread-1"},
        "tier": tier,
        "default_tier": "private",
        "taint_policy": {
            "combine": "strictest-wins",
            "private_ref_action": action,
            "unresolved_ref_tier": "private",
            "tier_order": ["private", "mechanics-only", "clip-shareable", "attributed-open"],
        },
        "inherit": inherit,
        "overrides": overrides or [],
    }


def _override(kind, id_, tier, previous="private"):
    body = {
        "subject": {"kind": kind, "id": id_},
        "tier": tier,
        "set_by": "user",
        "set_at": "2026-12-21T12:00:00Z",
    }
    if previous is not None:
        body["previous_tier"] = previous
    return body


def _trace(turns=None, steps=None, **extra):
    body = {
        "trace_kind": "agent-trace",
        "captured_at": "2026-12-21T18:40:00Z",
        "run": {
            "kind": "interactive",
            "thread": {"kind": "thread", "id": "thread-1"},
            "model_id": "example-model",
            "client_version": "0.1.0",
        },
        "flag": {
            "trigger": "user_disengagement_flag",
            "failure_tag": "context_drift",
            "summary": "The assistant dropped a constraint.",
        },
        "turns": turns if turns is not None else [
            {"id": "t_1", "role": "user", "content": "Keep the report under 40 lines."},
            {"id": "t_2", "role": "assistant", "content": "Wrote 80 lines and dropped the limit."},
        ],
        "mechanics": {
            "dropped_constraints": ["constraint_length"],
            "retry_count": 1,
            "thread_turn_count": 2,
            "compaction_count": 0,
            "approx_context_tokens": 800,
            "constraint_age_turns": 1,
        },
    }
    if steps is not None:
        body["tool_steps"] = steps
    body.update(extra)
    return body


def _turns(count):
    return [
        {
            "id": f"t_{index:02d}",
            "role": "user" if index % 2 else "assistant",
            "content": f"turn {index} body",
        }
        for index in range(1, count + 1)
    ]


def _steps(count):
    return [
        {"step": index, "kind": "file_read", "status": "ok"}
        for index in range(1, count + 1)
    ]


def _build(trace, policy, **extra):
    options = {
        "approve": True,
        "clip_id": "cl_testclip01",
        "entry_id": "le_testentry01",
        "destination": "example-provider/clips",
    }
    options.update(extra)
    return clip_builder.build(trace, policy, **options)


def test_clean_trace_builds_clip_receipt_and_hash_chain(tmp_path):
    result = _build(_trace(), _policy())
    assert result["ok"] is True
    assert result["receipt_kind"] == "export"
    envelope = result["envelope"]
    _validator("schemas/clip-envelope.json").validate(envelope)
    _validator("schemas/ledger-entry.json").validate(result["receipt"])
    assert envelope["scope_tier"] == "clip-shareable"
    assert envelope["window"]["turns_included"] == 2
    assert envelope["window"]["turn_ids"] == ["t_1", "t_2"]
    assert envelope["payload"]["turns"][0]["content"] == "Keep the report under 40 lines."
    assert envelope["payload"]["turns"][1]["content"] == "Wrote 80 lines and dropped the limit."
    assert envelope["payload_sha256"] == redactor.payload_sha256(envelope["payload"])
    assert envelope["taint_check"]["status"] == "passed"
    assert envelope["taint_check"]["private_refs_in_payload"] == 0
    assert envelope["mechanics"]["thread_turn_count"] == 2
    assert envelope["mechanics"]["constraint_age_turns"] == 1
    assert envelope["mechanics"]["model_id"] == "example-model"
    assert result["exported_bytes"].endswith("\n")
    assert hashlib.sha256(result["exported_bytes"].encode()).hexdigest() == result["envelope_sha256"]
    assert result["receipt"]["exported_bytes"] == result["exported_bytes"]
    assert result["receipt"]["approved_by_user"] is True
    assert result["receipt"]["envelope_sha256"] == result["envelope_sha256"]
    assert result["receipt"]["prev_entry_sha256"] is None

    ledger = tmp_path / "ledger.jsonl"
    original = (ROOT / "examples" / "ledger.jsonl").read_bytes()
    ledger.write_bytes(original)
    written = clip_builder.append_ledger(ledger, result["receipt"])
    _validator("schemas/ledger-entry.json").validate(written)
    count, problems = verify_ledger.verify(ledger)
    assert problems == []
    assert count == 4
    lines = ledger.read_bytes().split(b"\n")
    if lines[-1] == b"":
        lines.pop()
    assert written["prev_entry_sha256"] == hashlib.sha256(lines[-2]).hexdigest()
    assert json.loads(lines[-1])["entry_id"] == "le_testentry01"
    proc = subprocess.run(
        [sys.executable, str(ROOT / "reference" / "verify_ledger.py"), str(ledger)],
        check=False, capture_output=True, text=True,
    )
    assert proc.returncode == 0, proc.stdout + proc.stderr
    assert "4 entries OK" in proc.stdout
    assert (ROOT / "examples" / "ledger.jsonl").read_bytes() == original

    fresh = tmp_path / "fresh.jsonl"
    first = clip_builder.append_ledger(fresh, result["receipt"])
    assert first["prev_entry_sha256"] is None
    second_trace = _trace()
    second = _build(second_trace, _policy(), clip_id="cl_testclip02", entry_id="le_testentry02")
    chained = clip_builder.append_ledger(fresh, second["receipt"])
    assert chained["prev_entry_sha256"] == hashlib.sha256(fresh.read_bytes().splitlines()[0]).hexdigest()
    count, problems = verify_ledger.verify(fresh)
    assert problems == []
    assert count == 2


def test_preview_receipt_is_not_appended(tmp_path):
    result = clip_builder.build(_trace(), _policy(), approve=False, clip_id="cl_preview01")
    assert result["ok"] is True
    assert result["receipt_kind"] == "preview"
    assert result["receipt"]["approved_by_user"] is False
    assert result["envelope_sha256"] == hashlib.sha256(result["exported_bytes"].encode()).hexdigest()
    with pytest.raises(clip_builder.BuildError):
        clip_builder.append_ledger(tmp_path / "ledger.jsonl", result["receipt"])
    assert not (tmp_path / "ledger.jsonl").exists()


def test_block_payload_policy_records_a_blocked_entry(tmp_path):
    policy = _policy(
        action="block-payload",
        overrides=[_override("file", "notes.md", "private")],
    )
    trace = _trace(
        turns=[
            {"id": "t_1", "role": "user", "content": f"Quote notes.md, the {SECRET}."},
            {"id": "t_2", "role": "assistant", "content": f"The {SECRET} is not ready."},
        ],
        references=[{
            "kind": "file",
            "id": "notes.md",
            "markers": [SECRET],
        }],
    )
    result = _build(trace, policy)
    assert result["ok"] is False
    assert result["envelope"] is None
    assert result["blocked_by_invariant"] == "taint-propagation"
    assert result["receipt_kind"] == "blocked"
    receipt = result["receipt"]
    _validator("schemas/ledger-entry.json").validate(receipt)
    assert receipt["entry_type"] == "blocked"
    assert receipt["approved_by_user"] is False
    assert receipt["exported_bytes"] is None
    assert receipt["blocked_by_invariant"] == "taint-propagation"
    assert receipt["scope_tier"] == "private"

    ledger = tmp_path / "ledger.jsonl"
    written = clip_builder.append_ledger(ledger, receipt)
    count, problems = verify_ledger.verify(ledger)
    assert problems == []
    assert count == 1
    rendered = ledger.read_text(encoding="utf-8")
    assert SECRET not in rendered
    assert "notes.md" not in rendered
    assert written["prev_entry_sha256"] is None


def test_private_reference_is_redacted_when_policy_allows_it():
    policy = _policy(overrides=[_override("file", "notes.md", "private")])
    trace = _trace(
        turns=[
            {"id": "t_1", "role": "user", "content": f"See notes.md before editing the {SECRET}."},
            {"id": "t_2", "role": "assistant", "content": "Edited the public report only."},
        ],
        references=[{
            "kind": "file",
            "id": "notes.md",
            "markers": [SECRET],
        }],
    )
    result = _build(trace, policy)
    assert result["ok"] is True, result["problems"]
    envelope = result["envelope"]
    _validator("schemas/clip-envelope.json").validate(envelope)
    rendered = result["exported_bytes"]
    assert SECRET not in rendered
    assert "notes.md" not in rendered
    assert "[REDACTED]" in envelope["payload"]["turns"][0]["content"]
    assert envelope["scope_tier"] == "clip-shareable"
    assert envelope["taint_check"]["private_refs_seen"] == 1
    assert envelope["taint_check"]["private_refs_redacted"] == 1
    assert envelope["taint_check"]["private_refs_in_payload"] == 0
    assert envelope["payload_sha256"] == redactor.payload_sha256(envelope["payload"])


def test_private_taint_downgrades_to_mechanics_only():
    policy = _policy(
        action="block-payload",
        overrides=[_override("file", "notes.md", "private")],
    )
    telemetry = {
        "thread_turn_count": 40,
        "compaction_count": 2,
        "approx_context_tokens": 90000,
        "constraint_age_turns": 30,
    }
    trace = _trace(
        turns=[
            {"id": "t_1", "role": "user", "content": f"Quote notes.md, the {SECRET}."},
            {"id": "t_2", "role": "assistant", "content": f"The {SECRET} is not ready."},
        ],
        references=[{"kind": "file", "id": "notes.md", "markers": [SECRET]}],
        mechanics={
            "dropped_constraints": ["constraint_length"],
            "retry_count": 2,
            "model_id": "example-model",
            "client_version": "0.1.0",
            **telemetry,
        },
    )
    result = _build(trace, policy, on_taint="mechanics-only")
    assert result["ok"] is True, result["problems"]
    envelope = result["envelope"]
    _validator("schemas/clip-envelope.json").validate(envelope)
    assert envelope["scope_tier"] == "mechanics-only"
    assert envelope["payload"] == "[REDACTED_AT_BOUNDARY]"
    assert envelope["payload_sha256"] is None
    assert envelope["provenance"] is None
    for key, value in telemetry.items():
        assert envelope["mechanics"][key] == value
    rendered = result["exported_bytes"]
    assert SECRET not in rendered
    assert "notes.md" not in rendered
    assert envelope["taint_check"]["private_refs_in_payload"] == 0


def test_on_taint_block_refuses_redaction():
    policy = _policy(overrides=[_override("file", "notes.md", "private")])
    trace = _trace(references=[{"kind": "file", "id": "notes.md", "markers": [SECRET]}])
    result = _build(trace, policy, on_taint="block")
    assert result["ok"] is False
    assert result["blocked_by_invariant"] == "taint-propagation"
    assert result["envelope"] is None


def test_over_limit_turns_are_trimmed_to_the_most_recent_six():
    turns = _turns(10)
    trace = _trace(
        turns=turns,
        mechanics={
            "dropped_constraints": ["constraint_length"],
            "retry_count": 0,
            "thread_turn_count": 10,
            "compaction_count": 1,
            "approx_context_tokens": 4000,
            "constraint_age_turns": 9,
        },
    )
    result = _build(trace, _policy())
    assert result["ok"] is True, result["problems"]
    envelope = result["envelope"]
    _validator("schemas/clip-envelope.json").validate(envelope)
    assert envelope["window"]["turns_included"] == 6
    assert envelope["window"]["turn_ids"] == [f"t_{index:02d}" for index in range(5, 11)]
    assert envelope["window"]["out_of_window_dropped"] == 4
    assert [turn["content"] for turn in envelope["payload"]["turns"]] == [
        f"turn {index} body" for index in range(5, 11)
    ]
    assert "turn 1 body" not in result["exported_bytes"]
    assert envelope["payload"]["turns"][0]["index"] == 1
    assert envelope["payload"]["turns"][-1]["index"] == 6
    assert result["dropped"]["turns"] == 4


def test_strict_window_aborts_instead_of_trimming():
    result = _build(_trace(turns=_turns(7)), _policy(), strict_window=True)
    assert result["ok"] is False
    assert result["blocked_by_invariant"] == "bounded-window"
    assert result["envelope"] is None
    assert any("6" in problem for problem in result["problems"])
    _validator("schemas/ledger-entry.json").validate(result["receipt"])


def test_over_limit_tool_steps_are_trimmed_and_out_of_window_refs_drop():
    steps = _steps(30)
    steps[0]["subject"] = {"kind": "file", "id": "secret.md"}
    steps[0]["markers"] = ["TOP SECRET PHRASE"]
    steps[0]["error_class"] = "early_read"
    steps[-1]["kind"] = "edit"
    steps[-1]["status"] = "error"
    steps[-1]["error_class"] = "late_step"
    trace = _trace(
        turns=[],
        steps=steps,
        run={
            "kind": "background_run",
            "routine": {"kind": "routine", "id": "weekly-digest"},
            "model_id": "example-model",
            "client_version": "0.1.0",
        },
        flag={
            "trigger": "user_bug_report",
            "failure_tag": "tool_error",
            "summary": "Background run stopped on the last edit.",
        },
        mechanics={
            "retry_count": 0,
            "thread_turn_count": 0,
            "compaction_count": 0,
            "approx_context_tokens": 2000,
            "constraint_age_turns": 0,
        },
    )
    policy = _policy(subject={"kind": "routine", "id": "weekly-digest"})
    result = _build(trace, policy)
    assert result["ok"] is True, result["problems"]
    envelope = result["envelope"]
    _validator("schemas/clip-envelope.json").validate(envelope)
    assert envelope["window"]["run_kind"] == "background_run"
    assert envelope["window"]["turns_included"] == 0
    assert envelope["window"]["turn_ids"] == []
    assert envelope["window"]["tool_steps_included"] == 24
    assert envelope["window"]["out_of_window_dropped"] == 6
    assert envelope["payload"]["turns"] == []
    sequence = envelope["mechanics"]["tool_sequence"]
    assert len(sequence) == 24
    assert sequence[0]["step"] == 1
    assert sequence[-1]["step"] == 24
    assert sequence[-1]["error_class"] == "late_step"
    assert sequence[-1]["kind"] == "edit"
    rendered = result["exported_bytes"]
    assert "early_read" not in rendered
    assert "TOP SECRET PHRASE" not in rendered
    assert "secret.md" not in rendered
    assert envelope["taint_check"]["private_refs_seen"] == 0
    assert envelope["taint_check"]["private_refs_in_payload"] == 0
    assert envelope["payload_sha256"] == redactor.payload_sha256(envelope["payload"])


def test_strict_tool_step_cap_aborts():
    trace = _trace(
        turns=[],
        steps=_steps(25),
        run={
            "kind": "routine_wake",
            "routine": {"id": "weekly-digest"},
            "model_id": "example-model",
        },
        mechanics={"thread_turn_count": 0, "retry_count": 0},
    )
    policy = _policy(subject={"kind": "routine", "id": "weekly-digest"})
    result = _build(trace, policy, strict_window=True)
    assert result["blocked_by_invariant"] == "bounded-window"
    assert result["envelope"] is None
    assert any("24" in problem for problem in result["problems"])


def test_interactive_window_rejects_zero_turns():
    trace = _trace(turns=[])
    result = _build(trace, _policy())
    assert result["ok"] is False
    assert result["blocked_by_invariant"] == "bounded-window"
    assert result["envelope"] is None


def test_reference_on_a_dropped_turn_does_not_taint_the_window():
    turns = _turns(8)
    trace = _trace(
        turns=turns,
        mechanics={"thread_turn_count": 8, "retry_count": 0},
        references=[{
            "kind": "file",
            "id": "secret.md",
            "turn_id": "t_01",
            "markers": ["TOP SECRET PHRASE"],
        }],
    )
    result = _build(trace, _policy(overrides=[_override("file", "secret.md", "private")]))
    assert result["ok"] is True, result["problems"]
    envelope = result["envelope"]
    assert envelope["window"]["turns_included"] == 6
    assert envelope["window"]["turn_ids"][0] == "t_03"
    assert envelope["taint_check"]["private_refs_seen"] == 0
    assert "TOP SECRET PHRASE" not in result["exported_bytes"]
    assert "secret.md" not in result["exported_bytes"]


def test_example_policy_redacts_connector_and_browser_with_typed_stubs():
    policy = _load("examples/scope-policy.json")
    trace = _trace(
        run={
            "kind": "interactive",
            "thread": {"kind": "thread", "id": "thread-clipledger-readme"},
            "model_id": "example-model",
            "client_version": "0.1.0",
        },
        turns=[
            {"id": "t_1", "role": "user", "content": "Flag the wake. It read the connector, then the open tab."},
            {
                "id": "t_2",
                "role": "assistant",
                "content": f"Connector said {CONNECTOR_BODY}. Tab showed {BROWSER_BODY}.",
            },
        ],
        references=[
            {
                "kind": "connector-output",
                "id": "slack",
                "connector": "slack",
                "markers": [CONNECTOR_BODY],
            },
            {
                "kind": "browser-state",
                "id": "active-tab",
                "markers": [BROWSER_BODY],
            },
        ],
    )
    result = _build(trace, policy)
    assert result["ok"] is True, result["problems"]
    envelope = result["envelope"]
    _validator("schemas/clip-envelope.json").validate(envelope)
    assert envelope["scope_tier"] == "clip-shareable"
    rendered = result["exported_bytes"]
    assert CONNECTOR_BODY not in rendered
    assert BROWSER_BODY not in rendered
    assert "[REDACTED_CONNECTOR: slack]" in envelope["payload"]["turns"][1]["content"]
    assert "[REDACTED_BROWSER_STATE]" in envelope["payload"]["turns"][1]["content"]
    assert envelope["taint_check"]["private_refs_seen"] == 2
    assert envelope["taint_check"]["private_refs_redacted"] == 2
    assert envelope["taint_check"]["private_refs_in_payload"] == 0


def test_sample_trace_against_example_policy_is_clip_shareable():
    result = _build(_load("examples/raw-trace.json"), _load("examples/scope-policy.json"))
    assert result["ok"] is True, result["problems"]
    envelope = result["envelope"]
    _validator("schemas/clip-envelope.json").validate(envelope)
    assert envelope["scope_tier"] == "clip-shareable"
    assert envelope["window"]["turns_included"] == 4
    assert envelope["window"]["turn_ids"] == ["t_201", "t_202", "t_203", "t_204"]
    assert envelope["window"]["tool_steps_included"] == 2
    assert envelope["window"]["out_of_window_dropped"] == 0
    assert envelope["window"]["failure_tag"] == "context_drift"
    assert envelope["mechanics"]["tool_sequence"][1]["error_class"] == "constraint_dropped"
    assert envelope["mechanics"]["approx_context_tokens"] == 1800
    assert envelope["mechanics"]["constraint_age_turns"] == 3
    assert envelope["taint_check"]["private_refs_seen"] == 0
    assert envelope["taint_check"]["refs_examined"] == 1
    assert envelope["payload"]["turns"][3]["content"].startswith("Rewrote the section")
    assert envelope["payload_sha256"] == redactor.payload_sha256(envelope["payload"])


def test_migration_tier_change_is_refused():
    trace = _trace(tier_changes=[{
        "kind": "thread",
        "id": "thread-1",
        "from_tier": "private",
        "to_tier": "clip-shareable",
        "set_by": "migration",
    }])
    result = _build(trace, _policy())
    assert result["ok"] is False
    assert result["blocked_by_invariant"] == "no-silent-flips"
    assert result["envelope"] is None


def test_cli_appends_a_verifiable_ledger_entry(tmp_path):
    ledger = tmp_path / "ledger.jsonl"
    original = (ROOT / "examples" / "ledger.jsonl").read_bytes()
    ledger.write_bytes(original)
    clip_path = tmp_path / "clip.json"
    receipt_path = tmp_path / "receipt.json"
    proc = subprocess.run(
        [
            sys.executable,
            str(ROOT / "reference" / "clip_builder.py"),
            "--trace", str(ROOT / "examples" / "raw-trace.json"),
            "--policy", str(ROOT / "examples" / "scope-policy.json"),
            "--out-clip", str(clip_path),
            "--out-receipt", str(receipt_path),
            "--append-ledger", str(ledger),
            "--approve",
            "--clip-id", "cl_rawtrace01",
            "--entry-id", "le_rawtrace01",
            "--destination", "example-provider/clips",
        ],
        check=False, capture_output=True, text=True,
    )
    assert proc.returncode == 0, proc.stderr + proc.stdout
    assert "envelope_sha256:" in proc.stdout
    assert "nothing transmitted" in proc.stdout
    assert (ROOT / "examples" / "ledger.jsonl").read_bytes() == original
    envelope = json.loads(clip_path.read_text(encoding="utf-8"))
    _validator("schemas/clip-envelope.json").validate(envelope)
    file_hash = hashlib.sha256(clip_path.read_bytes()).hexdigest()
    assert file_hash in proc.stdout
    assert envelope["clip_id"] == "cl_rawtrace01"
    receipt = json.loads(receipt_path.read_text(encoding="utf-8"))
    _validator("schemas/ledger-entry.json").validate(receipt)
    assert receipt["entry_type"] == "export"
    assert receipt["approved_by_user"] is True
    assert receipt["exported_bytes"] == clip_path.read_text(encoding="utf-8")
    count, problems = verify_ledger.verify(ledger)
    assert problems == []
    assert count == 4
    proc = subprocess.run(
        [sys.executable, str(ROOT / "reference" / "verify_ledger.py"), str(ledger)],
        check=False, capture_output=True, text=True,
    )
    assert proc.returncode == 0, proc.stdout + proc.stderr
    assert "4 entries OK" in proc.stdout


def test_cli_blocked_trace_exits_nonzero_and_appends_the_refusal(tmp_path):
    trace = _trace(references=[{"kind": "file", "id": "notes.md", "markers": [SECRET]}])
    policy = _policy(action="block-payload", overrides=[_override("file", "notes.md", "private")])
    trace_path = tmp_path / "trace.json"
    policy_path = tmp_path / "policy.json"
    trace_path.write_text(json.dumps(trace), encoding="utf-8")
    policy_path.write_text(json.dumps(policy), encoding="utf-8")
    ledger = tmp_path / "ledger.jsonl"
    clip_path = tmp_path / "clip.json"
    receipt_path = tmp_path / "receipt.json"
    proc = subprocess.run(
        [
            sys.executable,
            str(ROOT / "reference" / "clip_builder.py"),
            "--trace", str(trace_path),
            "--policy", str(policy_path),
            "--out-clip", str(clip_path),
            "--out-receipt", str(receipt_path),
            "--append-ledger", str(ledger),
            "--clip-id", "cl_blocked01",
            "--entry-id", "le_blocked01",
        ],
        check=False, capture_output=True, text=True,
    )
    assert proc.returncode == 1, proc.stdout + proc.stderr
    assert "blocked_by_invariant: taint-propagation" in proc.stdout
    assert not clip_path.exists()
    receipt = json.loads(receipt_path.read_text(encoding="utf-8"))
    _validator("schemas/ledger-entry.json").validate(receipt)
    assert receipt["entry_type"] == "blocked"
    assert SECRET not in ledger.read_text(encoding="utf-8")
    count, problems = verify_ledger.verify(ledger)
    assert problems == []
    assert count == 1
