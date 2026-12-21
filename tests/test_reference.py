"""Tests for ClipLedger schemas, the sample ledger, and the reference tools."""
import hashlib, json, subprocess, sys
from pathlib import Path

import jsonschema
import pytest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "reference"))

import clip_demo  # noqa: E402
import redactor  # noqa: E402
import taint_check  # noqa: E402
import verify_ledger  # noqa: E402

CLIPS = (
    "examples/mechanics-only.json",
    "examples/attributed-clip.json",
    "examples/drift-clip.json",
    "examples/handoff-clip.json",
    "examples/handoff-clean.json",
)
SCHEMAS = (
    "schemas/scope-policy.json",
    "schemas/clip-envelope.json",
    "schemas/ledger-entry.json",
)
FORMAT = jsonschema.Draft202012Validator.FORMAT_CHECKER


def _load(name):
    return json.loads((ROOT / name).read_text())


def _validator(schema):
    return jsonschema.Draft202012Validator(schema, format_checker=FORMAT)


def _policy(tier="clip-shareable", inherit=False, overrides=None, action="redact-then-reevaluate", subject=None, **extra):
    body = {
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
    body.update(extra)
    return body


def _override(kind, id_, tier, set_by="user", previous=None):
    body = {
        "subject": {"kind": kind, "id": id_},
        "tier": tier,
        "set_by": set_by,
        "set_at": "2026-12-21T12:00:00Z",
    }
    if previous is not None:
        body["previous_tier"] = previous
    return body


def _window(n, **extra):
    body = {
        "turns_included": n,
        "turn_ids": [f"t_{index}" for index in range(1, n + 1)],
        "trigger": "user_disengagement_flag",
    }
    body.update(extra)
    return body


def _candidate(**extra):
    body = {
        "policy": _policy(),
        "window": _window(2),
        "references": [{"kind": "thread", "id": "thread-1"}],
        "export_tier": "clip-shareable",
    }
    body.update(extra)
    return body


def _clip(**extra):
    body = {
        "clip_id": "cl_testclip01",
        "captured_at": "2026-12-21T16:05:00Z",
        "scope_tier": "clip-shareable",
        "window": {
            "turns_included": 2,
            "turn_ids": ["t_1", "t_2"],
            "includes_tool_trace": False,
            "trigger": "user_bug_report",
            "failure_tag": "context_drift",
            "out_of_window_dropped": 3,
        },
        "mechanics": {
            "dropped_constraints": ["constraint_1"],
            "tool_sequence": [{"step": 1, "kind": "file_read", "status": "ok"}],
            "retry_count": 0,
            "model_id": "example-model",
            "client_version": "0.1.0",
        },
        "summary": "A short failure clip",
        "turns": [
            {"index": 1, "role": "user", "content": "Please keep the report under 40 lines."},
            {"index": 2, "role": "assistant", "content": "Wrote 80 lines and dropped the limit."},
        ],
        "policy": _policy(),
        "references": [{"kind": "thread", "id": "thread-1"}],
    }
    body.update(extra)
    return body


def test_schemas_and_example_clips_validate():
    for name in SCHEMAS:
        schema = _load(name)
        jsonschema.Draft202012Validator.check_schema(schema)
    envelope = _validator(_load("schemas/clip-envelope.json"))
    for name in CLIPS:
        envelope.validate(_load(name))
        print(name, "OK")
    ledger = _validator(_load("schemas/ledger-entry.json"))
    for line in (ROOT / "examples" / "ledger.jsonl").read_text().splitlines():
        ledger.validate(json.loads(line))
    scope = _validator(_load("schemas/scope-policy.json"))
    scope.validate(_policy())
    scope.validate(_load("examples/scope-policy.json"))


def _chain(entries):
    """JSONL bytes whose prev_entry_sha256 links form a valid chain."""
    prev = None
    raws = []
    for entry in entries:
        body = dict(entry)
        body["prev_entry_sha256"] = prev
        raw = json.dumps(body, separators=(",", ":"), ensure_ascii=False).encode()
        raws.append(raw)
        prev = hashlib.sha256(raw).hexdigest()
    return b"\n".join(raws) + b"\n"


def _export(entry_id, clip_id, *, recorded_at="2026-12-21T16:06:10Z"):
    exported = f"envelope-{entry_id}"
    return {
        "spec": "clipledger/0.1",
        "entry_id": entry_id,
        "entry_type": "export",
        "clip_id": clip_id,
        "recorded_at": recorded_at,
        "destination": "example-provider/clips",
        "scope_tier": "mechanics-only",
        "envelope_sha256": hashlib.sha256(exported.encode()).hexdigest(),
        "payload_sha256": None,
        "exported_bytes": exported,
        "approved_by_user": True,
        "blocked_by_invariant": None,
        "revoked": False,
        "revoked_at": None,
    }


def _blocked(entry_id, clip_id):
    return {
        "spec": "clipledger/0.1",
        "entry_id": entry_id,
        "entry_type": "blocked",
        "clip_id": clip_id,
        "recorded_at": "2026-12-21T16:31:00Z",
        "destination": None,
        "scope_tier": "private",
        "envelope_sha256": None,
        "payload_sha256": None,
        "exported_bytes": None,
        "approved_by_user": False,
        "blocked_by_invariant": "taint-propagation",
        "revoked": False,
        "revoked_at": None,
    }


def _revocation(entry_id, target_id, clip_id, *, reason="Withdraw this clip from training", recorded_at="2026-12-21T17:00:00Z"):
    return {
        "spec": "clipledger/0.1",
        "entry_id": entry_id,
        "entry_type": "revocation",
        "clip_id": clip_id,
        "recorded_at": recorded_at,
        "destination": "example-provider/clips",
        "scope_tier": "mechanics-only",
        "envelope_sha256": None,
        "payload_sha256": None,
        "exported_bytes": None,
        "approved_by_user": True,
        "blocked_by_invariant": None,
        "revoked": True,
        "revoked_at": recorded_at,
        "revocation_reason": reason,
        "revokes_entry_id": target_id,
    }


def _write_chain(path, entries):
    path.write_bytes(_chain(entries))


def test_verify_ledger_accepts_example():
    result = verify_ledger.verify(ROOT / "examples" / "ledger.jsonl")
    count, problems = result
    assert problems == []
    assert count == 3
    assert result.active == ()
    assert result.revoked == ("le_0001",)
    assert result.blocked == ("le_0002",)
    lines = (ROOT / "examples" / "ledger.jsonl").read_bytes().splitlines()
    export, blocked, tombstone = [json.loads(line) for line in lines]
    assert export["entry_type"] == "export"
    assert export["revoked"] is False
    assert export["revoked_at"] is None
    assert blocked["entry_type"] == "blocked"
    assert tombstone["entry_type"] == "revocation"
    assert tombstone["revokes_entry_id"] == export["entry_id"]
    assert tombstone["clip_id"] == export["clip_id"]
    assert tombstone["revocation_reason"] == "Changed my mind"
    assert tombstone["revoked"] is True
    assert tombstone["revoked_at"] == "2026-12-21T17:00:00Z"
    assert tombstone["recorded_at"] == "2026-12-21T17:00:00Z"
    assert tombstone["exported_bytes"] is None
    assert blocked["prev_entry_sha256"] == hashlib.sha256(lines[0]).hexdigest()
    assert tombstone["prev_entry_sha256"] == hashlib.sha256(lines[1]).hexdigest()


def test_verify_ledger_cli():
    proc = subprocess.run(
        [sys.executable, str(ROOT / "reference" / "verify_ledger.py"), str(ROOT / "examples" / "ledger.jsonl")],
        check=False, capture_output=True, text=True,
    )
    assert proc.returncode == 0
    assert "3 entries OK" in proc.stdout
    assert "receipts: 0 active, 1 revoked, 1 blocked" in proc.stdout


def test_verify_ledger_summary_lists_entry_ids():
    proc = subprocess.run(
        [
            sys.executable,
            str(ROOT / "reference" / "verify_ledger.py"),
            "--summary",
            str(ROOT / "examples" / "ledger.jsonl"),
        ],
        check=False, capture_output=True, text=True,
    )
    assert proc.returncode == 0, proc.stderr
    assert "active: (none)" in proc.stdout
    assert "revoked: le_0001" in proc.stdout
    assert "blocked: le_0002" in proc.stdout


def test_revocation_schema_requires_target_reason_and_timestamp():
    ledger = _validator(_load("schemas/ledger-entry.json"))
    lines = (ROOT / "examples" / "ledger.jsonl").read_text().splitlines()
    tombstone = json.loads(lines[2])
    ledger.validate(tombstone)
    export = json.loads(lines[0])
    ledger.validate(export)

    missing_reason = dict(tombstone)
    missing_reason.pop("revocation_reason")
    with pytest.raises(jsonschema.ValidationError):
        ledger.validate(missing_reason)

    empty_reason = dict(tombstone)
    empty_reason["revocation_reason"] = ""
    with pytest.raises(jsonschema.ValidationError):
        ledger.validate(empty_reason)

    missing_target = dict(tombstone)
    missing_target.pop("revokes_entry_id")
    with pytest.raises(jsonschema.ValidationError):
        ledger.validate(missing_target)

    flipped = dict(export)
    flipped["revoked"] = True
    flipped["revoked_at"] = "2026-12-21T17:00:00Z"
    with pytest.raises(jsonschema.ValidationError):
        ledger.validate(flipped)


def test_valid_revocation_keeps_the_chain_and_the_other_receipt_active(tmp_path):
    path = tmp_path / "ledger.jsonl"
    _write_chain(path, [
        _export("le_exp1", "cl_clip01"),
        _export("le_exp2", "cl_clip02", recorded_at="2026-12-21T16:10:00Z"),
        _revocation("le_rev1", "le_exp1", "cl_clip01"),
    ])
    lines = path.read_bytes().splitlines()
    parsed = [json.loads(line) for line in lines]
    assert parsed[0]["revoked"] is False
    assert parsed[0]["entry_type"] == "export"
    assert parsed[1]["prev_entry_sha256"] == hashlib.sha256(lines[0]).hexdigest()
    assert parsed[2]["prev_entry_sha256"] == hashlib.sha256(lines[1]).hexdigest()
    assert parsed[2]["revokes_entry_id"] == "le_exp1"
    assert parsed[2]["clip_id"] == "cl_clip01"
    result = verify_ledger.verify(path)
    count, problems = result
    assert problems == []
    assert count == 3
    assert result.active == ("le_exp2",)
    assert result.revoked == ("le_exp1",)
    assert result.blocked == ()


def test_revocation_of_one_receipt_leaves_another_of_the_same_clip_active(tmp_path):
    path = tmp_path / "ledger.jsonl"
    _write_chain(path, [
        _export("le_exp1", "cl_sameclip"),
        _export("le_exp2", "cl_sameclip", recorded_at="2026-12-21T16:10:00Z"),
        _revocation("le_rev1", "le_exp1", "cl_sameclip"),
    ])
    result = verify_ledger.verify(path)
    assert result.problems == []
    assert result.active == ("le_exp2",)
    assert result.revoked == ("le_exp1",)


def test_ledger_without_a_tombstone_keeps_every_export_active(tmp_path):
    path = tmp_path / "ledger.jsonl"
    _write_chain(path, [
        _export("le_exp1", "cl_clip01"),
        _blocked("le_block1", "cl_clip02"),
    ])
    result = verify_ledger.verify(path)
    assert result.problems == []
    assert result.active == ("le_exp1",)
    assert result.revoked == ()
    assert result.blocked == ("le_block1",)


def test_revocation_rejects_an_unknown_target(tmp_path):
    path = tmp_path / "ledger.jsonl"
    _write_chain(path, [
        _export("le_exp1", "cl_clip01"),
        _revocation("le_rev1", "le_missing", "cl_clip01"),
    ])
    result = verify_ledger.verify(path)
    assert any("unknown export le_missing" in problem for problem in result.problems)
    assert result.active == ("le_exp1",)
    assert result.revoked == ()


def test_revocation_rejects_a_later_target(tmp_path):
    path = tmp_path / "ledger.jsonl"
    _write_chain(path, [
        _revocation("le_rev1", "le_exp1", "cl_clip01"),
        _export("le_exp1", "cl_clip01", recorded_at="2026-12-21T18:00:00Z"),
    ])
    result = verify_ledger.verify(path)
    assert any("later export le_exp1" in problem for problem in result.problems)
    assert result.active == ("le_exp1",)
    assert result.revoked == ()


def test_revocation_rejects_a_blocked_target(tmp_path):
    path = tmp_path / "ledger.jsonl"
    _write_chain(path, [
        _blocked("le_block1", "cl_clip01"),
        _revocation("le_rev1", "le_block1", "cl_clip01"),
    ])
    result = verify_ledger.verify(path)
    assert any("revokes le_block1, which is not an export" in problem for problem in result.problems)
    assert result.revoked == ()
    assert result.blocked == ("le_block1",)
    assert result.active == ()


def test_revocation_rejects_a_double_revocation(tmp_path):
    path = tmp_path / "ledger.jsonl"
    _write_chain(path, [
        _export("le_exp1", "cl_clip01"),
        _revocation("le_rev1", "le_exp1", "cl_clip01"),
        _revocation("le_rev2", "le_exp1", "cl_clip01", recorded_at="2026-12-21T18:00:00Z"),
    ])
    result = verify_ledger.verify(path)
    assert any("double revocation of le_exp1" in problem for problem in result.problems)
    assert result.active == ()
    assert result.revoked == ("le_exp1",)


def test_revocation_rejects_a_clip_id_that_does_not_match_the_receipt(tmp_path):
    path = tmp_path / "ledger.jsonl"
    _write_chain(path, [
        _export("le_exp1", "cl_clip01"),
        _revocation("le_rev1", "le_exp1", "cl_other1"),
    ])
    result = verify_ledger.verify(path)
    assert any("clip_id does not match revoked export le_exp1" in problem for problem in result.problems)
    assert result.active == ("le_exp1",)
    assert result.revoked == ()


def test_editing_a_revocation_tombstone_breaks_the_hash_chain(tmp_path):
    raws = _chain([
        _export("le_exp1", "cl_clip01"),
        _revocation("le_rev1", "le_exp1", "cl_clip01"),
        _export("le_exp2", "cl_clip02", recorded_at="2026-12-21T18:00:00Z"),
    ]).splitlines()
    tampered = raws[1].replace(
        b"Withdraw this clip from training",
        b"Withdraw this clip from fine-tune",
    )
    assert tampered != raws[1]
    path = tmp_path / "ledger.jsonl"
    path.write_bytes(b"\n".join([raws[0], tampered, raws[2]]) + b"\n")
    result = verify_ledger.verify(path)
    assert any("line 3: hash chain broken" in problem for problem in result.problems)


def test_verify_ledger_fails_when_line_is_tampered(tmp_path):
    lines = (ROOT / "examples" / "ledger.jsonl").read_text().splitlines()
    entries = [json.loads(line) for line in lines]
    entries[0]["exported_bytes"] = entries[0]["exported_bytes"].replace(
        "clip-shareable", "clip-shareable ", 1)
    prev = None
    raws = []
    for entry in entries:
        entry["prev_entry_sha256"] = prev
        raw = json.dumps(entry, separators=(",", ":"), ensure_ascii=False).encode()
        raws.append(raw)
        prev = hashlib.sha256(raw).hexdigest()
    path = tmp_path / "ledger.jsonl"
    path.write_bytes(b"\n".join(raws) + b"\n")
    _count, problems = verify_ledger.verify(path)
    assert any("envelope_sha256" in problem for problem in problems)


def test_verify_ledger_fails_when_line_is_removed(tmp_path):
    lines = (ROOT / "examples" / "ledger.jsonl").read_bytes().splitlines()
    assert len(lines) == 3
    path = tmp_path / "ledger.jsonl"
    path.write_bytes(b"\n".join([lines[0], lines[2]]) + b"\n")
    _count, problems = verify_ledger.verify(path)
    assert any("hash chain" in problem for problem in problems)


@pytest.mark.parametrize("kind", [
    "file", "memory", "tool-output", "connector-output", "browser-state", "routine",
])
def test_taint_blocks_private_reference(kind):
    result = taint_check.evaluate(_candidate(references=[
        {"kind": "thread", "id": "thread-1"},
        {"kind": kind, "id": "secret-subject", "tier": "private"},
    ]))
    assert result["passed"] is False
    assert result["blocked_by_invariant"] == "taint-propagation"
    assert result["taint_check"] is None


@pytest.mark.parametrize("kind", [
    "file", "memory", "tool-output", "connector-output", "browser-state", "routine",
])
def test_taint_fails_closed_on_untagged_subject(kind):
    result = taint_check.evaluate(_candidate(references=[
        {"kind": "thread", "id": "thread-1"},
        {"kind": kind, "id": "untagged-subject"},
    ]))
    assert result["blocked_by_invariant"] == "default-private"
    assert result["taint_check"] is None


def test_taint_rejects_window_over_six_turns():
    result = taint_check.evaluate(_candidate(window=_window(7)))
    assert result["blocked_by_invariant"] == "bounded-window"
    assert result["taint_check"] is None


def test_taint_accepts_six_turn_window_and_schema():
    result = taint_check.evaluate(_candidate(window=_window(6)))
    assert result["passed"] is True
    taint = result["taint_check"]
    assert taint["status"] == "passed"
    assert taint["private_refs_in_payload"] == 0
    assert taint["unresolved_refs"] == 0
    assert taint["effective_tier"] == "clip-shareable"
    assert taint["refs_examined"] == 1
    jsonschema.Draft202012Validator(
        _load("schemas/clip-envelope.json")["properties"]["taint_check"]
    ).validate(taint)


def test_taint_rejects_migration_override():
    result = taint_check.evaluate(_candidate(policy=_policy(overrides=[
        _override("file", "secret.md", "clip-shareable", set_by="migration", previous="private"),
    ])))
    assert result["blocked_by_invariant"] == "no-silent-flips"
    assert result["taint_check"] is None
    assert any("disallowed override" in problem for problem in result["problems"])


def test_taint_rejects_reauth_tier_raise():
    result = taint_check.evaluate(_candidate(tier_changes=[{
        "kind": "thread",
        "id": "thread-1",
        "from_tier": "private",
        "to_tier": "clip-shareable",
        "set_by": "re-auth",
    }]))
    assert result["blocked_by_invariant"] == "no-silent-flips"


def test_taint_rejects_claimed_tier_upgrade():
    result = taint_check.evaluate(_candidate(
        policy=_policy(overrides=[_override("file", "secret.md", "private")]),
        references=[
            {"kind": "thread", "id": "thread-1"},
            {"kind": "file", "id": "secret.md", "tier": "clip-shareable"},
        ],
    ))
    assert result["blocked_by_invariant"] == "no-silent-flips"


def test_taint_rejects_export_tier_upgrade():
    result = taint_check.evaluate(_candidate(export_tier="attributed-open"))
    assert result["blocked_by_invariant"] == "no-silent-flips"
    assert result["taint_check"] is None


def test_user_may_raise_a_tier_explicitly():
    result = taint_check.evaluate(_candidate(
        policy=_policy(overrides=[_override("file", "notes.md", "clip-shareable", previous="private")]),
        references=[
            {"kind": "thread", "id": "thread-1"},
            {"kind": "file", "id": "notes.md"},
        ],
    ))
    assert result["passed"] is True
    assert result["taint_check"]["effective_tier"] == "clip-shareable"
    assert result["taint_check"]["private_refs_in_payload"] == 0


def test_taint_allows_mechanics_only_when_payload_is_private():
    result = taint_check.evaluate(_candidate(
        references=[
            {"kind": "thread", "id": "thread-1"},
            {"kind": "file", "id": "proofs/unpublished-lemma.md", "tier": "private"},
        ],
        export_tier="mechanics-only",
    ))
    assert result["passed"] is True
    taint = result["taint_check"]
    assert taint["effective_tier"] == "mechanics-only"
    assert taint["private_refs_seen"] == 1
    assert taint["private_refs_redacted"] == 1
    assert taint["private_refs_in_payload"] == 0
    assert taint["unresolved_refs"] == 0


def test_redacting_a_private_ref_recomputes_taint():
    result = taint_check.evaluate(_candidate(
        references=[
            {"kind": "thread", "id": "thread-1"},
            {"kind": "file", "id": "proofs/unpublished-lemma.md", "tier": "private"},
        ],
        redacted_ids=["proofs/unpublished-lemma.md"],
    ))
    assert result["passed"] is True
    assert result["taint_check"]["private_refs_seen"] == 1
    assert result["taint_check"]["private_refs_redacted"] == 1
    assert result["taint_check"]["private_refs_in_payload"] == 0
    assert result["taint_check"]["effective_tier"] == "clip-shareable"


def test_block_payload_policy_ignores_redaction():
    result = taint_check.evaluate(_candidate(
        policy=_policy(action="block-payload"),
        references=[
            {"kind": "thread", "id": "thread-1"},
            {"kind": "memory", "id": "mem-secret", "tier": "private"},
        ],
        redacted_ids=["mem-secret"],
    ))
    assert result["blocked_by_invariant"] == "taint-propagation"


def test_inheritance_does_not_loosen_an_explicit_private_file():
    policy = _policy(
        inherit=True,
        subject={"kind": "directory", "id": "src"},
        overrides=[_override("file", "src/secret.md", "private")],
    )
    _validator(_load("schemas/scope-policy.json")).validate(policy)
    shared = taint_check.evaluate({
        "policy": policy,
        "window": _window(2),
        "references": [{"kind": "file", "id": "src/main.py"}],
        "export_tier": "clip-shareable",
    })
    assert shared["passed"] is True
    leaked = taint_check.evaluate({
        "policy": policy,
        "window": _window(2),
        "references": [{"kind": "file", "id": "src/secret.md"}],
        "export_tier": "clip-shareable",
    })
    assert leaked["blocked_by_invariant"] == "taint-propagation"
    outside = taint_check.evaluate({
        "policy": policy,
        "window": _window(2),
        "references": [{"kind": "file", "id": "other/notes.md"}],
        "export_tier": "clip-shareable",
    })
    assert outside["blocked_by_invariant"] == "default-private"


def test_bad_default_tier_fails_closed():
    result = taint_check.evaluate(_candidate(policy=_policy(default_tier="clip-shareable")))
    assert result["blocked_by_invariant"] == "default-private"


def test_redactor_mechanics_only_strips_payload_and_validates():
    secret = "proofs/unpublished-lemma.md"
    envelope = redactor.redact(_clip(
        scope_tier="mechanics-only",
        references=[
            {"kind": "thread", "id": "thread-1"},
            {"kind": "file", "id": secret, "tier": "private", "markers": ["unpublished lemma"]},
        ],
        turns=[
            {"index": 1, "role": "user", "content": f"Quote {secret} in the reply."},
            {"index": 2, "role": "assistant", "content": "The unpublished lemma says the proof is sealed."},
        ],
    ))
    _validator(_load("schemas/clip-envelope.json")).validate(envelope)
    assert envelope["scope_tier"] == "mechanics-only"
    assert envelope["payload"] == "[REDACTED_AT_BOUNDARY]"
    assert envelope["payload_sha256"] is None
    assert envelope["provenance"] is None
    assert envelope["taint_check"]["private_refs_in_payload"] == 0
    rendered = json.dumps(envelope)
    assert secret not in rendered
    assert "unpublished lemma" not in rendered
    assert envelope["payload_sha256"] != hashlib.sha256(b"[REDACTED_AT_BOUNDARY]").hexdigest()


def test_redactor_shareable_span_hash_matches_canonical_json():
    envelope = redactor.redact(_clip(
        turns=[
            {"index": 1, "role": "user", "content": "token SECRET value"},
            {"index": 2, "role": "assistant", "content": "Wrote 80 lines and dropped the limit."},
        ],
        redact_spans=[{"turn_index": 1, "start": 6, "end": 12}],
    ))
    _validator(_load("schemas/clip-envelope.json")).validate(envelope)
    assert envelope["payload"]["turns"][0]["content"] == "token [REDACTED] value"
    assert envelope["payload"]["redacted_spans"] == 1
    assert "SECRET" not in json.dumps(envelope)
    digest = hashlib.sha256(
        json.dumps(envelope["payload"], sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode()
    ).hexdigest()
    assert envelope["payload_sha256"] == digest
    assert envelope["provenance"] is None
    assert envelope["scope_tier"] == "clip-shareable"


def test_redactor_strips_a_private_ref_and_hashes_payload():
    secret = "proofs/unpublished-lemma.md"
    envelope = redactor.redact(_clip(
        references=[
            {"kind": "thread", "id": "thread-1"},
            {"kind": "file", "id": secret, "tier": "private", "redact": True},
        ],
        turns=[
            {"index": 1, "role": "user", "content": f"See {secret} before editing."},
            {"index": 2, "role": "assistant", "content": "Edited the public report only."},
        ],
    ))
    _validator(_load("schemas/clip-envelope.json")).validate(envelope)
    assert secret not in envelope["payload"]["turns"][0]["content"]
    assert "[REDACTED]" in envelope["payload"]["turns"][0]["content"]
    assert envelope["taint_check"]["private_refs_redacted"] == 1
    assert envelope["taint_check"]["private_refs_in_payload"] == 0
    assert envelope["payload_sha256"] == redactor.payload_sha256(envelope["payload"])


def test_redactor_strips_a_private_ref_from_the_summary():
    secret = "proofs/unpublished-lemma.md"
    envelope = redactor.redact(_clip(
        summary=f"Failure while reading {secret}",
        references=[
            {"kind": "thread", "id": "thread-1"},
            {"kind": "file", "id": secret, "tier": "private", "redact": True},
        ],
    ))
    assert secret not in json.dumps(envelope["payload"])
    assert envelope["payload"]["summary"] == "Failure while reading [REDACTED]"
    assert envelope["payload"]["redacted_spans"] == 1
    _validator(_load("schemas/clip-envelope.json")).validate(envelope)


def test_redactor_refuses_shareable_clip_that_still_contains_a_private_ref():
    with pytest.raises(redactor.Rejection) as caught:
        redactor.redact(_clip(references=[
            {"kind": "thread", "id": "thread-1"},
            {"kind": "tool-output", "id": "tool-secret", "tier": "private"},
        ]))
    assert caught.value.blocked_by_invariant == "taint-propagation"


def test_redactor_refuses_mechanics_that_contain_payload():
    leaked = _clip(scope_tier="mechanics-only")
    leaked["mechanics"] = dict(leaked["mechanics"])
    leaked["mechanics"]["model_id"] = leaked["turns"][0]["content"]
    with pytest.raises(redactor.Rejection) as caught:
        redactor.redact(leaked)
    assert caught.value.blocked_by_invariant == "client-side-redaction"


def test_redactor_reproduces_drift_clip_payload_hash():
    drift = _load("examples/drift-clip.json")
    envelope = redactor.redact({
        "clip_id": drift["clip_id"],
        "captured_at": drift["captured_at"],
        "scope_tier": "clip-shareable",
        "window": drift["window"],
        "mechanics": drift["mechanics"],
        "summary": drift["payload"]["summary"],
        "turns": drift["payload"]["turns"],
        "policy": _policy(),
        "references": [{"kind": "thread", "id": "thread-1"}],
    })
    _validator(_load("schemas/clip-envelope.json")).validate(envelope)
    assert envelope["payload"] == drift["payload"]
    assert envelope["payload_sha256"] == drift["payload_sha256"]
    assert envelope["payload_sha256"] == "cfe4a0e902b5b9af2f0bf20cb28f55ba55c13f62e9f8bc4c1ac3c7413c053a6b"


def test_redactor_attributed_open_envelope_is_schema_valid():
    provenance = {
        "author_id": "github:Wesleystone88",
        "license": "CC-BY-4.0-training-attribution",
        "signature": "ed25519:" + ("A" * 86),
        "public_key": "ed25519:" + ("B" * 43),
        "signed_at": "2026-12-21T16:06:00Z",
        "key_id": "ab" * 32,
    }
    envelope = redactor.redact(_clip(
        scope_tier="attributed-open",
        policy=_policy(tier="attributed-open"),
        provenance=provenance,
    ))
    _validator(_load("schemas/clip-envelope.json")).validate(envelope)
    assert envelope["scope_tier"] == "attributed-open"
    assert envelope["provenance"] == provenance
    assert envelope["payload_sha256"] == redactor.payload_sha256(envelope["payload"])


def test_redactor_requires_provenance_for_attributed_open():
    with pytest.raises(redactor.Rejection) as caught:
        redactor.redact(_clip(scope_tier="attributed-open", policy=_policy(tier="attributed-open")))
    assert caught.value.blocked_by_invariant == "client-side-redaction"


def test_redactor_cli_prints_a_valid_envelope(tmp_path):
    path = tmp_path / "candidate.json"
    path.write_text(json.dumps(_clip()))
    proc = subprocess.run(
        [sys.executable, str(ROOT / "reference" / "redactor.py"), str(path)],
        check=False, capture_output=True, text=True,
    )
    assert proc.returncode == 0, proc.stderr
    envelope = json.loads(proc.stdout)
    _validator(_load("schemas/clip-envelope.json")).validate(envelope)
    assert envelope["payload_sha256"] == redactor.payload_sha256(envelope["payload"])


def test_schema_accepts_context_telemetry_and_agentic_windows():
    validator = _validator(_load("schemas/clip-envelope.json"))
    doc = _load("examples/mechanics-only.json")
    doc["mechanics"] = dict(doc["mechanics"])
    doc["mechanics"].update({
        "thread_turn_count": 80,
        "compaction_count": 2,
        "approx_context_tokens": 1000,
        "constraint_age_turns": 15,
    })
    validator.validate(doc)
    doc["mechanics"]["approx_context_tokens"] = "about 1000"
    with pytest.raises(jsonschema.ValidationError):
        validator.validate(doc)

    doc = _load("examples/mechanics-only.json")
    doc["window"] = {
        "turns_included": 0,
        "trigger": "user_bug_report",
        "run_kind": "routine_wake",
        "tool_steps_included": 24,
    }
    validator.validate(doc)
    doc["window"]["run_kind"] = "background_run"
    validator.validate(doc)
    doc["window"]["tool_steps_included"] = 25
    with pytest.raises(jsonschema.ValidationError):
        validator.validate(doc)
    doc["window"]["tool_steps_included"] = 24
    doc["window"]["run_kind"] = "interactive"
    with pytest.raises(jsonschema.ValidationError):
        validator.validate(doc)
    doc["window"].pop("run_kind")
    with pytest.raises(jsonschema.ValidationError):
        validator.validate(doc)

    shareable = _load("examples/drift-clip.json")
    shareable["window"] = dict(shareable["window"])
    shareable["window"]["turns_included"] = 0
    shareable["window"]["turn_ids"] = []
    shareable["window"]["run_kind"] = "background_run"
    shareable["payload"] = dict(shareable["payload"])
    shareable["payload"]["turns"] = []
    validator.validate(shareable)
    shareable["window"]["turns_included"] = 4
    shareable["window"]["turn_ids"] = ["t_201", "t_202", "t_203", "t_204"]
    shareable["window"]["run_kind"] = "interactive"
    with pytest.raises(jsonschema.ValidationError):
        validator.validate(shareable)


def test_turn_cap_and_tool_step_cap_are_independent():
    assert taint_check.evaluate(_candidate(window=_window(6, tool_steps_included=24)))["passed"]
    over_steps = taint_check.evaluate(_candidate(window=_window(6, tool_steps_included=25)))
    assert over_steps["blocked_by_invariant"] == "bounded-window"
    over_turns = taint_check.evaluate(_candidate(window=_window(7, tool_steps_included=1)))
    assert over_turns["blocked_by_invariant"] == "bounded-window"


@pytest.mark.parametrize("run_kind", ["routine_wake", "background_run"])
def test_agentic_window_may_include_zero_turns(run_kind):
    result = taint_check.evaluate(_candidate(window=_window(0, run_kind=run_kind, tool_steps_included=1)))
    assert result["passed"] is True
    assert result["taint_check"]["private_refs_in_payload"] == 0


def test_interactive_window_rejects_zero_turns():
    for window in (_window(0), _window(0, run_kind="interactive")):
        result = taint_check.evaluate(_candidate(window=window))
        assert result["blocked_by_invariant"] == "bounded-window"
        assert result["taint_check"] is None


def test_agentic_window_rejects_a_non_user_trigger():
    window = _window(0, run_kind="background_run", trigger="routine_wake")
    result = taint_check.evaluate(_candidate(window=window))
    assert result["blocked_by_invariant"] == "bounded-window"
    assert any("explicit user action" in problem for problem in result["problems"])


def test_connector_and_browser_do_not_inherit_a_looser_tier():
    policy = _policy(
        tier="clip-shareable",
        inherit=True,
        subject={"kind": "workspace", "id": "ws"},
    )
    _validator(_load("schemas/scope-policy.json")).validate(policy)
    shared_file = taint_check.evaluate({
        "policy": policy,
        "window": _window(1),
        "references": [{"kind": "file", "id": "README.md"}],
        "export_tier": "clip-shareable",
    })
    assert shared_file["passed"] is True
    for kind, subject_id in (("connector-output", "slack"), ("browser-state", "active-tab")):
        tainted = taint_check.evaluate({
            "policy": policy,
            "window": _window(1),
            "references": [{"kind": kind, "id": subject_id}],
            "export_tier": "clip-shareable",
        })
        assert tainted["passed"] is False
        assert tainted["blocked_by_invariant"] == "taint-propagation"
        assert tainted["taint_check"] is None


def test_user_override_can_raise_a_connector():
    policy = _policy(
        tier="clip-shareable",
        inherit=True,
        subject={"kind": "workspace", "id": "ws"},
        overrides=[_override("connector-output", "slack", "clip-shareable", previous="private")],
    )
    result = taint_check.evaluate({
        "policy": policy,
        "window": _window(1),
        "references": [{"kind": "connector-output", "id": "slack"}],
        "export_tier": "clip-shareable",
    })
    assert result["passed"] is True
    assert result["taint_check"]["effective_tier"] == "clip-shareable"
    assert result["taint_check"]["private_refs_in_payload"] == 0


def test_redactor_uses_typed_stubs_for_connector_and_browser():
    connector_id = "slack:C123/msg-9"
    connector_body = "Alice's board deck is attached"
    browser_body = "https://bank.example/accounts/8841"
    envelope = redactor.redact(_clip(references=[
        {"kind": "thread", "id": "thread-1"},
        {
            "kind": "connector-output",
            "id": connector_id,
            "tier": "private",
            "connector": "slack",
            "redact": True,
            "markers": [connector_body],
        },
        {
            "kind": "browser-state",
            "id": "tab-8841",
            "tier": "private",
            "redact": True,
            "markers": [browser_body],
        },
    ], turns=[
        {"index": 1, "role": "user", "content": f"Summarize {connector_id} and tab-8841."},
        {"index": 2, "role": "assistant", "content": f"{connector_body}. Page was {browser_body}."},
    ]))
    _validator(_load("schemas/clip-envelope.json")).validate(envelope)
    rendered = json.dumps(envelope)
    assert connector_body not in rendered
    assert browser_body not in rendered
    assert connector_id not in rendered
    assert "tab-8841" not in rendered
    assert envelope["payload"]["turns"][0]["content"].count("[REDACTED_CONNECTOR: slack]") == 1
    assert "[REDACTED_BROWSER_STATE]" in envelope["payload"]["turns"][0]["content"]
    assert "[REDACTED_CONNECTOR: slack]" in envelope["payload"]["turns"][1]["content"]
    assert "[REDACTED_BROWSER_STATE]" in envelope["payload"]["turns"][1]["content"]
    assert envelope["taint_check"]["private_refs_seen"] == 2
    assert envelope["taint_check"]["private_refs_redacted"] == 2
    assert envelope["taint_check"]["private_refs_in_payload"] == 0
    assert envelope["scope_tier"] == "clip-shareable"


def test_redactor_preserves_context_telemetry_on_mechanics_only():
    secret = "proofs/unpublished-lemma.md"
    telemetry = {
        "thread_turn_count": 140,
        "compaction_count": 3,
        "approx_context_tokens": 180000,
        "constraint_age_turns": 96,
    }
    envelope = redactor.redact(_clip(
        scope_tier="mechanics-only",
        mechanics={
            "dropped_constraints": ["constraint_1"],
            "tool_sequence": [{"step": 1, "kind": "file_read", "status": "ok"}],
            "retry_count": 0,
            "model_id": "example-model",
            "client_version": "0.1.0",
            **telemetry,
        },
        references=[
            {"kind": "thread", "id": "thread-1"},
            {"kind": "file", "id": secret, "tier": "private", "markers": ["unpublished lemma"]},
        ],
        turns=[
            {"index": 1, "role": "user", "content": f"Quote {secret} in the reply."},
            {"index": 2, "role": "assistant", "content": "The unpublished lemma says the proof is sealed."},
        ],
    ))
    _validator(_load("schemas/clip-envelope.json")).validate(envelope)
    assert envelope["payload"] == "[REDACTED_AT_BOUNDARY]"
    assert envelope["payload_sha256"] is None
    for key, value in telemetry.items():
        assert envelope["mechanics"][key] == value
    rendered = json.dumps(envelope)
    assert secret not in rendered
    assert "unpublished lemma" not in rendered


def test_redactor_accepts_a_zero_turn_background_run():
    envelope = redactor.redact(_clip(
        turns=[],
        summary="Background run stopped after the tool trace.",
        window={
            "turns_included": 0,
            "turn_ids": [],
            "includes_tool_trace": True,
            "trigger": "user_disengagement_flag",
            "failure_tag": "tool_error",
            "run_kind": "background_run",
            "tool_steps_included": 3,
        },
    ))
    _validator(_load("schemas/clip-envelope.json")).validate(envelope)
    assert envelope["window"]["run_kind"] == "background_run"
    assert envelope["window"]["turns_included"] == 0
    assert envelope["window"]["tool_steps_included"] == 3
    assert envelope["payload"]["turns"] == []
    assert envelope["payload_sha256"] == redactor.payload_sha256(envelope["payload"])


def test_clip_demo_runs_the_full_loop():
    ledger_before = (ROOT / "examples" / "ledger.jsonl").read_bytes()
    proc = subprocess.run(
        [sys.executable, str(ROOT / "reference" / "clip_demo.py")],
        check=False, capture_output=True, text=True,
    )
    assert proc.returncode == 0, proc.stderr + proc.stdout
    assert (ROOT / "examples" / "ledger.jsonl").read_bytes() == ledger_before
    assert "taint_check: blocked by taint-propagation" in proc.stdout
    assert "receipt_sha256:" in proc.stdout
    assert "entries OK" in proc.stdout
    ledger_line = next(line for line in proc.stdout.splitlines() if line.startswith("ledger: "))
    ledger_path = Path(ledger_line.split("ledger: ", 1)[1].strip())
    count, problems = verify_ledger.verify(ledger_path)
    assert problems == []
    assert count == 2
    lines = ledger_path.read_bytes().splitlines()
    entries = [json.loads(line) for line in lines]
    assert entries[0]["entry_type"] == "blocked"
    assert entries[0]["blocked_by_invariant"] == "taint-propagation"
    assert entries[0]["prev_entry_sha256"] is None
    export = entries[1]
    assert export["entry_type"] == "export"
    assert export["approved_by_user"] is True
    assert hashlib.sha256(export["exported_bytes"].encode()).hexdigest() == export["envelope_sha256"]
    assert export["envelope_sha256"] in proc.stdout
    assert export["prev_entry_sha256"] == hashlib.sha256(lines[0]).hexdigest()
    envelope = json.loads(export["exported_bytes"])
    _validator(_load("schemas/clip-envelope.json")).validate(envelope)
    assert envelope["window"]["run_kind"] == "routine_wake"
    assert envelope["window"]["tool_steps_included"] == 4
    assert envelope["mechanics"]["thread_turn_count"] == 48
    assert envelope["mechanics"]["compaction_count"] == 2
    assert envelope["mechanics"]["approx_context_tokens"] == 120000
    assert envelope["mechanics"]["constraint_age_turns"] == 40
    assert "[REDACTED_CONNECTOR: slack]" in export["exported_bytes"]
    assert "[REDACTED_BROWSER_STATE]" in export["exported_bytes"]
    assert clip_demo.CONNECTOR_MARKER not in export["exported_bytes"]
    assert clip_demo.BROWSER_MARKER not in export["exported_bytes"]
    assert "nothing transmitted" in proc.stdout


def _hop(source_id, tier, kind="subagent", inherited=None, prior=None):
    if inherited is None:
        inherited = tier in ("private", "mechanics-only")
    body = {
        "source_id": source_id,
        "source_scope_tier": tier,
        "kind": kind,
        "taint_inherited": inherited,
    }
    if prior is not None:
        body["delegated_from"] = prior
    return body


def _handoff_chain(depth, tier="clip-shareable"):
    hop = None
    for index in range(depth, 0, -1):
        hop = _hop(f"agent-{index}", tier, inherited=False, prior=hop)
    return hop


def test_single_hop_private_subagent_taints_shareable_parent():
    result = taint_check.evaluate(_candidate(handoff=[
        _hop("subagent-b", "private"),
    ]))
    assert result["passed"] is False
    assert result["blocked_by_invariant"] == "taint-propagation"
    assert result["taint_check"] is None
    tiers = {item["id"]: item["tier"] for item in result["resolved"]}
    assert tiers["subagent-b"] == "private"
    assert tiers["thread-1"] == "clip-shareable"


def test_single_hop_private_teammate_taints_shareable_parent():
    result = taint_check.evaluate(_candidate(references=[
        {
            "kind": "thread",
            "id": "thread-1",
            "handoff": _hop("teammate-b", "private", kind="teammate"),
        },
    ]))
    assert result["blocked_by_invariant"] == "taint-propagation"
    assert any(item["id"] == "teammate-b" and item["handoff_kind"] == "teammate" for item in result["resolved"])


def test_single_hop_mechanics_only_lowers_shareable_parent():
    hop = [_hop("subagent-b", "mechanics-only")]
    blocked = taint_check.evaluate(_candidate(handoff=hop))
    assert blocked["passed"] is False
    assert blocked["blocked_by_invariant"] == "no-silent-flips"
    assert any("mechanics-only" in problem for problem in blocked["problems"])

    exported = taint_check.evaluate(_candidate(handoff=hop, export_tier="mechanics-only"))
    assert exported["passed"] is True
    assert exported["taint_check"]["effective_tier"] == "mechanics-only"
    assert exported["taint_check"]["private_refs_seen"] == 0
    assert exported["taint_check"]["private_refs_in_payload"] == 0

    implied = taint_check.evaluate(_candidate(handoff=hop, export_tier=None))
    assert implied["passed"] is True
    assert implied["taint_check"]["effective_tier"] == "mechanics-only"


def test_multihop_private_chain_taints_shareable_parent():
    """Bot A incorporates subagent B, which incorporated private subagent C."""
    result = taint_check.evaluate(_candidate(handoff=[
        _hop(
            "subagent-b",
            "clip-shareable",
            inherited=True,
            prior=_hop("subagent-c", "private"),
        ),
    ]))
    assert result["passed"] is False
    assert result["blocked_by_invariant"] == "taint-propagation"
    tiers = {item["id"]: item["tier"] for item in result["resolved"]}
    assert tiers["subagent-b"] == "clip-shareable"
    assert tiers["subagent-c"] == "private"


def test_multihop_mechanics_only_chain_lowers_parent():
    result = taint_check.evaluate(_candidate(
        handoff=[_hop(
            "subagent-b",
            "clip-shareable",
            inherited=True,
            prior=_hop("subagent-c", "mechanics-only", kind="teammate"),
        )],
        export_tier="mechanics-only",
    ))
    assert result["passed"] is True
    assert result["taint_check"]["effective_tier"] == "mechanics-only"
    assert result["taint_check"]["private_refs_in_payload"] == 0
    blocked = taint_check.evaluate(_candidate(handoff=[
        _hop(
            "subagent-b",
            "attributed-open",
            inherited=True,
            prior=_hop("subagent-c", "mechanics-only"),
        ),
    ]))
    assert blocked["blocked_by_invariant"] == "no-silent-flips"


def test_clean_handoff_does_not_tighten_or_raise_the_parent():
    result = taint_check.evaluate(_candidate(handoff=[
        _hop(
            "subagent-b",
            "clip-shareable",
            inherited=False,
            prior=_hop("teammate-c", "attributed-open", kind="teammate", inherited=False),
        ),
    ]))
    assert result["passed"] is True
    taint = result["taint_check"]
    assert taint["effective_tier"] == "clip-shareable"
    assert taint["private_refs_seen"] == 0
    assert taint["private_refs_in_payload"] == 0
    assert taint["unresolved_refs"] == 0
    assert taint["refs_examined"] == 3
    _validator(_load("schemas/clip-envelope.json")["properties"]["taint_check"]).validate(taint)


def test_false_taint_inherited_does_not_launder_a_stricter_source():
    private = taint_check.evaluate(_candidate(handoff=[
        _hop("subagent-b", "private", inherited=False),
    ]))
    assert private["blocked_by_invariant"] == "taint-propagation"
    mechanics = taint_check.evaluate(_candidate(handoff=[
        _hop("subagent-b", "mechanics-only", inherited=False),
    ]))
    assert mechanics["blocked_by_invariant"] == "no-silent-flips"
    nested = taint_check.evaluate(_candidate(handoff=[
        _hop(
            "subagent-b",
            "clip-shareable",
            inherited=False,
            prior=_hop("subagent-c", "private", inherited=False),
        ),
    ]))
    assert nested["blocked_by_invariant"] == "taint-propagation"


def test_redacting_a_private_handoff_hop_recomputes_taint():
    chain = [_hop(
        "subagent-b",
        "clip-shareable",
        inherited=True,
        prior=_hop("subagent-c", "private"),
    )]
    leaked = taint_check.evaluate(_candidate(handoff=chain))
    assert leaked["blocked_by_invariant"] == "taint-propagation"
    cleared = taint_check.evaluate(_candidate(handoff=chain, redacted_ids=["subagent-c"]))
    assert cleared["passed"] is True
    assert cleared["taint_check"]["effective_tier"] == "clip-shareable"
    assert cleared["taint_check"]["private_refs_seen"] == 1
    assert cleared["taint_check"]["private_refs_redacted"] == 1
    assert cleared["taint_check"]["private_refs_in_payload"] == 0
    by_bot_id = taint_check.evaluate(_candidate(handoff=chain, redacted_ids=["bot:subagent-c"]))
    assert by_bot_id["passed"] is True
    assert by_bot_id["taint_check"]["effective_tier"] == "clip-shareable"


def test_delegated_from_alias_matches_handoff():
    hop = _hop("subagent-b", "private")
    by_handoff = taint_check.evaluate(_candidate(handoff=[hop]))
    by_alias = taint_check.evaluate(_candidate(delegated_from=[hop]))
    assert by_handoff["blocked_by_invariant"] == by_alias["blocked_by_invariant"] == "taint-propagation"
    assert [item["tier"] for item in by_handoff["resolved"]] == [item["tier"] for item in by_alias["resolved"]]


def test_malformed_handoff_fails_closed():
    missing_tier = taint_check.evaluate(_candidate(handoff=[{
        "source_id": "subagent-b",
        "kind": "subagent",
        "taint_inherited": False,
    }]))
    assert missing_tier["blocked_by_invariant"] == "default-private"
    bad_kind = taint_check.evaluate(_candidate(handoff=[
        _hop("subagent-b", "clip-shareable", kind="coworker", inherited=False),
    ]))
    assert bad_kind["blocked_by_invariant"] == "default-private"
    not_an_object = taint_check.evaluate(_candidate(handoff="subagent-b"))
    assert not_an_object["blocked_by_invariant"] == "default-private"


def test_handoff_depth_cap_and_cycles_fail_closed():
    within = taint_check.evaluate(_candidate(handoff=[_handoff_chain(8)]))
    assert within["passed"] is True
    assert within["taint_check"]["effective_tier"] == "clip-shareable"
    assert within["taint_check"]["refs_examined"] == 9
    over = taint_check.evaluate(_candidate(handoff=[_handoff_chain(9)]))
    assert over["passed"] is False
    assert over["blocked_by_invariant"] == "default-private"
    cycle = _hop("subagent-b", "clip-shareable", inherited=False)
    cycle["delegated_from"] = _hop("subagent-b", "clip-shareable", inherited=False)
    looped = taint_check.evaluate(_candidate(handoff=[cycle]))
    assert looped["passed"] is False
    assert looped["blocked_by_invariant"] == "default-private"


def test_block_payload_policy_still_blocks_a_redacted_private_hop():
    result = taint_check.evaluate(_candidate(
        policy=_policy(action="block-payload"),
        handoff=[_hop("subagent-b", "private")],
        redacted_ids=["subagent-b"],
    ))
    assert result["blocked_by_invariant"] == "taint-propagation"


def test_omitted_handoff_matches_the_pre_handoff_gate():
    omitted = taint_check.evaluate(_candidate())
    explicit_null = taint_check.evaluate(_candidate(handoff=None))
    assert omitted["passed"] is True
    assert explicit_null == omitted
    assert omitted["taint_check"]["refs_examined"] == 1
    assert omitted["taint_check"]["effective_tier"] == "clip-shareable"
    for name in (
        "examples/mechanics-only.json",
        "examples/attributed-clip.json",
        "examples/drift-clip.json",
    ):
        assert "handoff" not in _load(name)


def test_handoff_examples_match_the_gate_and_stay_schema_valid():
    validator = _validator(_load("schemas/clip-envelope.json"))
    tainted = _load("examples/handoff-clip.json")
    clean = _load("examples/handoff-clean.json")
    validator.validate(tainted)
    validator.validate(clean)
    tainted_gate = taint_check.evaluate({
        "policy": _policy(),
        "window": tainted["window"],
        "references": [{"kind": "thread", "id": "thread-1"}],
        "handoff": tainted["handoff"],
        "export_tier": "mechanics-only",
    })
    assert tainted_gate["passed"] is True
    assert tainted_gate["taint_check"] == tainted["taint_check"]
    clean_gate = taint_check.evaluate({
        "policy": _policy(),
        "window": clean["window"],
        "references": [{"kind": "thread", "id": "thread-1"}],
        "handoff": clean["handoff"],
        "export_tier": "clip-shareable",
    })
    assert clean_gate["passed"] is True
    assert clean_gate["taint_check"] == clean["taint_check"]
    assert clean["payload_sha256"] == redactor.payload_sha256(clean["payload"])
    broken = json.loads(json.dumps(clean))
    broken["handoff"][0]["kind"] = "coworker"
    with pytest.raises(jsonschema.ValidationError):
        validator.validate(broken)
    extra = json.loads(json.dumps(tainted))
    extra["handoff"][0]["note"] = "quoted the private draft"
    with pytest.raises(jsonschema.ValidationError):
        validator.validate(extra)


def test_redactor_keeps_a_clean_handoff_on_a_shareable_envelope():
    clean = _load("examples/handoff-clean.json")
    envelope = redactor.redact(_clip(
        clip_id=clean["clip_id"],
        captured_at=clean["captured_at"],
        window=clean["window"],
        mechanics=clean["mechanics"],
        summary=clean["payload"]["summary"],
        turns=clean["payload"]["turns"],
        handoff=clean["handoff"],
    ))
    _validator(_load("schemas/clip-envelope.json")).validate(envelope)
    assert envelope["scope_tier"] == "clip-shareable"
    assert envelope["handoff"] == clean["handoff"]
    assert envelope["taint_check"] == clean["taint_check"]
    assert envelope["payload_sha256"] == clean["payload_sha256"]
    assert "handoff" not in envelope["payload"]


def test_redactor_refuses_shareable_export_of_a_private_handoff():
    with pytest.raises(redactor.Rejection) as caught:
        redactor.redact(_clip(handoff=[_hop("subagent-b", "private")]))
    assert caught.value.blocked_by_invariant == "taint-propagation"


def test_delegated_from_array_keeps_the_strictest_sibling():
    hop = _hop("subagent-b", "clip-shareable", inherited=True, prior=[
        _hop("teammate-c", "clip-shareable", kind="teammate", inherited=False),
        _hop("subagent-d", "mechanics-only"),
    ])
    doc = _load("examples/handoff-clean.json")
    doc["handoff"] = [hop]
    doc["scope_tier"] = "mechanics-only"
    doc["payload"] = "[REDACTED_AT_BOUNDARY]"
    doc["payload_sha256"] = None
    doc["provenance"] = None
    doc["taint_check"] = {
        "status": "passed",
        "refs_examined": 4,
        "private_refs_seen": 0,
        "private_refs_redacted": 0,
        "private_refs_in_payload": 0,
        "unresolved_refs": 0,
        "effective_tier": "mechanics-only",
    }
    _validator(_load("schemas/clip-envelope.json")).validate(doc)
    blocked = taint_check.evaluate(_candidate(handoff=[hop]))
    assert blocked["blocked_by_invariant"] == "no-silent-flips"
    allowed = taint_check.evaluate(_candidate(handoff=[hop], export_tier="mechanics-only"))
    assert allowed["passed"] is True
    assert allowed["taint_check"] == doc["taint_check"]


def test_redactor_mechanics_only_preserves_multihop_handoff():
    tainted = _load("examples/handoff-clip.json")
    envelope = redactor.redact(_clip(
        clip_id=tainted["clip_id"],
        captured_at=tainted["captured_at"],
        scope_tier="mechanics-only",
        window=tainted["window"],
        mechanics=tainted["mechanics"],
        handoff=tainted["handoff"],
        turns=[
            {"index": 1, "role": "user", "content": "What did the subagent return?"},
            {"index": 2, "role": "assistant", "content": "It quoted the unpublished draft."},
        ],
    ))
    _validator(_load("schemas/clip-envelope.json")).validate(envelope)
    assert envelope["payload"] == "[REDACTED_AT_BOUNDARY]"
    assert envelope["payload_sha256"] is None
    assert envelope["provenance"] is None
    assert envelope["handoff"] == tainted["handoff"]
    assert envelope["taint_check"] == tainted["taint_check"]
    rendered = json.dumps(envelope)
    assert "unpublished draft" not in rendered
