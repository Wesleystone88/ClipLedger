"""Tests for ClipLedger schemas, the sample ledger, and the reference tools."""
import hashlib, json, subprocess, sys
from pathlib import Path

import jsonschema
import pytest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "reference"))

import redactor  # noqa: E402
import taint_check  # noqa: E402
import verify_ledger  # noqa: E402

CLIPS = (
    "examples/mechanics-only.json",
    "examples/attributed-clip.json",
    "examples/drift-clip.json",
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


def test_verify_ledger_accepts_example():
    count, problems = verify_ledger.verify(ROOT / "examples" / "ledger.jsonl")
    assert problems == []
    assert count == 3


def test_verify_ledger_cli():
    proc = subprocess.run(
        [sys.executable, str(ROOT / "reference" / "verify_ledger.py"), str(ROOT / "examples" / "ledger.jsonl")],
        check=False, capture_output=True, text=True,
    )
    assert proc.returncode == 0
    assert "3 entries OK" in proc.stdout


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


@pytest.mark.parametrize("kind", ["file", "memory", "tool-output"])
def test_taint_blocks_private_reference(kind):
    result = taint_check.evaluate(_candidate(references=[
        {"kind": "thread", "id": "thread-1"},
        {"kind": kind, "id": "secret-subject", "tier": "private"},
    ]))
    assert result["passed"] is False
    assert result["blocked_by_invariant"] == "taint-propagation"
    assert result["taint_check"] is None


@pytest.mark.parametrize("kind", ["file", "memory", "tool-output"])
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
