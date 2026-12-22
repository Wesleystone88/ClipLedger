"""Regression tests for P2 audit findings 5–7.

Finding 5: reused Ed25519 signatures must verify against the final payload.
Finding 6: mechanics-only packaging must catch payload fragments and
constrain metadata / error classes.
Finding 7: concurrent ledger appends must keep a single hash chain.
"""
from __future__ import annotations

import json
import sys
from concurrent.futures import ProcessPoolExecutor, ThreadPoolExecutor
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "reference"))
sys.path.insert(0, str(ROOT))

import clip_builder  # noqa: E402
import redactor  # noqa: E402
import sign_receipt  # noqa: E402
import verify_ledger  # noqa: E402
from clipledger.errors import ClipLedgerError  # noqa: E402
from clipledger.pipeline import package_trace  # noqa: E402


AUTHOR = "github:example"
LICENSE = "CC-BY-4.0"
SIGNED_AT = "2026-12-21T18:42:00Z"
PRIVATE_PHRASE = "the unpublished lemma stays sealed in the notebook"


def _policy(tier="clip-shareable"):
    return {
        "spec": "clipledger/0.1",
        "policy_id": "sp_p2test01",
        "subject": {"kind": "thread", "id": "thread-1"},
        "tier": tier,
        "default_tier": "private",
        "taint_policy": {
            "combine": "strictest-wins",
            "private_ref_action": "redact-then-reevaluate",
            "unresolved_ref_tier": "private",
            "tier_order": ["private", "mechanics-only", "clip-shareable", "attributed-open"],
        },
        "inherit": False,
        "overrides": [],
    }


def _trace(**extra):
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
        "turns": [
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
    body.update(extra)
    return body


def _clip(**extra):
    body = {
        "clip_id": "cl_p2clip01",
        "captured_at": "2026-12-21T16:05:00Z",
        "scope_tier": "clip-shareable",
        "window": {
            "turns_included": 2,
            "turn_ids": ["t_1", "t_2"],
            "includes_tool_trace": True,
            "trigger": "user_bug_report",
            "failure_tag": "tool_error",
            "out_of_window_dropped": 1,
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
            {"index": 1, "role": "user", "content": f"Please keep {PRIVATE_PHRASE} private."},
            {"index": 2, "role": "assistant", "content": "Wrote 80 lines and dropped the limit."},
        ],
        "policy": _policy(),
        "references": [{"kind": "thread", "id": "thread-1"}],
    }
    body.update(extra)
    return body


def _package(trace, policy, **extra):
    options = {
        "approve": True,
        "clip_id": "cl_p2clip01",
        "entry_id": "le_p2entry01",
        "destination": "example-provider/clips",
        "export_tier": "attributed-open",
        "author_id": AUTHOR,
        "license": LICENSE,
        "signed_at": SIGNED_AT,
    }
    options.update(extra)
    return package_trace(trace, policy, **options)


def _blocked_entry(index):
    return {
        "spec": "clipledger/0.1",
        "entry_id": f"le_p2conc{index:04d}",
        "entry_type": "blocked",
        "clip_id": f"cl_p2conc{index:04d}",
        "recorded_at": "2026-12-21T18:40:00Z",
        "destination": None,
        "scope_tier": "private",
        "envelope_sha256": None,
        "payload_sha256": None,
        "exported_bytes": None,
        "approved_by_user": False,
        "blocked_by_invariant": "taint-propagation",
        "revoked": False,
        "revoked_at": None,
        "prev_entry_sha256": None,
    }


def _append_blocked(payload):
    path, entry = payload
    sys.path.insert(0, str(ROOT / "reference"))
    import clip_builder as builder
    return builder.append_ledger(path, entry)


def test_valid_reused_signature_is_accepted_for_unchanged_payload():
    private, public = sign_receipt.generate_keypair()
    policy = _policy(tier="attributed-open")
    first = _package(_trace(), policy, private_key=private)
    assert first["ok"] is True, first["problems"]
    sign_receipt.verify_envelope(first["envelope"], public_key=public)

    reused = _package(
        _trace(provenance=first["envelope"]["provenance"]),
        policy,
        private_key=None,
        entry_id="le_p2entry02",
    )
    assert reused["ok"] is True, reused["problems"]
    envelope = reused["envelope"]
    assert envelope["scope_tier"] == "attributed-open"
    assert envelope["provenance"]["signature"] == first["envelope"]["provenance"]["signature"]
    sign_receipt.verify_envelope(envelope, public_key=public)


def test_reused_signature_rejected_when_redaction_changes_payload():
    private, _public = sign_receipt.generate_keypair()
    policy = _policy(tier="attributed-open")
    first = _package(_trace(), policy, private_key=private)
    assert first["ok"] is True, first["problems"]

    stale = _trace(
        provenance=first["envelope"]["provenance"],
        redact_texts=["under 40 lines"],
    )
    with pytest.raises(ClipLedgerError, match="reused provenance signature"):
        _package(stale, policy, private_key=None, entry_id="le_p2entry03")


def test_tampered_reused_signature_is_rejected():
    private, _public = sign_receipt.generate_keypair()
    policy = _policy(tier="attributed-open")
    first = _package(_trace(), policy, private_key=private)
    provenance = dict(first["envelope"]["provenance"])
    raw = bytearray(sign_receipt.decode_prefixed(provenance["signature"], 64, "signature"))
    raw[0] ^= 0x01
    provenance["signature"] = sign_receipt.format_signature(bytes(raw))
    with pytest.raises(ClipLedgerError, match="reused provenance signature"):
        _package(
            _trace(provenance=provenance),
            policy,
            private_key=None,
            entry_id="le_p2entry04",
        )


def test_reused_signature_fails_closed_when_verification_unavailable(monkeypatch):
    private, _public = sign_receipt.generate_keypair()
    policy = _policy(tier="attributed-open")
    first = _package(_trace(), policy, private_key=private)

    def _no_crypto():
        raise ClipLedgerError("Ed25519 signing needs the cryptography package")

    monkeypatch.setattr("clipledger.pipeline.load_signer", _no_crypto)
    with pytest.raises(ClipLedgerError, match="cannot be verified"):
        _package(
            _trace(provenance=first["envelope"]["provenance"]),
            policy,
            private_key=None,
            entry_id="le_p2entry05",
        )


def test_mechanics_only_rejects_summary_text_in_mechanics():
    leaked = _clip(scope_tier="mechanics-only", policy=_policy())
    leaked["mechanics"] = dict(leaked["mechanics"])
    leaked["mechanics"]["tool_sequence"] = [{
        "step": 1,
        "kind": "file_read",
        "status": "error",
        "error_class": leaked["summary"],
    }]
    with pytest.raises(redactor.Rejection) as caught:
        redactor.redact(leaked)
    assert caught.value.blocked_by_invariant == "client-side-redaction"


def test_mechanics_only_rejects_partial_turn_excerpt():
    leaked = _clip(scope_tier="mechanics-only", policy=_policy())
    leaked["mechanics"] = dict(leaked["mechanics"])
    leaked["mechanics"]["tool_sequence"] = [{
        "step": 1,
        "kind": "file_read",
        "status": "error",
        "error_class": "unpublished lemma stays sealed",
    }]
    with pytest.raises(redactor.Rejection) as caught:
        redactor.redact(leaked)
    assert caught.value.blocked_by_invariant == "client-side-redaction"
    assert "payload" in caught.value.problems[0] or "private" in caught.value.problems[0]


def test_mechanics_only_sanitizes_raw_error_and_stack_text():
    envelope = redactor.redact(_clip(
        scope_tier="mechanics-only",
        policy=_policy(),
        mechanics={
            "dropped_constraints": ["constraint_1"],
            "tool_sequence": [{
                "step": 1,
                "kind": "file_read",
                "status": "error",
                "error_class": (
                    "Traceback (most recent call last):\n"
                    '  File "worker.py", line 9, in run\n'
                    "RuntimeError: tool exploded while quoting caller arguments"
                ),
            }],
            "retry_count": 0,
            "model_id": "example-model",
            "client_version": "0.1.0",
        },
    ))
    error = envelope["mechanics"]["tool_sequence"][0]["error_class"]
    assert error == "RuntimeError"
    rendered = json.dumps(envelope)
    assert "Traceback" not in rendered
    assert "quoting caller arguments" not in rendered
    assert envelope["mechanics"]["model_id"] == "example-model"
    assert envelope["mechanics"]["client_version"] == "0.1.0"


def test_mechanics_metadata_rejects_prose_in_model_id_and_client_version():
    with pytest.raises(redactor.Rejection, match="model_id"):
        redactor.redact(_clip(
            scope_tier="mechanics-only",
            policy=_policy(),
            mechanics={
                "dropped_constraints": ["constraint_1"],
                "tool_sequence": [{"step": 1, "kind": "file_read", "status": "ok"}],
                "retry_count": 0,
                "model_id": "please leak this unpublished draft",
                "client_version": "0.1.0",
            },
        ))
    with pytest.raises(redactor.Rejection, match="client_version"):
        redactor.redact(_clip(
            scope_tier="mechanics-only",
            policy=_policy(),
            mechanics={
                "dropped_constraints": ["constraint_1"],
                "tool_sequence": [{"step": 1, "kind": "file_read", "status": "ok"}],
                "retry_count": 0,
                "model_id": "example-model",
                "client_version": "built from the private notebook",
            },
        ))


def test_benign_mechanics_identifiers_and_stopwords_still_package():
    envelope = redactor.redact(_clip(
        scope_tier="mechanics-only",
        policy=_policy(),
        summary="A short failure clip",
        turns=[
            {"index": 1, "role": "user", "content": "Please keep the report under 40 lines."},
            {"index": 2, "role": "assistant", "content": "Wrote 80 lines and dropped the limit."},
        ],
        mechanics={
            "dropped_constraints": ["constraint_1"],
            "tool_sequence": [{
                "step": 1,
                "kind": "file_read",
                "status": "error",
                "error_class": "RuntimeError",
            }],
            "retry_count": 0,
            "model_id": "example-model",
            "client_version": "clipledger-sdk/0.1.0",
        },
    ))
    assert envelope["payload"] == "[REDACTED_AT_BOUNDARY]"
    assert envelope["mechanics"]["tool_sequence"][0]["error_class"] == "RuntimeError"
    assert envelope["mechanics"]["client_version"] == "clipledger-sdk/0.1.0"


def test_existing_examples_and_reference_ledger_still_verify():
    drift = json.loads((ROOT / "examples" / "drift-clip.json").read_text(encoding="utf-8"))
    reproduced = redactor.redact({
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
    assert reproduced["payload"] == drift["payload"]
    count, problems = verify_ledger.verify(ROOT / "examples" / "ledger.jsonl")
    assert problems == []
    assert count == 3
    tip = verify_ledger.tip_sha256(ROOT / "examples" / "ledger.jsonl")
    count, problems = verify_ledger.verify(
        ROOT / "examples" / "ledger.jsonl", expect_tip=tip,
    )
    assert problems == []


def test_concurrent_thread_appends_keep_a_single_hash_chain(tmp_path):
    ledger = tmp_path / "threads.jsonl"
    entries = [_blocked_entry(index) for index in range(12)]
    with ThreadPoolExecutor(max_workers=6) as pool:
        list(pool.map(_append_blocked, [(str(ledger), entry) for entry in entries]))
    count, problems = verify_ledger.verify(ledger)
    assert problems == []
    assert count == 12
    lines = [json.loads(line) for line in ledger.read_text(encoding="utf-8").splitlines() if line]
    prevs = [entry["prev_entry_sha256"] for entry in lines]
    assert prevs[0] is None
    assert len(set(prevs[1:])) == 11


def test_concurrent_process_appends_keep_a_single_hash_chain(tmp_path):
    ledger = tmp_path / "procs.jsonl"
    entries = [_blocked_entry(index) for index in range(8)]
    with ProcessPoolExecutor(max_workers=4) as pool:
        list(pool.map(_append_blocked, [(str(ledger), entry) for entry in entries]))
    count, problems = verify_ledger.verify(ledger)
    assert problems == []
    assert count == 8
    tip = verify_ledger.tip_sha256(ledger)
    count, problems = verify_ledger.verify(ledger, expect_tip=tip)
    assert problems == []
    _count, mismatch = verify_ledger.verify(ledger, expect_tip="0" * 64)
    assert mismatch == ["ledger tip does not match the expected checkpoint"]
