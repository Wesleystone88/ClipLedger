"""Adversarial redaction and side-channel stress tests."""
import hashlib
import json
import subprocess
import sys
from pathlib import Path

import jsonschema
import pytest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "reference"))

import redactor  # noqa: E402

FORMAT = jsonschema.Draft202012Validator.FORMAT_CHECKER

AWS_KEY = "AKIAIOSFODNN7EXAMPLE"
GITHUB_TOKEN = "ghp_" + ("A" * 36)
OPENAI_KEY = "sk-proj-" + ("b" * 24)
XAI_KEY = "xai-" + ("c" * 24)
BEARER = "Bearer abcdefghijklmnopqrstuvwxyz012345"
JWT = (
    "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9."
    "eyJzdWIiOiIxMjM0NTY3ODkwIiwibmFtZSI6IkpvaG4ifQ."
    "SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c"
)
PEM = (
    "-----BEGIN PRIVATE KEY-----\n"
    "MIIEvQIBADANBgkqhkiG9w0BAQEFAASCBKcwggSjAgEAAoIBAQC7\n"
    "-----END PRIVATE KEY-----"
)
HIGH_ENTROPY = "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY"
EMAIL = "alice.secret@examplecorp.com"
PHONE = "+1-415-555-0134"
IPV4 = "10.0.4.21"
IPV6 = "2001:0db8:85a3:0000:0000:8a2e:0370:7334"
POSIX_PATH = "/home/alice/private/payroll.csv"
WINDOWS_PATH = r"C:\Users\alice\secret\keys.txt"
INTERNAL_HOST = "vault.corp.internal"
CRED_URL = "https://alice:s3cret@git.examplecorp.com/repo.git"
QUERY_URL = "https://api.examplecorp.com/v1/run?api_key=supersecretvalue&ok=1"
STACK = (
    "Traceback (most recent call last):\n"
    f'  File "{POSIX_PATH}", line 18, in load\n'
    f"RuntimeError: failed to read {POSIX_PATH} with {OPENAI_KEY}"
)


def _load(name):
    return json.loads((ROOT / name).read_text(encoding="utf-8"))


def _validator():
    return jsonschema.Draft202012Validator(_load("schemas/clip-envelope.json"), format_checker=FORMAT)


def _policy(tier="clip-shareable"):
    return {
        "spec": "clipledger/0.1",
        "policy_id": "sp_test01",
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


def _clip(**extra):
    body = {
        "clip_id": "cl_advclip01",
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
            "thread_turn_count": 12,
            "compaction_count": 1,
            "approx_context_tokens": 2400,
            "constraint_age_turns": 4,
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


def _kinds(text, **options):
    return {item["kind"] for item in redactor.find_leaks(text, **options)}


def test_detects_and_scrubs_api_keys_tokens_and_pem():
    blob = " ".join([AWS_KEY, GITHUB_TOKEN, OPENAI_KEY, XAI_KEY, BEARER, JWT, HIGH_ENTROPY])
    kinds = _kinds(blob)
    assert "aws_key" in kinds
    assert "github_token" in kinds
    assert "api_key" in kinds
    assert "bearer" in kinds
    assert "jwt" in kinds
    assert "high_entropy" in kinds
    cleaned = redactor.scrub_text(blob)
    for secret in (AWS_KEY, GITHUB_TOKEN, OPENAI_KEY, XAI_KEY, JWT, HIGH_ENTROPY):
        assert secret not in cleaned
    assert "Bearer " not in cleaned
    pem_cleaned = redactor.scrub_text("prefix\n" + PEM + "\nsuffix")
    assert "BEGIN PRIVATE KEY" not in pem_cleaned
    assert redactor.PEM_MARKER in pem_cleaned
    assert "prefix" in pem_cleaned and "suffix" in pem_cleaned


def test_scrubs_url_credentials_and_secret_query_parameters():
    text = f"clone {CRED_URL} then call {QUERY_URL}"
    kinds = _kinds(text)
    assert "url_credential" in kinds or "url" in kinds
    assert "secret_query" in kinds or "url" in kinds
    cleaned = redactor.scrub_text(text)
    assert "s3cret" not in cleaned
    assert "supersecretvalue" not in cleaned
    assert "alice:" not in cleaned


def test_scrubs_emails_phones_ips_paths_and_internal_hosts():
    text = " ".join([EMAIL, PHONE, IPV4, IPV6, POSIX_PATH, WINDOWS_PATH, INTERNAL_HOST])
    kinds = _kinds(text, url_mode="all")
    assert {"email", "phone", "ipv4", "ipv6", "path", "hostname"} <= kinds
    cleaned = redactor.scrub_text(text, url_mode="all")
    for leak in (EMAIL, PHONE, IPV4, IPV6, POSIX_PATH, WINDOWS_PATH, INTERNAL_HOST):
        assert leak not in cleaned
    assert redactor.EMAIL_MARKER in cleaned
    assert redactor.PATH_MARKER in cleaned
    assert redactor.IP_MARKER in cleaned


def test_recursive_scrub_walks_nested_dicts_and_lists():
    nested = {
        "cause": {
            "headers": {"authorization": BEARER, "x-path": POSIX_PATH},
            "args": [EMAIL, {"token": OPENAI_KEY}],
        },
        "ok": "file_read",
    }
    cleaned = redactor.scrub_value(nested, url_mode="all")
    rendered = json.dumps(cleaned)
    assert OPENAI_KEY not in rendered
    assert EMAIL not in rendered
    assert POSIX_PATH not in rendered
    assert "Bearer " not in rendered
    assert cleaned["ok"] == "file_read"


def test_stack_trace_secrets_are_sanitized_to_an_error_class():
    cleaned = redactor.sanitize_error(STACK)
    assert OPENAI_KEY not in cleaned
    assert POSIX_PATH not in cleaned
    assert "Traceback" not in cleaned
    assert "RuntimeError" in cleaned
    assert len(cleaned) <= 128


def test_latency_bucketing_and_omission():
    assert redactor.bucket_latency(3) == "<10ms"
    assert redactor.bucket_latency(10) == "10-50ms"
    assert redactor.bucket_latency(49) == "10-50ms"
    assert redactor.bucket_latency(50) == "50-200ms"
    assert redactor.bucket_latency(200) == "200-1000ms"
    assert redactor.bucket_latency(1000) == "1-5s"
    assert redactor.bucket_latency(5000) == ">=5s"
    assert redactor.bucket_latency(12, omit=True) is None
    assert redactor.bucket_latency(None) is None
    assert redactor.bucket_latency("12") is None


def test_tool_name_normalization_keeps_public_kinds_and_hides_custom_ones():
    assert redactor.normalize_tool_name("file_read", mode="hash") == "file_read"
    assert redactor.normalize_tool_name("edit", mode="generic") == "edit"
    hashed = redactor.normalize_tool_name("acme_payroll_mcp", mode="hash")
    assert hashed.startswith("tool_")
    assert hashed != "acme_payroll_mcp"
    assert hashed == "tool_" + hashlib.sha256(b"acme_payroll_mcp").hexdigest()[:12]
    assert redactor.normalize_tool_name("acme_payroll_mcp", mode="generic") == "custom_tool"
    assert redactor.normalize_tool_name("acme_payroll_mcp", mode="passthrough") == "acme_payroll_mcp"


def test_harden_mechanics_sanitizes_errors_hashes_tools_and_drops_latency():
    mechanics = {
        "dropped_constraints": ["constraint_1"],
        "tool_sequence": [{
            "step": 1,
            "kind": "acme_payroll_mcp",
            "status": "error",
            "error_class": STACK,
            "latency_ms": 1840,
        }, {
            "step": 2,
            "kind": "file_read",
            "status": "ok",
            "latency_ms": 7,
        }],
        "retry_count": 2,
        "model_id": "example-model",
        "client_version": "0.1.0",
        "thread_turn_count": 12,
        "latency_ms": 900,
    }
    hardened = redactor.harden_mechanics(mechanics)
    assert "latency_ms" not in hardened
    assert hardened["retry_count"] == 2
    assert hardened["thread_turn_count"] == 12
    assert hardened["model_id"] == "example-model"
    assert hardened["tool_sequence"][1]["kind"] == "file_read"
    assert hardened["tool_sequence"][0]["kind"].startswith("tool_")
    assert "latency_ms" not in hardened["tool_sequence"][0]
    error = hardened["tool_sequence"][0]["error_class"]
    assert OPENAI_KEY not in error
    assert POSIX_PATH not in error
    assert "Traceback" not in error


def test_default_redact_scrubs_secrets_from_shareable_payload_and_rehashes():
    envelope = redactor.redact(_clip(turns=[
        {"index": 1, "role": "user", "content": f"Use {OPENAI_KEY} and {JWT}."},
        {"index": 2, "role": "assistant", "content": f"Authorization: {BEARER}"},
    ]))
    _validator().validate(envelope)
    rendered = json.dumps(envelope)
    assert OPENAI_KEY not in rendered
    assert JWT not in rendered
    assert "Bearer " not in rendered
    assert envelope["payload"]["redacted_spans"] >= 1
    assert envelope["payload_sha256"] == redactor.payload_sha256(envelope["payload"])
    assert envelope["payload"]["turns"][0]["content"].startswith("Use ")


def test_default_redact_scrubs_mechanics_locators_and_keeps_benign_fields():
    envelope = redactor.redact(_clip(
        scope_tier="mechanics-only",
        policy=_policy(),
        mechanics={
            "dropped_constraints": ["constraint_1"],
            "tool_sequence": [{
                "step": 1,
                "kind": "file_read",
                "status": "error",
                "error_class": f"open {POSIX_PATH} for {EMAIL} at {IPV4}",
            }],
            "retry_count": 1,
            "model_id": "example-model",
            "client_version": "0.1.0",
            "thread_turn_count": 12,
            "compaction_count": 1,
            "approx_context_tokens": 2400,
            "constraint_age_turns": 4,
        },
    ))
    _validator().validate(envelope)
    rendered = json.dumps(envelope)
    assert POSIX_PATH not in rendered
    assert EMAIL not in rendered
    assert IPV4 not in rendered
    mechanics = envelope["mechanics"]
    assert mechanics["tool_sequence"][0]["kind"] == "file_read"
    assert mechanics["tool_sequence"][0]["status"] == "error"
    assert mechanics["retry_count"] == 1
    assert mechanics["model_id"] == "example-model"
    assert mechanics["client_version"] == "0.1.0"
    assert mechanics["thread_turn_count"] == 12
    assert mechanics["approx_context_tokens"] == 2400
    assert envelope["payload"] == "[REDACTED_AT_BOUNDARY]"


def test_default_redact_leaves_benign_shareable_clip_unchanged():
    envelope = redactor.redact(_clip())
    _validator().validate(envelope)
    assert envelope["payload"]["turns"][0]["content"] == "Please keep the report under 40 lines."
    assert envelope["payload"]["turns"][1]["content"] == "Wrote 80 lines and dropped the limit."
    assert envelope["payload"]["summary"] == "A short failure clip"
    assert envelope["payload"]["redacted_spans"] == 0
    assert envelope["mechanics"]["tool_sequence"][0]["kind"] == "file_read"
    assert envelope["mechanics"]["model_id"] == "example-model"


def test_harden_opt_in_scrubs_payload_pii_and_hashes_custom_tools():
    envelope = redactor.redact(_clip(
        mechanics={
            "dropped_constraints": ["constraint_1"],
            "tool_sequence": [{
                "step": 1,
                "kind": "acme_payroll_mcp",
                "status": "error",
                "error_class": STACK,
            }],
            "retry_count": 0,
            "model_id": "example-model",
            "client_version": "0.1.0",
        },
        turns=[
            {"index": 1, "role": "user", "content": f"Mail {EMAIL} about {POSIX_PATH}."},
            {"index": 2, "role": "assistant", "content": f"Called {CRED_URL}."},
        ],
    ), harden=True)
    _validator().validate(envelope)
    rendered = json.dumps(envelope)
    assert EMAIL not in rendered
    assert POSIX_PATH not in rendered
    assert "s3cret" not in rendered
    assert OPENAI_KEY not in rendered
    assert envelope["mechanics"]["tool_sequence"][0]["kind"].startswith("tool_")
    assert "acme_payroll_mcp" not in rendered
    assert envelope["payload_sha256"] == redactor.payload_sha256(envelope["payload"])


def test_default_redact_does_not_hash_custom_tool_names():
    envelope = redactor.redact(_clip(mechanics={
        "dropped_constraints": ["constraint_1"],
        "tool_sequence": [{"step": 1, "kind": "acme_payroll_mcp", "status": "ok"}],
        "retry_count": 0,
        "model_id": "example-model",
        "client_version": "0.1.0",
    }))
    _validator().validate(envelope)
    assert envelope["mechanics"]["tool_sequence"][0]["kind"] == "acme_payroll_mcp"


def test_nested_json_secret_in_error_class_is_removed_from_mechanics_only_export():
    nested = json.dumps({"headers": {"authorization": BEARER}, "path": POSIX_PATH})
    envelope = redactor.redact(_clip(
        scope_tier="mechanics-only",
        mechanics={
            "dropped_constraints": ["constraint_1"],
            "tool_sequence": [{
                "step": 1,
                "kind": "http",
                "status": "error",
                "error_class": nested[:128],
            }],
            "retry_count": 0,
            "model_id": "example-model",
            "client_version": "0.1.0",
        },
    ))
    _validator().validate(envelope)
    rendered = json.dumps(envelope)
    assert "Bearer " not in rendered
    assert POSIX_PATH not in rendered
    assert envelope["mechanics"]["tool_sequence"][0]["kind"] == "http"


def test_pem_block_in_payload_and_query_string_are_removed():
    envelope = redactor.redact(_clip(
        summary=f"Leaked key material\n{PEM}",
        turns=[
            {"index": 1, "role": "user", "content": f"GET {QUERY_URL}"},
            {"index": 2, "role": "assistant", "content": "The request failed."},
        ],
    ))
    _validator().validate(envelope)
    rendered = json.dumps(envelope)
    assert "BEGIN PRIVATE KEY" not in rendered
    assert "supersecretvalue" not in rendered
    assert envelope["payload_sha256"] == redactor.payload_sha256(envelope["payload"])


def test_existing_span_redaction_and_drift_hash_still_hold():
    envelope = redactor.redact(_clip(
        turns=[
            {"index": 1, "role": "user", "content": "token SECRET value"},
            {"index": 2, "role": "assistant", "content": "Wrote 80 lines and dropped the limit."},
        ],
        redact_spans=[{"turn_index": 1, "start": 6, "end": 12}],
    ))
    assert envelope["payload"]["turns"][0]["content"] == "token [REDACTED] value"
    drift = _load("examples/drift-clip.json")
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
    assert reproduced["payload_sha256"] == drift["payload_sha256"]


def test_redactor_cli_harden_flag(tmp_path):
    path = tmp_path / "candidate.json"
    path.write_text(json.dumps(_clip(
        scope_tier="mechanics-only",
        mechanics={
            "dropped_constraints": ["constraint_1"],
            "tool_sequence": [{
                "step": 1,
                "kind": "acme_payroll_mcp",
                "status": "error",
                "error_class": STACK,
            }],
            "retry_count": 0,
            "model_id": "example-model",
            "client_version": "0.1.0",
        },
    )), encoding="utf-8")
    proc = subprocess.run(
        [sys.executable, str(ROOT / "reference" / "redactor.py"), "--harden", str(path)],
        check=False, capture_output=True, text=True,
    )
    assert proc.returncode == 0, proc.stderr
    envelope = json.loads(proc.stdout)
    _validator().validate(envelope)
    assert envelope["mechanics"]["tool_sequence"][0]["kind"].startswith("tool_")
    assert OPENAI_KEY not in proc.stdout
    assert POSIX_PATH not in proc.stdout


@pytest.mark.parametrize("benign", [
    "example-model",
    "constraint_dropped",
    "file_read",
    "0.1.0",
    "Please keep the report under 40 lines.",
    "constraint_length_limit",
])
def test_benign_mechanics_strings_are_not_flagged(benign):
    assert redactor.find_leaks(benign, url_mode="all") == []
    assert redactor.scrub_text(benign, url_mode="all") == benign
