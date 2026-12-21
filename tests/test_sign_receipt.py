"""Tests for optional Ed25519 receipt signing and ledger verification."""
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
import sign_receipt  # noqa: E402
import verify_ledger  # noqa: E402

AUTHOR = "github:example"
LICENSE = "CC-BY-4.0"
SIGNED_AT = "2026-12-21T16:06:00Z"
FORMAT = jsonschema.Draft202012Validator.FORMAT_CHECKER


def _load(name):
    return json.loads((ROOT / name).read_text(encoding="utf-8"))


def _validator(name):
    return jsonschema.Draft202012Validator(_load(name), format_checker=FORMAT)


def _receipt():
    return _load("examples/drift-clip.json")


def _receipt_text():
    text = (ROOT / "examples" / "drift-clip.json").read_text(encoding="utf-8")
    if not text.endswith("\n"):
        text += "\n"
    return text


def _export(text=None, envelope=None, entry_id="le_sign01", prev=None):
    text = _receipt_text() if text is None else text
    envelope = json.loads(text) if envelope is None else envelope
    return {
        "spec": "clipledger/0.1",
        "entry_id": entry_id,
        "entry_type": "export",
        "clip_id": envelope["clip_id"],
        "recorded_at": "2026-12-21T16:06:10Z",
        "destination": "example-provider/clips",
        "scope_tier": envelope["scope_tier"],
        "envelope_sha256": hashlib.sha256(text.encode("utf-8")).hexdigest(),
        "payload_sha256": envelope["payload_sha256"],
        "exported_bytes": text,
        "approved_by_user": True,
        "revoked": False,
        "revoked_at": None,
        "blocked_by_invariant": None,
        "prev_entry_sha256": prev,
    }


def _blocked():
    return {
        "spec": "clipledger/0.1",
        "entry_id": "le_blk1",
        "entry_type": "blocked",
        "clip_id": "cl_blocked1",
        "recorded_at": "2026-12-21T16:00:00Z",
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


def _sign(envelope=None, private=None, public=None):
    if private is None:
        private, public = sign_receipt.generate_keypair()
    document = _receipt() if envelope is None else envelope
    sign_receipt.sign_envelope(
        document, private, author_id=AUTHOR, license=LICENSE, signed_at=SIGNED_AT,
    )
    return document, private, public


def _write(path, entries):
    path.write_bytes(sign_receipt.chain_bytes(entries))
    return path


def test_keygen_pem_and_raw_roundtrip(tmp_path):
    private, public = sign_receipt.generate_keypair()
    assert len(sign_receipt.seed_bytes(private)) == 32
    assert len(public) == 32
    assert sign_receipt.key_id_for(public) == hashlib.sha256(public).hexdigest()

    pem_private = tmp_path / "author.pem"
    pem_public = tmp_path / "author.pub"
    sign_receipt.write_private_key(pem_private, private, fmt="pem")
    sign_receipt.write_public_key(pem_public, public, fmt="pem")
    assert pem_private.read_bytes().startswith(b"-----BEGIN PRIVATE KEY-----")
    assert pem_public.read_bytes().startswith(b"-----BEGIN PUBLIC KEY-----")
    assert sign_receipt.public_bytes(sign_receipt.load_private_key(pem_private)) == public
    assert sign_receipt.load_public_key(pem_public) == public
    assert oct(pem_private.stat().st_mode & 0o777) == "0o600"

    raw_private = tmp_path / "seed.raw"
    raw_public = tmp_path / "pub.raw"
    sign_receipt.write_private_key(raw_private, private, fmt="raw")
    sign_receipt.write_public_key(raw_public, public, fmt="raw")
    assert raw_private.read_bytes() == sign_receipt.seed_bytes(private)
    assert raw_public.read_bytes() == public
    assert sign_receipt.public_bytes(sign_receipt.load_private_key(raw_private)) == public
    assert sign_receipt.load_public_key(raw_public) == public


def test_load_private_key_from_text_and_seed_public(tmp_path):
    private, public = sign_receipt.generate_keypair()
    seed = sign_receipt.seed_bytes(private)

    prefixed = tmp_path / "seed.txt"
    prefixed.write_text("ed25519:" + sign_receipt.b64url_encode(seed) + "\n", encoding="utf-8")
    assert sign_receipt.public_bytes(sign_receipt.load_private_key(prefixed)) == public

    hex_path = tmp_path / "seed.hex"
    hex_path.write_text(seed.hex() + "\n", encoding="utf-8")
    assert sign_receipt.public_bytes(sign_receipt.load_private_key(hex_path)) == public

    b64_path = tmp_path / "seed.b64"
    b64_path.write_text(sign_receipt.b64url_encode(seed) + "\n", encoding="utf-8")
    assert sign_receipt.public_bytes(sign_receipt.load_private_key(b64_path)) == public

    combined = tmp_path / "seed.raw64"
    combined.write_bytes(seed + public)
    assert sign_receipt.public_bytes(sign_receipt.load_private_key(combined)) == public

    mismatched = tmp_path / "bad.raw64"
    mismatched.write_bytes(seed + bytes(32))
    with pytest.raises(sign_receipt.SignatureError, match="public half"):
        sign_receipt.load_private_key(mismatched)

    text_public = tmp_path / "pub.txt"
    text_public.write_text(sign_receipt.format_public_key(public) + "\n", encoding="utf-8")
    assert sign_receipt.load_public_key(text_public) == public
    assert sign_receipt.load_public_key(public.hex()) == public


def test_two_keygens_differ_and_signing_is_deterministic():
    first, _public_a = sign_receipt.generate_keypair()
    second, _public_b = sign_receipt.generate_keypair()
    assert sign_receipt.public_bytes(first) != sign_receipt.public_bytes(second)
    left, private, _public = _sign()
    right, _, _ = _sign(envelope=_receipt(), private=private, public=sign_receipt.public_bytes(private))
    assert left["provenance"]["signature"] == right["provenance"]["signature"]
    assert left["provenance"]["key_id"] == right["provenance"]["key_id"]
    assert not sign_receipt.signing_message(
        left["clip_id"], left["captured_at"], AUTHOR, LICENSE, left["payload_sha256"], SIGNED_AT,
    ).endswith(b"\n")


def test_sign_receipt_is_schema_valid_and_verifies():
    document, _private, public = _sign()
    _validator("schemas/clip-envelope.json").validate(document)
    assert document["scope_tier"] == "clip-shareable"
    assert document["payload_sha256"] == redactor.payload_sha256(document["payload"])
    assert document["payload_sha256"] == _receipt()["payload_sha256"]
    assert document["provenance"]["author_id"] == AUTHOR
    assert document["provenance"]["public_key"] == sign_receipt.format_public_key(public)
    assert document["provenance"]["key_id"] == sign_receipt.key_id_for(public)
    sign_receipt.verify_envelope(document)
    sign_receipt.verify_envelope(document, public_key=public)


def test_verify_rejects_tampered_payload_and_stale_signature():
    document, _private, public = _sign()
    document["payload"]["turns"][0]["content"] += " "
    with pytest.raises(sign_receipt.SignatureError, match="payload_sha256 does not match"):
        sign_receipt.verify_envelope(document, public_key=public)

    document["payload_sha256"] = redactor.payload_sha256(document["payload"])
    with pytest.raises(sign_receipt.SignatureError, match="not valid"):
        sign_receipt.verify_envelope(document, public_key=public)


def test_verify_rejects_wrong_key_and_key_id_mismatch():
    document, _private, _public = _sign()
    _other, wrong = sign_receipt.generate_keypair()
    with pytest.raises(sign_receipt.SignatureError, match="expected key"):
        sign_receipt.verify_envelope(document, public_key=wrong)

    document["provenance"]["key_id"] = "0" * 64
    with pytest.raises(sign_receipt.SignatureError, match="key_id"):
        sign_receipt.verify_envelope(document)

    document, _private, _public = _sign()
    document["provenance"]["license"] = "CC0-1.0"
    with pytest.raises(sign_receipt.SignatureError, match="not valid"):
        sign_receipt.verify_envelope(document)


def test_refuses_mechanics_only_and_missing_author():
    mechanics = _load("examples/mechanics-only.json")
    private, _public = sign_receipt.generate_keypair()
    with pytest.raises(sign_receipt.SignatureError, match="object payload"):
        sign_receipt.sign_envelope(
            mechanics, private, author_id=AUTHOR, license=LICENSE, signed_at=SIGNED_AT,
        )
    with pytest.raises(sign_receipt.SignatureError, match="non-empty"):
        sign_receipt.sign_envelope( _receipt(), private)


def test_unicode_payload_roundtrip():
    document = _receipt()
    document["payload"]["turns"][0]["content"] += " café \u2028"
    document, _private, public = _sign(document)
    assert "café" in document["payload"]["turns"][0]["content"]
    sign_receipt.verify_envelope(document, public_key=public)
    assert document["payload_sha256"] == redactor.payload_sha256(document["payload"])


def test_attributed_example_matches_spec_signing_input():
    document = _load("examples/attributed-clip.json")
    provenance = document["provenance"]
    message = "\n".join([
        "clipledger/0.1",
        document["clip_id"],
        document["captured_at"],
        provenance["author_id"],
        provenance["license"],
        document["payload_sha256"],
        provenance["signed_at"],
    ]).encode("utf-8")
    assert sign_receipt.signing_message(
        document["clip_id"],
        document["captured_at"],
        provenance["author_id"],
        provenance["license"],
        document["payload_sha256"],
        provenance["signed_at"],
    ) == message
    assert redactor.payload_sha256(document["payload"]) == document["payload_sha256"]
    sign_receipt.verify_envelope(document)
    public = sign_receipt.decode_prefixed(provenance["public_key"], 32, "public_key")
    sign_receipt.verify_envelope(document, public_key=public)
    flipped = dict(provenance)
    flipped["signature"] = provenance["signature"][:-1] + (
        "A" if not provenance["signature"].endswith("A") else "B"
    )
    tampered = dict(document)
    tampered["provenance"] = flipped
    with pytest.raises(sign_receipt.SignatureError, match="not valid"):
        sign_receipt.verify_envelope(tampered)


def _revocation(clip_id, revokes="le_exp1"):
    return {
        "spec": "clipledger/0.1",
        "entry_id": "le_rev1",
        "entry_type": "revocation",
        "clip_id": clip_id,
        "recorded_at": "2026-12-21T17:00:00Z",
        "destination": "example-provider/clips",
        "scope_tier": "clip-shareable",
        "envelope_sha256": None,
        "payload_sha256": None,
        "exported_bytes": None,
        "approved_by_user": True,
        "revoked": True,
        "revoked_at": "2026-12-21T17:00:00Z",
        "revocation_reason": "Changed my mind",
        "revokes_entry_id": revokes,
        "blocked_by_invariant": None,
        "prev_entry_sha256": None,
    }


def test_signed_ledger_verifies_and_unsigned_example_stays_valid(tmp_path):
    private, public = sign_receipt.generate_keypair()
    export = _export(entry_id="le_exp1")
    entries = [_blocked(), export, _revocation(export["clip_id"])]
    sign_receipt.sign_ledger(
        entries, private, author_id=AUTHOR, license=LICENSE, signed_at=SIGNED_AT,
    )
    path = _write(tmp_path / "signed.jsonl", entries)
    for line in path.read_text(encoding="utf-8").splitlines():
        _validator("schemas/ledger-entry.json").validate(json.loads(line))
    count, problems = verify_ledger.verify(path, verify_sigs=True, public_key=public)
    assert problems == []
    assert count == 3
    lines = path.read_bytes().splitlines()
    assert json.loads(lines[0])["entry_type"] == "blocked"
    assert json.loads(lines[0])["prev_entry_sha256"] is None
    assert json.loads(lines[1])["prev_entry_sha256"] == hashlib.sha256(lines[0]).hexdigest()
    assert json.loads(lines[2])["entry_type"] == "revocation"
    assert json.loads(lines[2])["revokes_entry_id"] == "le_exp1"
    assert json.loads(lines[2])["prev_entry_sha256"] == hashlib.sha256(lines[1]).hexdigest()
    embedded = json.loads(json.loads(lines[1])["exported_bytes"])
    _validator("schemas/clip-envelope.json").validate(embedded)
    assert embedded["provenance"]["key_id"] == sign_receipt.key_id_for(public)
    assert hashlib.sha256(
        json.loads(lines[1])["exported_bytes"].encode("utf-8")
    ).hexdigest() == json.loads(lines[1])["envelope_sha256"]

    example = ROOT / "examples" / "ledger.jsonl"
    count, problems = verify_ledger.verify(example)
    assert problems == []
    assert count == 3
    count, problems = verify_ledger.verify(example, verify_sigs=True)
    assert problems == []
    assert count == 3


def test_verify_sigs_rejects_tampered_payload_and_wrong_key(tmp_path):
    private, public = sign_receipt.generate_keypair()
    entries = [_export()]
    sign_receipt.sign_ledger(
        entries, private, author_id=AUTHOR, license=LICENSE, signed_at=SIGNED_AT,
    )
    honest = _write(tmp_path / "honest.jsonl", entries)
    _other, wrong = sign_receipt.generate_keypair()
    _count, problems = verify_ledger.verify(honest, verify_sigs=True, public_key=wrong)
    assert any("expected key" in problem for problem in problems)
    _count, problems = verify_ledger.verify(honest, verify_sigs=True, public_key=public)
    assert problems == []

    envelope = json.loads(entries[0]["exported_bytes"])
    envelope["payload"]["turns"][0]["content"] += " tampered"
    rendered = sign_receipt.render_receipt(envelope)
    entries[0]["exported_bytes"] = rendered
    entries[0]["envelope_sha256"] = hashlib.sha256(rendered.encode("utf-8")).hexdigest()
    tampered = _write(tmp_path / "tampered.jsonl", entries)
    _count, structural = verify_ledger.verify(tampered)
    assert structural == []
    _count, problems = verify_ledger.verify(tampered, verify_sigs=True, public_key=public)
    assert any("payload_sha256 does not match" in problem for problem in problems)


def test_cli_keygen_sign_and_verify(tmp_path):
    private = tmp_path / "author.pem"
    public = tmp_path / "author.pub"
    script = ROOT / "reference" / "sign_receipt.py"
    keygen = subprocess.run(
        [sys.executable, str(script), "keygen", "--private", str(private), "--public", str(public)],
        check=False, capture_output=True, text=True,
    )
    assert keygen.returncode == 0, keygen.stderr
    assert "public_key: ed25519:" in keygen.stdout
    assert "key_id:" in keygen.stdout

    signed = tmp_path / "signed.json"
    sign = subprocess.run(
        [
            sys.executable, str(script), "sign", str(ROOT / "examples" / "drift-clip.json"),
            "--private-key", str(private),
            "--author-id", AUTHOR,
            "--license", LICENSE,
            "--signed-at", SIGNED_AT,
            "--out", str(signed),
        ],
        check=False, capture_output=True, text=True,
    )
    assert sign.returncode == 0, sign.stderr
    verified = subprocess.run(
        [sys.executable, str(script), "verify", str(signed), "--public-key", str(public)],
        check=False, capture_output=True, text=True,
    )
    assert verified.returncode == 0, verified.stderr
    assert "signature OK" in verified.stdout

    document = json.loads(signed.read_text(encoding="utf-8"))
    document["payload"]["summary"] += " edited"
    signed.write_text(json.dumps(document), encoding="utf-8")
    rejected = subprocess.run(
        [sys.executable, str(script), "verify", str(signed), "--public-key", str(public)],
        check=False, capture_output=True, text=True,
    )
    assert rejected.returncode == 1
    assert "payload_sha256" in rejected.stdout

    raw_private = tmp_path / "seed.raw"
    raw_public = tmp_path / "pub.raw"
    raw_keygen = subprocess.run(
        [
            sys.executable, str(script), "keygen",
            "--format", "raw",
            "--private", str(raw_private),
            "--public", str(raw_public),
        ],
        check=False, capture_output=True, text=True,
    )
    assert raw_keygen.returncode == 0, raw_keygen.stderr
    assert len(raw_private.read_bytes()) == 32
    assert len(raw_public.read_bytes()) == 32


def test_cli_signs_a_ledger_and_unsigned_ledger_still_verifies(tmp_path):
    private = tmp_path / "author.pem"
    public = tmp_path / "author.pub"
    script = ROOT / "reference" / "sign_receipt.py"
    subprocess.run(
        [sys.executable, str(script), "keygen", "--private", str(private), "--public", str(public)],
        check=True, capture_output=True, text=True,
    )
    draft = tmp_path / "draft.jsonl"
    draft.write_bytes(sign_receipt.chain_bytes([_blocked(), _export(entry_id="le_exp1")]))
    signed = tmp_path / "signed.jsonl"
    sign = subprocess.run(
        [
            sys.executable, str(script), "sign", str(draft),
            "--private-key", str(private),
            "--author-id", AUTHOR,
            "--license", LICENSE,
            "--signed-at", SIGNED_AT,
            "--out", str(signed),
        ],
        check=False, capture_output=True, text=True,
    )
    assert sign.returncode == 0, sign.stderr
    verified = subprocess.run(
        [sys.executable, str(script), "verify", str(signed), "--public-key", str(public)],
        check=False, capture_output=True, text=True,
    )
    assert verified.returncode == 0, verified.stderr
    assert "signatures OK" in verified.stdout

    unsigned = subprocess.run(
        [sys.executable, str(script), "verify", str(ROOT / "examples" / "ledger.jsonl")],
        check=False, capture_output=True, text=True,
    )
    assert unsigned.returncode == 1
    assert "not signed" in unsigned.stdout

    ledger = subprocess.run(
        [
            sys.executable, str(ROOT / "reference" / "verify_ledger.py"),
            "--verify-sigs",
            "--summary",
            str(ROOT / "examples" / "ledger.jsonl"),
        ],
        check=False, capture_output=True, text=True,
    )
    assert ledger.returncode == 0, ledger.stderr
    assert "3 entries OK" in ledger.stdout
    assert "receipts: 0 active, 1 revoked, 1 blocked" in ledger.stdout
    assert "revoked: le_0001" in ledger.stdout
    assert "blocked: le_0002" in ledger.stdout

    checked = subprocess.run(
        [
            sys.executable, str(ROOT / "reference" / "verify_ledger.py"),
            "--verify-sigs",
            "--public-key", str(public),
            str(signed),
        ],
        check=False, capture_output=True, text=True,
    )
    assert checked.returncode == 0, checked.stdout
