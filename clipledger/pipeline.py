"""Package a recorded session into a clip, receipt, and optional ledger line.

Window bounding, taint, redaction, and ledger append reuse the reference
tools. Handoff records are attached before the gate so multi-bot taint
matches SPEC section 4.7. ``clip_builder.build`` does not currently copy
handoff onto the candidate, so this module drives the same helpers and
then calls ``redactor.redact``.
"""
from __future__ import annotations

import json

from clipledger._reference import load_reference, load_signer, schema_available
from clipledger.errors import ClipLedgerError
from clipledger.ledger import envelope_digest
from clipledger.policy import RANK, SHAREABLE, UPLOADABLE, strictest


def package_trace(
    trace,
    policy,
    *,
    destination=None,
    approve=False,
    on_taint=None,
    export_tier=None,
    clip_id=None,
    entry_id=None,
    recorded_at=None,
    strict_window=False,
    private_key=None,
    author_id=None,
    license=None,
    signed_at=None,
):
    """Run the client-side pipeline and return a clip_builder-shaped result."""
    load_reference()
    from clipledger import _reference

    builder = _reference.clip_builder
    redactor = _reference.redactor
    taint_check = _reference.taint_check

    try:
        builder._require_trace(trace)
    except builder.BuildError as exc:
        raise ClipLedgerError(str(exc)) from exc
    if not isinstance(policy, dict):
        raise ClipLedgerError("policy must be a JSON object")

    chosen_taint = on_taint if on_taint is not None else trace.get("on_taint", "policy")
    if chosen_taint not in builder.ON_TAINT:
        raise ClipLedgerError(f"on_taint must be one of {', '.join(builder.ON_TAINT)}")
    requested = export_tier if export_tier is not None else trace.get("export_tier", trace.get("scope_tier"))
    if requested == "private":
        requested_block = "private"
    elif requested is not None and requested not in UPLOADABLE:
        raise ClipLedgerError(f"export_tier {requested!r} cannot be packaged")
    else:
        requested_block = None

    try:
        ctx = {
            "clip_id": builder._mint("cl_", clip_id or trace.get("clip_id"), builder.CLIP_ID),
            "entry_id": builder._mint("le_", entry_id or trace.get("entry_id"), builder.ENTRY_ID),
            "recorded_at": recorded_at or trace.get("recorded_at") or trace["captured_at"],
            "destination": destination or trace.get("destination") or "local-preview",
            "approve": bool(approve),
        }
    except builder.BuildError as exc:
        raise ClipLedgerError(str(exc)) from exc

    if requested_block == "private":
        return builder._blocked(ctx, "default-private", ["export_tier 'private' cannot be packaged"])

    if schema_available():
        schema_errors = sorted(builder._POLICY_VALIDATOR.iter_errors(policy), key=lambda err: list(err.path))
        if schema_errors:
            return builder._blocked(
                ctx, "default-private",
                [f"scope policy is not schema-valid: {schema_errors[0].message}"],
            )

    probe = builder._probe_policy(policy, trace.get("tier_changes") or [])
    if probe is not None:
        return builder._blocked(ctx, probe["blocked_by_invariant"], probe["problems"])

    try:
        primary_kind, primary_id = builder._primary(trace, policy)
        bounded = builder._bound_window(trace, strict_window or bool(trace.get("strict_window")))
    except builder.BuildError as exc:
        raise ClipLedgerError(str(exc)) from exc
    if bounded["blocked"]:
        return builder._blocked(ctx, "bounded-window", bounded["problems"], bounded["dropped"])

    try:
        prepared = builder._prepare_subjects(
            trace, policy, bounded, (primary_kind, primary_id), ctx["recorded_at"],
        )
    except builder.BuildError as exc:
        raise ClipLedgerError(str(exc)) from exc
    if prepared["blocked"]:
        return builder._blocked(ctx, prepared["invariant"], prepared["problems"], bounded["dropped"])

    handoff = _kept_handoff(trace, bounded)
    plan = _plan(
        taint_check,
        prepared["eval_policy"],
        bounded["window"],
        prepared["references"],
        requested,
        chosen_taint,
        trace.get("tier_changes") or [],
        policy["taint_policy"]["private_ref_action"],
        handoff,
    )
    plan["policy"] = prepared["eval_policy"]
    if plan["action"] == "block":
        return builder._blocked(
            ctx, plan["blocked_by_invariant"], plan["problems"], bounded["dropped"],
        )
    if plan["action"] == "share":
        missing = builder.missing_redaction_material(
            prepared["references"],
            plan.get("redacted_ids") or [],
            trace.get("redact_texts") or [],
        )
        if missing:
            return builder._blocked(
                ctx, "client-side-redaction", missing, bounded["dropped"],
            )

    try:
        candidate = builder._candidate(trace, ctx, bounded, prepared["references"], plan)
    except builder.BuildError as exc:
        raise ClipLedgerError(str(exc)) from exc
    if handoff:
        candidate["handoff"] = handoff
        _apply_handoff_redaction(candidate, plan, handoff)

    pack_tier = candidate["scope_tier"]
    wants_attributed = pack_tier == "attributed-open" or requested == "attributed-open"
    wants_sign = bool(private_key) and pack_tier != "mechanics-only"
    if (wants_attributed or wants_sign) and pack_tier != "mechanics-only":
        candidate["scope_tier"] = "clip-shareable"

    try:
        envelope = redactor.redact(candidate)
    except redactor.Rejection as exc:
        return builder._blocked(ctx, exc.blocked_by_invariant, exc.problems, bounded["dropped"])

    if (wants_attributed or wants_sign) and envelope.get("scope_tier") != "mechanics-only":
        envelope = _sign_attributed(
            envelope,
            private_key=private_key,
            author_id=author_id,
            license=license,
            signed_at=signed_at or trace.get("captured_at"),
            provenance=trace.get("provenance"),
            upgrade=wants_attributed,
        )

    if isinstance(envelope.get("payload"), dict):
        if envelope.get("payload_sha256") != redactor.payload_sha256(envelope["payload"]):
            raise ClipLedgerError("payload_sha256 does not match the canonical payload")
    return _packaged(builder, ctx, envelope, bounded["dropped"])


def _kept_handoff(trace, bounded):
    hops = []
    kept_turns = {turn["id"] for turn in bounded["turns"]}
    kept_steps = {number for number, _step in bounded["steps"]}
    for hop in trace.get("handoff") or []:
        if not isinstance(hop, dict):
            hops.append(hop)
            continue
        turn_id = hop.get("turn_id")
        if turn_id and turn_id not in kept_turns:
            continue
        if "step" in hop and hop["step"] not in kept_steps:
            continue
        hops.append(_public_hop(hop))
    return hops


def _public_hop(hop):
    body = {
        "source_id": hop.get("source_id"),
        "source_scope_tier": hop.get("source_scope_tier"),
        "kind": hop.get("kind"),
        "taint_inherited": hop.get("taint_inherited"),
    }
    if "delegated_from" in hop:
        prior = hop["delegated_from"]
        if isinstance(prior, list):
            body["delegated_from"] = [_public_hop(item) if isinstance(item, dict) else item for item in prior]
        elif isinstance(prior, dict):
            body["delegated_from"] = _public_hop(prior)
        else:
            body["delegated_from"] = prior
    return body


def _plan(taint_check, eval_policy, window, references, requested, on_taint, tier_changes, action, handoff):
    def gate(export_tier, redacted_ids):
        candidate = {
            "policy": eval_policy,
            "window": window,
            "references": references,
            "redacted_ids": sorted(set(redacted_ids)),
            "export_tier": export_tier,
            "tier_changes": tier_changes,
        }
        if handoff:
            candidate["handoff"] = handoff
        return taint_check.evaluate(candidate)

    seen = gate(None, [])
    if not seen["passed"] and seen["blocked_by_invariant"] in ("no-silent-flips", "bounded-window"):
        return _plan_block(seen)
    private_items = [item for item in seen["resolved"] if item.get("tier") == "private"]
    primary = (eval_policy["subject"]["kind"], eval_policy["subject"]["id"])

    if requested == "mechanics-only" or (private_items and on_taint == "mechanics-only"):
        checked = gate("mechanics-only", [])
        if not checked["passed"]:
            return _plan_block(checked)
        return {"action": "mechanics", "redacted_ids": []}

    if private_items and (on_taint == "block" or action == "block-payload"):
        if not seen["passed"]:
            return _plan_block(seen)
        return {
            "action": "block",
            "blocked_by_invariant": "taint-propagation",
            "problems": ["private reference blocks payload upload"],
        }

    if private_items:
        if action != "redact-then-reevaluate" or on_taint != "policy":
            if not seen["passed"]:
                return _plan_block(seen)
            return {
                "action": "block",
                "blocked_by_invariant": "taint-propagation",
                "problems": ["private reference blocks payload upload"],
            }
        redacted = []
        primary_private = False
        for item in private_items:
            if (item.get("kind"), item.get("id")) == primary:
                primary_private = True
                continue
            if isinstance(item.get("id"), str) and item["id"]:
                redacted.append(item["id"])
        if primary_private or not redacted:
            if not seen["passed"]:
                return _plan_block(seen)
            return {
                "action": "block",
                "blocked_by_invariant": "taint-propagation",
                "problems": ["effective tier is private; payload upload is blocked"],
            }
        recomputed = gate(None, redacted)
        if not recomputed["passed"]:
            return _plan_block(recomputed)
        return _plan_from_tier(requested, recomputed, redacted)

    if not seen["passed"]:
        return _plan_block(seen)
    return _plan_from_tier(requested, seen, [])


def _plan_block(result):
    return {
        "action": "block",
        "blocked_by_invariant": result["blocked_by_invariant"],
        "problems": list(result["problems"]),
    }


def _plan_from_tier(requested, result, redacted_ids):
    computed = result["taint_check"]["effective_tier"]
    if computed not in UPLOADABLE:
        return {
            "action": "block",
            "blocked_by_invariant": "taint-propagation",
            "problems": [f"effective tier {computed!r} cannot be packaged"],
        }
    if requested is not None and RANK[requested] > RANK[computed]:
        return {
            "action": "block",
            "blocked_by_invariant": "no-silent-flips",
            "problems": [f"cannot raise effective tier {computed} to {requested}"],
        }
    # attributed-open is packaged as clip-shareable first, then signed.
    tier = requested or computed
    if tier == "attributed-open" and computed == "attributed-open":
        return {"action": "share", "tier": "attributed-open", "redacted_ids": list(redacted_ids)}
    if requested == "attributed-open" and computed in SHAREABLE:
        if RANK["attributed-open"] > RANK[computed]:
            return {
                "action": "block",
                "blocked_by_invariant": "no-silent-flips",
                "problems": [f"cannot raise effective tier {computed} to attributed-open"],
            }
    if tier == "mechanics-only":
        return {"action": "mechanics", "redacted_ids": []}
    if tier == "attributed-open":
        return {"action": "share", "tier": "attributed-open", "redacted_ids": list(redacted_ids)}
    return {"action": "share", "tier": tier, "redacted_ids": list(redacted_ids)}


def _apply_handoff_redaction(candidate, plan, handoff):
    redacted = set(plan.get("redacted_ids") or [])
    if redacted:
        candidate["redacted_ids"] = sorted(set(candidate.get("redacted_ids") or []) | redacted)
    del handoff


def _walk_hops(node):
    if isinstance(node, list):
        for item in node:
            yield from _walk_hops(item)
        return
    if not isinstance(node, dict):
        return
    yield node
    prior = node.get("delegated_from")
    if prior is not None:
        yield from _walk_hops(prior)


def _sign_attributed(envelope, *, private_key, author_id, license, signed_at, provenance, upgrade):
    current = provenance if isinstance(provenance, dict) else {}
    author_id = author_id or current.get("author_id")
    license = license or current.get("license")
    signed_at = signed_at or current.get("signed_at") or envelope.get("captured_at")
    if private_key is None and current.get("signature") and current.get("public_key"):
        signed = dict(envelope)
        if upgrade:
            signed["scope_tier"] = "attributed-open"
            signed["taint_check"] = dict(signed.get("taint_check") or {})
            signed["taint_check"]["effective_tier"] = "attributed-open"
        signed["provenance"] = {
            "author_id": current.get("author_id") or author_id,
            "license": current.get("license") or license,
            "signature": current["signature"],
            "public_key": current["public_key"],
            "signed_at": current.get("signed_at") or signed_at,
        }
        if current.get("key_id"):
            signed["provenance"]["key_id"] = current["key_id"]
        _verify_reused_provenance(signed)
        _validate_envelope(signed)
        return signed
    if private_key is None:
        raise ClipLedgerError("attributed-open requires a client-side Ed25519 private key")
    if not author_id or not license:
        raise ClipLedgerError("signing requires author_id and license")
    signer = load_signer()
    envelope = dict(envelope)
    envelope["scope_tier"] = "clip-shareable"
    try:
        signer.sign_envelope(
            envelope,
            private_key,
            author_id=author_id,
            license=license,
            signed_at=signed_at,
        )
    except signer.SignatureError as exc:
        raise ClipLedgerError(str(exc)) from exc
    if upgrade:
        envelope["scope_tier"] = "attributed-open"
        envelope["taint_check"] = dict(envelope["taint_check"])
        envelope["taint_check"]["effective_tier"] = "attributed-open"
    _validate_envelope(envelope)
    return envelope


def _verify_reused_provenance(envelope):
    """Fail closed unless a reused signature matches the final payload.

    Caller-supplied provenance is copied only after redaction. The signature
    MUST be checked against that final canonical payload. Missing crypto, a
    stale signature, or a payload that changed after signing all refuse the
    export instead of emitting an unverified attributed-open envelope.
    """
    try:
        signer = load_signer()
    except ClipLedgerError as exc:
        raise ClipLedgerError(
            "reused provenance signature cannot be verified; "
            "refusing attributed-open export"
        ) from exc
    payload = envelope.get("payload")
    if isinstance(payload, dict):
        load_reference()
        from clipledger import _reference
        digest = _reference.redactor.payload_sha256(payload)
        if envelope.get("payload_sha256") != digest:
            envelope["payload_sha256"] = digest
    try:
        signer.verify_envelope(envelope)
    except signer.SignatureError as exc:
        raise ClipLedgerError(
            "reused provenance signature is not valid for the final payload: "
            f"{exc}"
        ) from exc


def _validate_envelope(envelope):
    if not schema_available():
        return
    load_reference()
    from clipledger._reference import repo_root
    import jsonschema

    schema = json.loads((repo_root() / "schemas" / "clip-envelope.json").read_text(encoding="utf-8"))
    validator = jsonschema.Draft202012Validator(
        schema, format_checker=jsonschema.Draft202012Validator.FORMAT_CHECKER,
    )
    errors = sorted(validator.iter_errors(envelope), key=lambda err: list(err.path))
    if errors:
        raise ClipLedgerError(f"envelope is not schema-valid: {errors[0].message}")


def _packaged(builder, ctx, envelope, dropped):
    exported = json.dumps(envelope, indent=2, ensure_ascii=False) + "\n"
    digest = envelope_digest(exported)
    if ctx["approve"]:
        receipt = builder._ledger_body(
            entry_type="export",
            clip_id=ctx["clip_id"],
            entry_id=ctx["entry_id"],
            recorded_at=ctx["recorded_at"],
            destination=ctx["destination"],
            scope_tier=envelope["scope_tier"],
            envelope_sha256=digest,
            payload_sha256=envelope["payload_sha256"],
            exported_bytes=exported,
            approved=True,
            blocked_by=None,
        )
        kind = "export"
        try:
            builder._require_ledger(receipt)
        except builder.BuildError as exc:
            raise ClipLedgerError(str(exc)) from exc
    else:
        receipt = {
            "spec": "clipledger/0.1",
            "receipt_kind": "preview",
            "clip_id": ctx["clip_id"],
            "recorded_at": ctx["recorded_at"],
            "destination": ctx["destination"],
            "scope_tier": envelope["scope_tier"],
            "envelope_sha256": digest,
            "payload_sha256": envelope["payload_sha256"],
            "exported_bytes": exported,
            "approved_by_user": False,
        }
        kind = "preview"
    return {
        "ok": True,
        "blocked_by_invariant": None,
        "problems": [],
        "envelope": envelope,
        "exported_bytes": exported,
        "envelope_sha256": digest,
        "receipt": receipt,
        "receipt_kind": kind,
        "dropped": dropped,
    }


def hop_markers(trace):
    """Collect quoted handoff text that must leave a redacted payload."""
    markers = []
    for hop in _walk_hops(trace.get("handoff") or []):
        if not isinstance(hop, dict):
            continue
        for marker in hop.get("markers") or []:
            if isinstance(marker, str) and marker:
                markers.append(marker)
        quoted = hop.get("quoted")
        if isinstance(quoted, str) and quoted:
            markers.append(quoted)
    return markers
