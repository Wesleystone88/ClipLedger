#!/usr/bin/env python3
"""Reference client-side redactor for ClipLedger envelopes.

Splits failure mechanics from user payload before anything is packaged
(SPEC section 6, Invariant 4). Emits one object that validates against
schemas/clip-envelope.json:

  - ``mechanics-only``, including a tainted window the user elects to
    export that way: ``payload`` is exactly ``"[REDACTED_AT_BOUNDARY]"``,
    ``payload_sha256`` is null, and ``provenance`` is null. Context-pressure
    counts on ``mechanics`` (thread_turn_count, compaction_count,
    approx_context_tokens, constraint_age_turns) are preserved.
  - ``clip-shareable`` and ``attributed-open``: requested spans and private
    references are removed, then ``payload_sha256`` is the SHA-256 of the
    RFC 8785 canonical JSON of ``payload``. A private connector output is
    replaced with ``[REDACTED_CONNECTOR: <name>]`` and browser state with
    ``[REDACTED_BROWSER_STATE]``.

The redactor runs the taint gate on what remains and refuses to emit an
envelope when that gate does not pass. A candidate ``handoff`` (or
``delegated_from`` when ``handoff`` is omitted) is part of that gate and
is copied onto the envelope: delegation provenance stays on a
mechanics-only export, separate from authorship ``provenance``. It does
not contact the network.

Candidate JSON includes the envelope fields (``clip_id``, ``captured_at``,
``scope_tier``, ``window``, ``mechanics``, optional ``provenance``), the
user turns (``summary``, ``turns``), redaction instructions
(``redact_spans``, ``redact_texts``, per-reference ``redact`` / ``markers``),
and the same ``policy`` / ``references`` object ``taint_check.py`` reads.

Usage: python3 reference/redactor.py candidate.json
"""
import hashlib, json, pathlib, re, sys
import jsonschema

import taint_check

ROOT = pathlib.Path(__file__).resolve().parent.parent
_ENVELOPE = json.loads((ROOT / "schemas" / "clip-envelope.json").read_text())
_ENVELOPE_VALIDATOR = jsonschema.Draft202012Validator(
    _ENVELOPE, format_checker=jsonschema.Draft202012Validator.FORMAT_CHECKER)

REDACTED_PAYLOAD = "[REDACTED_AT_BOUNDARY]"
SPAN_MARKER = "[REDACTED]"
BROWSER_STUB = "[REDACTED_BROWSER_STATE]"
CONNECTOR_NAME = re.compile(r"^[a-z0-9_-]{1,64}$")
WINDOW_KEYS = (
    "turns_included", "turn_ids", "includes_tool_trace",
    "trigger", "failure_tag", "out_of_window_dropped",
    "run_kind", "tool_steps_included",
)
MECHANICS_KEYS = (
    "dropped_constraints", "tool_sequence", "retry_count", "model_id", "client_version",
    "thread_turn_count", "compaction_count", "approx_context_tokens", "constraint_age_turns",
)
PROVENANCE_KEYS = ("author_id", "license", "signature", "public_key", "signed_at")
PROVENANCE_OPTIONAL = ("key_id",)
AGENTIC_RUNS = {"routine_wake", "background_run"}


class Rejection(Exception):
    """The client boundary refused to package this clip."""

    def __init__(self, blocked_by_invariant, problems):
        self.blocked_by_invariant = blocked_by_invariant
        self.problems = list(problems)
        super().__init__(f"{blocked_by_invariant}: {'; '.join(self.problems)}")


def canonical_json(value):
    """RFC 8785 canonical JSON for the strings, integers, arrays, and objects we emit."""
    text = json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
    return text.replace("\u2028", "\\u2028").replace("\u2029", "\\u2029")


def payload_sha256(payload):
    """Lowercase hex SHA-256 of the canonical JSON of an object payload."""
    return hashlib.sha256(canonical_json(payload).encode("utf-8")).hexdigest()


def redact(candidate):
    """Return a schema-valid envelope, or raise ``Rejection``."""
    if not isinstance(candidate, dict):
        raise Rejection("client-side-redaction", ["candidate must be an object"])
    scope = candidate.get("scope_tier")
    if scope not in ("mechanics-only", "clip-shareable", "attributed-open"):
        raise Rejection("default-private", [f"scope_tier {scope!r} cannot be packaged"])
    window = candidate.get("window") if isinstance(candidate.get("window"), dict) else {}
    turns = candidate.get("turns")
    if turns is not None and (
        not isinstance(turns, list) or window.get("turns_included") != len(turns)
    ):
        raise Rejection("bounded-window", ["turns_included does not match the turn list"])

    if scope == "mechanics-only":
        return _mechanics_only(candidate, turns or [])
    return _shareable(candidate, scope, turns)


def _mechanics_only(candidate, turns):
    result = taint_check.evaluate(_gate_input(candidate, "mechanics-only", set()))
    if not result["passed"]:
        raise Rejection(result["blocked_by_invariant"], result["problems"])
    _reject_payload_in_mechanics(candidate, result["resolved"], turns)
    return _envelope(candidate, result["taint_check"], REDACTED_PAYLOAD, None, None)


def _agentic_zero_turn(window):
    return window.get("turns_included") == 0 and window.get("run_kind") in AGENTIC_RUNS


def _shareable(candidate, scope, turns):
    window = candidate.get("window") if isinstance(candidate.get("window"), dict) else {}
    if not isinstance(turns, list) or (len(turns) == 0 and not _agentic_zero_turn(window)):
        raise Rejection("bounded-window", ["a shareable clip needs the selected turns"])
    requested = _requested_redactions(candidate)
    needles_by_id, stubs_by_id = _needles_for(candidate, requested)
    redacted_turns, span_count = _redact_turns(
        turns,
        candidate.get("redact_spans") or [],
        candidate.get("redact_texts") or [],
        needles_by_id,
        stubs_by_id,
    )
    summary, summary_spans = _redact_summary(
        candidate.get("summary"),
        candidate.get("redact_texts") or [],
        needles_by_id,
        stubs_by_id,
    )
    span_count += summary_spans
    joined = "\n".join(turn["content"] for turn in redacted_turns)
    if summary:
        joined = joined + "\n" + summary
    still_present = {
        ref_id for ref_id, needles in needles_by_id.items()
        if any(_needle_remains(joined, needle, stubs_by_id.get(ref_id, SPAN_MARKER)) for needle in needles)
    }
    requested -= still_present
    result = taint_check.evaluate(_gate_input(candidate, scope, requested))
    if not result["passed"]:
        raise Rejection(result["blocked_by_invariant"], result["problems"])
    _reject_payload_in_mechanics(candidate, result["resolved"], turns)
    payload = {"turns": redacted_turns, "redacted_spans": span_count}
    if summary is not None:
        payload["summary"] = summary
    provenance = _provenance(scope, candidate.get("provenance"))
    return _envelope(candidate, result["taint_check"], payload, payload_sha256(payload), provenance)


def _gate_input(candidate, export_tier, redacted_ids):
    gate = {
        "policy": candidate.get("policy"),
        "window": candidate.get("window"),
        "references": candidate.get("references") or [],
        "redacted_ids": sorted(redacted_ids),
        "export_tier": export_tier,
        "tier_changes": candidate.get("tier_changes") or [],
    }
    if "handoff" in candidate:
        gate["handoff"] = candidate.get("handoff")
    elif "delegated_from" in candidate:
        gate["delegated_from"] = candidate.get("delegated_from")
    return gate


def _requested_redactions(candidate):
    requested = set(candidate.get("redacted_ids") or [])
    for ref in candidate.get("references") or []:
        if isinstance(ref, dict) and ref.get("redact") is True:
            subject = ref.get("subject") if isinstance(ref.get("subject"), dict) else ref
            if isinstance(subject.get("id"), str):
                requested.add(subject["id"])
    return requested


def _needles_for(candidate, requested):
    """Map a redacted reference id to the strings that must leave the payload.

    The second map is the typed stub that replaces those strings. Connector
    and browser stubs name the integration and carry no message content.
    """
    needles, stubs = {}, {}
    for ref in candidate.get("references") or []:
        if not isinstance(ref, dict):
            continue
        subject = ref.get("subject") if isinstance(ref.get("subject"), dict) else ref
        ref_id = subject.get("id")
        if not isinstance(ref_id, str) or ref_id not in requested:
            continue
        found = []
        if ref_id:
            found.append(ref_id)
        for marker in ref.get("markers") or []:
            if isinstance(marker, str) and marker:
                found.append(marker)
        needles[ref_id] = found
        stubs[ref_id] = _stub_for(ref, subject)
    return needles, stubs


def _stub_for(ref, subject):
    kind = subject.get("kind") if isinstance(subject, dict) else None
    if kind == "browser-state":
        return BROWSER_STUB
    if kind == "connector-output":
        name = _connector_name(ref, subject if isinstance(subject, dict) else {})
        if name:
            return f"[REDACTED_CONNECTOR: {name}]"
        return "[REDACTED_CONNECTOR]"
    return SPAN_MARKER


def _connector_name(ref, subject):
    for candidate in (ref.get("connector"), subject.get("connector")):
        if isinstance(candidate, str) and CONNECTOR_NAME.fullmatch(candidate):
            return candidate
    ref_id = subject.get("id")
    if isinstance(ref_id, str) and CONNECTOR_NAME.fullmatch(ref_id):
        return ref_id
    return None


def _needle_remains(text, needle, stub):
    """True when ``needle`` is still visible outside an intentional stub."""
    if not needle:
        return False
    if stub and needle in stub:
        text = text.replace(stub, "")
    return needle in text


def _reject_payload_in_mechanics(candidate, resolved, turns):
    needles = [
        item["id"] for item in resolved
        if item.get("tier") == "private" and isinstance(item.get("id"), str)
    ]
    for ref in candidate.get("references") or []:
        if not isinstance(ref, dict):
            continue
        needles.extend(marker for marker in ref.get("markers") or [] if isinstance(marker, str) and marker)
    _reject_mechanics_leak(candidate.get("mechanics"), _turn_texts(turns), needles)


def _redact_summary(summary, texts, needles_by_id, stubs_by_id):
    if summary is None:
        return None, 0
    if not isinstance(summary, str):
        raise Rejection("client-side-redaction", ["summary must be a string"])
    ranges = [span for text in texts if isinstance(text, str) for span in _find_ranges(summary, text, SPAN_MARKER)]
    ranges.extend(_needle_ranges(summary, needles_by_id, stubs_by_id))
    return _apply_ranges(summary, ranges)


def _redact_turns(turns, spans, texts, needles_by_id, stubs_by_id):
    by_index = {}
    for span in spans:
        if not isinstance(span, dict):
            raise Rejection("client-side-redaction", ["redact span must be an object"])
        index = span.get("turn_index", span.get("index"))
        by_index.setdefault(index, []).append(span)
    global_texts = [text for text in texts if isinstance(text, str)]
    cleaned = []
    total = 0
    seen_indexes = set()
    for turn in turns:
        if not isinstance(turn, dict):
            raise Rejection("client-side-redaction", ["turn must be an object"])
        index = turn.get("index")
        seen_indexes.add(index)
        content = turn.get("content")
        if not isinstance(content, str) or turn.get("role") not in ("user", "assistant", "tool", "system"):
            raise Rejection("client-side-redaction", [f"turn {index} is missing role or content"])
        ranges = []
        for span in by_index.get(index, []):
            start, end = span.get("start"), span.get("end")
            if isinstance(start, bool) or isinstance(end, bool) or not isinstance(start, int) or not isinstance(end, int):
                raise Rejection("client-side-redaction", [f"redact span on turn {index} is not a character range"])
            if not 0 <= start < end <= len(content):
                raise Rejection("client-side-redaction", [f"redact span on turn {index} is out of range"])
            ranges.append((start, end, SPAN_MARKER))
        for needle in global_texts:
            ranges.extend(_find_ranges(content, needle, SPAN_MARKER))
        ranges.extend(_needle_ranges(content, needles_by_id, stubs_by_id))
        content, count = _apply_ranges(content, ranges)
        total += count
        cleaned.append({"index": index, "role": turn["role"], "content": content})
    orphan = [index for index in by_index if index not in seen_indexes]
    if orphan:
        raise Rejection("client-side-redaction", [f"redact span does not match a turn: {orphan[0]!r}"])
    return cleaned, total


def _needle_ranges(content, needles_by_id, stubs_by_id):
    ranges = []
    for ref_id, group in needles_by_id.items():
        marker = stubs_by_id.get(ref_id, SPAN_MARKER)
        for needle in group:
            ranges.extend(_find_ranges(content, needle, marker))
    return ranges


def _find_ranges(content, needle, marker):
    if not needle:
        return []
    ranges = []
    start = 0
    while True:
        found = content.find(needle, start)
        if found < 0:
            return ranges
        ranges.append((found, found + len(needle), marker))
        start = found + len(needle)


def _apply_ranges(content, ranges):
    """Apply ``(start, end, marker)`` spans. Overlaps collapse into one span."""
    if not ranges:
        return content, 0
    merged = []
    for start, end, marker in sorted(ranges, key=lambda item: (item[0], item[1])):
        if merged and start <= merged[-1][1]:
            prev_start, prev_end, prev_marker = merged[-1]
            chosen = marker if prev_marker == SPAN_MARKER and marker != SPAN_MARKER else prev_marker
            merged[-1] = (prev_start, max(prev_end, end), chosen)
        else:
            merged.append((start, end, marker))
    pieces = []
    cursor = 0
    for start, end, marker in merged:
        pieces.append(content[cursor:start])
        pieces.append(marker)
        cursor = end
    pieces.append(content[cursor:])
    return "".join(pieces), len(merged)


def _turn_texts(turns):
    texts = []
    for turn in turns:
        if isinstance(turn, dict) and isinstance(turn.get("content"), str):
            texts.append(turn["content"])
    return texts


def _reject_mechanics_leak(mechanics, turn_texts, needles):
    blob = json.dumps(mechanics, ensure_ascii=False, sort_keys=True)
    leaked = [text for text in turn_texts if len(text) >= 8 and text in blob]
    leaked.extend(needle for needle in needles if needle and needle in blob)
    if leaked:
        raise Rejection("client-side-redaction", ["mechanics contain user payload or a private reference"])


def _provenance(scope, provenance):
    if provenance is None:
        if scope == "attributed-open":
            raise Rejection("client-side-redaction", ["attributed-open requires client-side provenance"])
        return None
    if not isinstance(provenance, dict):
        raise Rejection("client-side-redaction", ["provenance must be an object or null"])
    missing = [key for key in PROVENANCE_KEYS if key not in provenance]
    if missing:
        raise Rejection("client-side-redaction", [f"provenance is missing {', '.join(missing)}"])
    copied = {key: provenance[key] for key in PROVENANCE_KEYS}
    for key in PROVENANCE_OPTIONAL:
        if key in provenance:
            copied[key] = provenance[key]
    return copied


def _envelope_handoff(candidate):
    """Copy delegation provenance. Reference hops are lifted when the clip omits ``handoff``."""
    if "handoff" in candidate:
        raw = candidate.get("handoff")
    elif "delegated_from" in candidate:
        raw = candidate.get("delegated_from")
    else:
        raw = _reference_handoffs(candidate)
    if isinstance(raw, dict):
        raw = [raw]
    if isinstance(raw, list) and raw:
        return raw
    return None


def _reference_handoffs(candidate):
    lifted = []
    for ref in candidate.get("references") or []:
        if not isinstance(ref, dict):
            continue
        if "handoff" in ref:
            blob = ref.get("handoff")
        elif "delegated_from" in ref:
            blob = ref.get("delegated_from")
        else:
            continue
        if isinstance(blob, list):
            lifted.extend(blob)
        elif blob is not None:
            lifted.append(blob)
    return lifted or None


def _mechanics(candidate):
    """Copy structural mechanics, including context-pressure counts, and nothing else."""
    raw = candidate.get("mechanics")
    if not isinstance(raw, dict):
        return {}
    return {key: raw[key] for key in MECHANICS_KEYS if key in raw}


def _envelope(candidate, taint, payload, digest, provenance):
    window = candidate.get("window") if isinstance(candidate.get("window"), dict) else {}
    envelope = {
        "spec": "clipledger/0.1",
        "clip_id": candidate.get("clip_id"),
        "captured_at": candidate.get("captured_at"),
        "scope_tier": taint["effective_tier"],
        "taint_check": taint,
        "window": {key: window[key] for key in WINDOW_KEYS if key in window},
        "mechanics": _mechanics(candidate),
        "payload": payload,
        "payload_sha256": digest,
        "provenance": provenance,
    }
    handoff = _envelope_handoff(candidate)
    if handoff is not None:
        envelope["handoff"] = handoff
    errors = sorted(_ENVELOPE_VALIDATOR.iter_errors(envelope), key=lambda err: list(err.path))
    if errors:
        detail = "; ".join(err.message for err in errors[:3])
        raise Rejection("client-side-redaction", [f"envelope is not schema-valid: {detail}"])
    return envelope


if __name__ == "__main__":
    if len(sys.argv) != 2:
        print("usage: python3 reference/redactor.py candidate.json", file=sys.stderr)
        sys.exit(2)
    try:
        envelope = redact(json.loads(pathlib.Path(sys.argv[1]).read_text()))
    except Rejection as exc:
        print(json.dumps({
            "blocked_by_invariant": exc.blocked_by_invariant,
            "problems": exc.problems,
        }, indent=2))
        sys.exit(1)
    print(json.dumps(envelope, indent=2))
