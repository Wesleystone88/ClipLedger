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

Default ``redact(candidate)`` keeps the previous envelope bytes for
inputs that already follow SPEC 6.2. High-confidence secrets in payload
text (API keys, JWTs, PEM blocks, Bearer credentials, URL userinfo) are
scrubbed. Mechanics strings are scrubbed for those secrets plus emails,
phone numbers, IP addresses, absolute paths, and internal hostnames.
``harden=True`` is opt-in side-channel hardening (SPEC 3.5): recursive
PII scrubbing, error and traceback sanitization, custom tool-name
hashing, and omission of exact latency fields. Hardening runs before
the envelope is returned, so a later preview still hashes the bytes
that would be sent.

Helpers ``find_leaks``, ``scrub_text``, ``scrub_value``,
``sanitize_error``, ``bucket_latency``, ``normalize_tool_name``, and
``harden_mechanics`` are usable on their own.

Candidate JSON includes the envelope fields (``clip_id``, ``captured_at``,
``scope_tier``, ``window``, ``mechanics``, optional ``provenance``), the
user turns (``summary``, ``turns``), redaction instructions
(``redact_spans``, ``redact_texts``, per-reference ``redact`` / ``markers``),
and the same ``policy`` / ``references`` object ``taint_check.py`` reads.

Usage: python3 reference/redactor.py [--harden] candidate.json
"""
import hashlib, json, math, pathlib, re, sys
import jsonschema

import taint_check

ROOT = pathlib.Path(__file__).resolve().parent.parent
_ENVELOPE = json.loads((ROOT / "schemas" / "clip-envelope.json").read_text())
_ENVELOPE_VALIDATOR = jsonschema.Draft202012Validator(
    _ENVELOPE, format_checker=jsonschema.Draft202012Validator.FORMAT_CHECKER)

REDACTED_PAYLOAD = "[REDACTED_AT_BOUNDARY]"
SPAN_MARKER = "[REDACTED]"
SECRET_MARKER = "[REDACTED_SECRET]"
PEM_MARKER = "[REDACTED_PEM]"
EMAIL_MARKER = "[REDACTED_EMAIL]"
PHONE_MARKER = "[REDACTED_PHONE]"
IP_MARKER = "[REDACTED_IP]"
PATH_MARKER = "[REDACTED_PATH]"
URL_MARKER = "[REDACTED_URL]"
HOST_MARKER = "[REDACTED_HOST]"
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
PUBLIC_TOOL_KINDS = {
    "file_read", "file_write", "edit", "shell", "search", "browser",
    "connector", "memory_read", "memory_write", "mcp_call", "http",
    "list_dir", "grep", "apply_patch",
}
LATENCY_KEYS = (
    "latency_ms", "duration_ms", "elapsed_ms", "timing_ms", "latency", "duration",
)
LATENCY_BUCKETS = (
    (10, "<10ms"),
    (50, "10-50ms"),
    (200, "50-200ms"),
    (1000, "200-1000ms"),
    (5000, "1-5s"),
)
_CONTROLLED_KIND = re.compile(r"^[a-z0-9_-]{1,64}$")
_AWS_KEY = re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b")
_GITHUB_TOKEN = re.compile(
    r"\b(?:gh[pousr]_[A-Za-z0-9]{36}|github_pat_[A-Za-z0-9_]{20,})\b"
)
_SK_KEY = re.compile(r"\b(?:sk|xai)-[A-Za-z0-9_-]{16,}\b")
_BEARER = re.compile(r"\bBearer\s+[A-Za-z0-9._\-+/=]{16,}", re.IGNORECASE)
_JWT = re.compile(r"\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b")
_PEM = re.compile(
    r"-----BEGIN [A-Z0-9 ]+-----.*?-----END [A-Z0-9 ]+-----",
    re.DOTALL,
)
_URL_USERINFO = re.compile(r"\b[a-z][a-z0-9+.-]*://[^/\s:]+:[^/\s@]+@[^\s]+", re.IGNORECASE)
_SECRET_QUERY = re.compile(
    r"([?&](?:api[_-]?key|access[_-]?token|auth(?:_token)?|token|secret|password|passwd|key)=)([^&\s]+)",
    re.IGNORECASE,
)
_URL = re.compile(r"\b[a-z][a-z0-9+.-]*://[^\s]+", re.IGNORECASE)
_EMAIL = re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b")
_PHONE = re.compile(
    r"(?<!\w)(?:\+\d{1,3}[-.\s]?)?(?:\(?\d{3}\)?[-.\s])\d{3}[-.\s]\d{4}(?!\w)"
)
_IPV4 = re.compile(
    r"\b(?:(?:25[0-5]|2[0-4]\d|1?\d?\d)\.){3}(?:25[0-5]|2[0-4]\d|1?\d?\d)\b"
)
_IPV6 = re.compile(
    r"\b(?:[0-9A-Fa-f]{1,4}:){7}[0-9A-Fa-f]{1,4}\b"
    r"|\b(?:[0-9A-Fa-f]{1,4}:){1,7}:\b"
    r"|\b(?:[0-9A-Fa-f]{1,4}:){1,6}:[0-9A-Fa-f]{1,4}\b"
    r"|\b(?:[0-9A-Fa-f]{1,4}:){1,5}(?::[0-9A-Fa-f]{1,4}){1,2}\b"
)
_POSIX_PATH = re.compile(
    r"(?<![A-Za-z0-9:/])/(?:home|Users|usr|var|etc|opt|tmp|root|private|mnt|Volumes)"
    r"(?:/[^\s\"'`]+)+"
    r"|(?<![A-Za-z0-9:/])/(?:[A-Za-z0-9._-]+/){2,}[A-Za-z0-9._-]+"
)
_WINDOWS_PATH = re.compile(
    r"\b[A-Za-z]:\\(?:[^\\/:*?\"<>|\s]+\\)*[^\\/:*?\"<>|\s]+"
    r"|\\\\[A-Za-z0-9._-]+\\[^\s]+"
)
_INTERNAL_HOST = re.compile(
    r"\b(?:[A-Za-z0-9-]+\.)+(?:internal|local|lan|corp|intranet|localhost)\b"
    r"|\blocalhost\b",
    re.IGNORECASE,
)
_HIGH_ENTROPY = re.compile(r"\b[A-Za-z0-9_\-+/=]{24,}\b")
_STACKISH = re.compile(
    r"Traceback \(most recent call last\)|^\s*File \".+\", line \d+|^\s*at \S+\(",
    re.MULTILINE,
)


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


def redact(candidate, *, harden=False):
    """Return a schema-valid envelope, or raise ``Rejection``.

    ``harden=False`` is the historical packaging path, plus secret and
    mechanics-locator scrubbing that leaves SPEC 6.2 identifiers intact.
    ``harden=True`` applies the opt-in side-channel steps in SPEC 3.5.
    """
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
        return _mechanics_only(candidate, turns or [], harden=harden)
    return _shareable(candidate, scope, turns, harden=harden)


def _mechanics_only(candidate, turns, *, harden=False):
    result = taint_check.evaluate(_gate_input(candidate, "mechanics-only", set()))
    if not result["passed"]:
        raise Rejection(result["blocked_by_invariant"], result["problems"])
    _reject_payload_in_mechanics(candidate, result["resolved"], turns)
    return _envelope(
        candidate, result["taint_check"], REDACTED_PAYLOAD, None, None, harden=harden,
    )


def _agentic_zero_turn(window):
    return window.get("turns_included") == 0 and window.get("run_kind") in AGENTIC_RUNS


def _shareable(candidate, scope, turns, *, harden=False):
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
    if harden:
        payload = _harden_payload(payload)
    return _envelope(
        candidate, result["taint_check"], payload, payload_sha256(payload), provenance,
        harden=harden,
    )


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
                found.extend(_marker_needles(marker))
        output = ref.get("output")
        if isinstance(output, str) and output:
            found.extend(_marker_needles(output))
        needles[ref_id] = found
        stubs[ref_id] = _stub_for(ref, subject)
    return needles, stubs


def _marker_needles(marker):
    """Needles for a private marker: the full text plus quoted excerpts.

    Assistants often quote one line or sentence from a private file. Matching
    only the entire marker would treat the reference as scrubbed while the
    quoted secret remains in the payload.
    """
    found = []
    if not isinstance(marker, str) or not marker:
        return found
    found.append(marker)
    for line in marker.splitlines():
        excerpt = line.strip()
        if len(excerpt) >= 8 and excerpt not in found:
            found.append(excerpt)
    return found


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
    payload_texts = _turn_texts(turns)
    summary = candidate.get("summary")
    if isinstance(summary, str) and summary:
        payload_texts.append(summary)
    for text in candidate.get("redact_texts") or []:
        if isinstance(text, str) and text:
            payload_texts.append(text)
    _reject_mechanics_leak(candidate.get("mechanics"), payload_texts, needles)


def _redact_summary(summary, texts, needles_by_id, stubs_by_id):
    if summary is None:
        return None, 0
    if not isinstance(summary, str):
        raise Rejection("client-side-redaction", ["summary must be a string"])
    ranges = [span for text in texts if isinstance(text, str) for span in _find_ranges(summary, text, SPAN_MARKER)]
    ranges.extend(_needle_ranges(summary, needles_by_id, stubs_by_id))
    cleaned, count = _apply_ranges(summary, ranges)
    cleaned, secret_spans = _scrub_payload_secrets(cleaned)
    return cleaned, count + secret_spans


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
        content, secret_spans = _scrub_payload_secrets(content)
        total += count + secret_spans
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


_LEAK_STOPWORDS = {
    "a", "an", "and", "are", "as", "at", "be", "but", "by", "for", "from",
    "had", "has", "have", "he", "her", "his", "i", "if", "in", "into", "is",
    "it", "its", "of", "on", "or", "our", "she", "so", "than", "that", "the",
    "their", "them", "then", "there", "these", "they", "this", "to", "was",
    "we", "were", "what", "when", "which", "who", "will", "with", "you",
    "your",
}
_FRAGMENT_SPLIT = re.compile(r"[\n\r]+|(?<=[.!?])\s+")
_WORD = re.compile(r"[A-Za-z0-9_./:-]+")


def _mechanics_haystack(mechanics):
    """Searchable text of every mechanics string, plus the JSON blob."""
    parts = []

    def walk(value):
        if isinstance(value, str):
            parts.append(value)
        elif isinstance(value, dict):
            for key, item in value.items():
                if isinstance(key, str):
                    parts.append(key)
                walk(item)
        elif isinstance(value, list):
            for item in value:
                walk(item)

    walk(mechanics)
    blob = json.dumps(mechanics, ensure_ascii=False, sort_keys=True)
    parts.append(blob)
    return "\n".join(parts)


def _content_words(text):
    return [
        word.lower() for word in _WORD.findall(text)
        if word.lower() not in _LEAK_STOPWORDS and len(word) >= 3
    ]


def _meaningful_fragment(text, *, minimum=12):
    if not isinstance(text, str):
        return False
    stripped = text.strip()
    if len(stripped) < minimum:
        return False
    return len(_content_words(stripped)) >= 2


def _payload_fragments(texts):
    """Full payload strings plus meaningful line, sentence, n-gram, and window excerpts."""
    fragments = []
    seen = set()

    def add(item, *, minimum=8, require_content=False):
        if not isinstance(item, str):
            return
        stripped = item.strip()
        if len(stripped) < minimum:
            return
        if require_content and not _meaningful_fragment(stripped, minimum=minimum):
            return
        if stripped in seen:
            return
        seen.add(stripped)
        fragments.append(stripped)

    for text in texts:
        if not isinstance(text, str) or not text:
            continue
        add(text, minimum=8)
        for piece in _FRAGMENT_SPLIT.split(text):
            add(piece, minimum=16, require_content=True)
        words = _WORD.findall(text)
        for size in (4, 3):
            if len(words) < size:
                continue
            for index in range(len(words) - size + 1):
                gram = " ".join(words[index:index + size])
                add(gram, minimum=16, require_content=True)
        compact = text.strip()
        if len(compact) >= 32:
            for index in range(0, len(compact) - 31, 8):
                add(compact[index:index + 32], minimum=32, require_content=True)
    return fragments


def _reject_mechanics_leak(mechanics, turn_texts, needles):
    haystack = _mechanics_haystack(mechanics)
    leaked = [text for text in _payload_fragments(turn_texts) if text in haystack]
    leaked.extend(needle for needle in needles if needle and needle in haystack)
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


_MODEL_ID = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._:/@+-]{0,127}$")
_CLIENT_VERSION = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._:/@+-]{0,63}$")
_CONTROLLED_ERROR = re.compile(r"^[A-Za-z][A-Za-z0-9_.:-]{0,63}$")
_ERROR_CLASS_NAME = re.compile(
    r"\b([A-Za-z_][A-Za-z0-9_]*(?:Error|Exception|Fault|Failure))\b"
)


def controlled_error_class(text):
    """Map a raw error or traceback to a short controlled identifier."""
    if text is None:
        return None
    if not isinstance(text, str):
        text = str(text)
    stripped = text.strip()
    if not stripped:
        return "error"
    if _CONTROLLED_ERROR.fullmatch(stripped):
        return stripped
    sanitized = sanitize_error(stripped) or "error"
    if isinstance(sanitized, str) and _CONTROLLED_ERROR.fullmatch(sanitized.strip()):
        return sanitized.strip()
    match = _ERROR_CLASS_NAME.search(sanitized or "") or _ERROR_CLASS_NAME.search(stripped)
    if match and _CONTROLLED_ERROR.fullmatch(match.group(1)):
        return match.group(1)
    token = re.split(r"[^A-Za-z0-9_.:-]+", sanitized.strip(), maxsplit=1)[0]
    if token and _CONTROLLED_ERROR.fullmatch(token):
        return token
    return "error"


def _constrain_mechanics_metadata(mechanics):
    """Refuse prose smuggled through model_id or client_version."""
    if not isinstance(mechanics, dict):
        return
    model_id = mechanics.get("model_id")
    if model_id is not None and (
        not isinstance(model_id, str) or not _MODEL_ID.fullmatch(model_id)
    ):
        raise Rejection(
            "client-side-redaction",
            ["mechanics.model_id must be a controlled identifier"],
        )
    client_version = mechanics.get("client_version")
    if client_version is not None and (
        not isinstance(client_version, str) or not _CLIENT_VERSION.fullmatch(client_version)
    ):
        raise Rejection(
            "client-side-redaction",
            ["mechanics.client_version must be a controlled identifier"],
        )


def _sanitize_mechanics_only_errors(mechanics):
    """Replace mechanics-only error strings with controlled categories."""
    sequence = mechanics.get("tool_sequence") if isinstance(mechanics, dict) else None
    if not isinstance(sequence, list):
        return mechanics
    cleaned = []
    for step in sequence:
        if not isinstance(step, dict):
            cleaned.append(step)
            continue
        item = dict(step)
        if "error_class" in item:
            item["error_class"] = controlled_error_class(item.get("error_class"))
        cleaned.append(item)
    mechanics = dict(mechanics)
    mechanics["tool_sequence"] = cleaned
    return mechanics


def _mechanics(candidate, *, harden=False):
    """Copy structural mechanics, including context-pressure counts, and nothing else."""
    raw = candidate.get("mechanics")
    if not isinstance(raw, dict):
        return {}
    copied = {key: raw[key] for key in MECHANICS_KEYS if key in raw}
    copied = scrub_value(
        copied, secrets=True, pii=True, paths=True, urls=True, hosts=True, entropy=True,
        url_mode="all",
    )
    if harden:
        copied = harden_mechanics(copied, already_scrubbed=True)
    if candidate.get("scope_tier") == "mechanics-only":
        copied = _sanitize_mechanics_only_errors(copied)
    _constrain_mechanics_metadata(copied)
    return copied


def _envelope(candidate, taint, payload, digest, provenance, *, harden=False):
    window = candidate.get("window") if isinstance(candidate.get("window"), dict) else {}
    envelope = {
        "spec": "clipledger/0.1",
        "clip_id": candidate.get("clip_id"),
        "captured_at": candidate.get("captured_at"),
        "scope_tier": taint["effective_tier"],
        "taint_check": taint,
        "window": {key: window[key] for key in WINDOW_KEYS if key in window},
        "mechanics": _mechanics(candidate, harden=harden),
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


def find_leaks(
    text,
    *,
    secrets=True,
    pii=True,
    paths=True,
    urls=True,
    hosts=True,
    entropy=True,
    url_mode="sensitive",
):
    """Return leak spans in ``text`` as ``{kind, start, end, match}`` dicts.

    ``url_mode`` is ``sensitive`` (credentials, secret query values, internal
    hosts) or ``all`` (every URL). Overlapping matches keep the earliest,
    then the longest.
    """
    if not isinstance(text, str) or not text:
        return []
    found = []
    if secrets:
        found.extend(_spans(text, _PEM, "pem"))
        found.extend(_spans(text, _URL_USERINFO, "url_credential"))
        found.extend(_secret_query_spans(text))
        found.extend(_spans(text, _AWS_KEY, "aws_key"))
        found.extend(_spans(text, _GITHUB_TOKEN, "github_token"))
        found.extend(_spans(text, _SK_KEY, "api_key"))
        found.extend(_spans(text, _BEARER, "bearer"))
        found.extend(_spans(text, _JWT, "jwt"))
    if urls:
        if url_mode == "all":
            found.extend(_spans(text, _URL, "url"))
        else:
            found.extend(_sensitive_url_spans(text))
    if pii:
        found.extend(_spans(text, _EMAIL, "email"))
        found.extend(_spans(text, _PHONE, "phone"))
        found.extend(_spans(text, _IPV4, "ipv4"))
        found.extend(_spans(text, _IPV6, "ipv6"))
    if paths:
        found.extend(_spans(text, _POSIX_PATH, "path"))
        found.extend(_spans(text, _WINDOWS_PATH, "path"))
    if hosts:
        found.extend(_spans(text, _INTERNAL_HOST, "hostname"))
    if entropy and secrets:
        found.extend(_entropy_spans(text, found))
    return _dedupe_spans(found)


def scrub_text(
    text,
    *,
    secrets=True,
    pii=True,
    paths=True,
    urls=True,
    hosts=True,
    entropy=True,
    url_mode="sensitive",
):
    """Replace detected leaks in ``text`` with typed markers."""
    if not isinstance(text, str) or not text:
        return text
    leaks = find_leaks(
        text, secrets=secrets, pii=pii, paths=paths, urls=urls, hosts=hosts,
        entropy=entropy, url_mode=url_mode,
    )
    if not leaks:
        return text
    pieces = []
    cursor = 0
    for leak in leaks:
        pieces.append(text[cursor:leak["start"]])
        pieces.append(_marker_for(leak["kind"]))
        cursor = leak["end"]
    pieces.append(text[cursor:])
    return "".join(pieces)


def scrub_value(value, **options):
    """Recursively scrub strings inside dicts, lists, and tuples."""
    if isinstance(value, str):
        return scrub_text(value, **options)
    if isinstance(value, list):
        return [scrub_value(item, **options) for item in value]
    if isinstance(value, tuple):
        return tuple(scrub_value(item, **options) for item in value)
    if isinstance(value, dict):
        cleaned = {}
        for key, item in value.items():
            clean_key = scrub_text(key, **options) if isinstance(key, str) else key
            cleaned[clean_key] = scrub_value(item, **options)
        return cleaned
    return value


def sanitize_error(text, *, limit=128):
    """Turn a raw error or traceback into a short class string with leaks removed."""
    if text is None:
        return None
    if not isinstance(text, str):
        text = str(text)
    if not text:
        return text
    if _STACKISH.search(text) or "\n" in text:
        lines = [line.strip() for line in text.splitlines() if line.strip()]
        chosen = lines[-1] if lines else "error"
        for line in reversed(lines):
            if re.match(r"^[A-Za-z_][\w.]*(?:Error|Exception|Fault|Failure)\b", line):
                chosen = line
                break
        text = chosen
    text = scrub_text(
        text, secrets=True, pii=True, paths=True, urls=True, hosts=True, entropy=True,
        url_mode="all",
    )
    text = re.sub(r"\s+", " ", text).strip()
    if not text:
        return "error"
    if isinstance(limit, int) and limit > 0:
        return text[:limit]
    return text


def bucket_latency(value_ms, *, omit=False):
    """Map a latency in milliseconds to a coarse bucket, or omit it.

    Returns ``None`` when ``omit`` is true or the value is missing.
    Non-numeric values are omitted rather than echoed.
    """
    if omit or value_ms is None:
        return None
    if isinstance(value_ms, bool) or not isinstance(value_ms, (int, float)):
        return None
    if value_ms < 0:
        return None
    for ceiling, label in LATENCY_BUCKETS:
        if value_ms < ceiling:
            return label
    return ">=5s"


def normalize_tool_name(name, *, mode="passthrough"):
    """Normalize a tool ``kind``.

    ``passthrough`` returns ``name`` unchanged. ``generic`` maps names
    outside ``PUBLIC_TOOL_KINDS`` to ``custom_tool``. ``hash`` maps those
    names to ``tool_`` plus 12 hex chars of SHA-256. Public kinds stay
    readable in every mode. The result matches ``^[a-z0-9_-]{1,64}$``
    when the input does, or when mode is ``generic`` or ``hash``.
    """
    if not isinstance(name, str) or not name:
        return name
    if mode == "passthrough" or name in PUBLIC_TOOL_KINDS:
        return name
    if mode == "generic":
        return "custom_tool"
    if mode == "hash":
        digest = hashlib.sha256(name.encode("utf-8")).hexdigest()[:12]
        return f"tool_{digest}"
    raise ValueError(f"unknown tool-name mode {mode!r}")


def harden_mechanics(mechanics, *, tool_name_mode="hash", omit_latency=True, already_scrubbed=False):
    """Opt-in side-channel hardening for a mechanics object.

    Scrubs nested strings, sanitizes ``error_class``, hashes custom tool
    kinds, and drops exact latency fields. Context-pressure counts and
    public tool kinds are preserved.
    """
    if not isinstance(mechanics, dict):
        return {}
    body = dict(mechanics)
    if not already_scrubbed:
        body = scrub_value(
            body, secrets=True, pii=True, paths=True, urls=True, hosts=True, entropy=True,
            url_mode="all",
        )
    if omit_latency:
        for key in LATENCY_KEYS:
            body.pop(key, None)
    sequence = body.get("tool_sequence")
    if isinstance(sequence, list):
        hardened = []
        for step in sequence:
            if not isinstance(step, dict):
                continue
            item = dict(step)
            if omit_latency:
                for key in LATENCY_KEYS:
                    item.pop(key, None)
            kind = item.get("kind")
            if isinstance(kind, str):
                item["kind"] = normalize_tool_name(kind, mode=tool_name_mode)
                if not _CONTROLLED_KIND.fullmatch(item["kind"] or ""):
                    item["kind"] = "custom_tool"
            if "error_class" in item:
                item["error_class"] = sanitize_error(item.get("error_class"))
            hardened.append(item)
        body["tool_sequence"] = hardened
    for key in ("model_id", "client_version"):
        if isinstance(body.get(key), str):
            body[key] = scrub_text(
                body[key], secrets=True, pii=True, paths=True, urls=True, hosts=True,
                entropy=True, url_mode="all",
            )
    return body


def _scrub_payload_secrets(text):
    """Scrub high-confidence secrets from shareable payload text.

    Returns ``(cleaned, span_count)``. Emails, paths, and ordinary URLs
    stay, because a shareable clip is user-approved content (SPEC 3.5.4).
    """
    if not isinstance(text, str) or not text:
        return text, 0
    leaks = find_leaks(
        text, secrets=True, pii=False, paths=False, urls=True, hosts=False, entropy=True,
        url_mode="sensitive",
    )
    if not leaks:
        return text, 0
    pieces = []
    cursor = 0
    for leak in leaks:
        pieces.append(text[cursor:leak["start"]])
        pieces.append(_marker_for(leak["kind"]))
        cursor = leak["end"]
    pieces.append(text[cursor:])
    return "".join(pieces), len(leaks)


def _harden_payload(payload):
    """PII-scrub a shareable payload after the default secret pass."""
    if not isinstance(payload, dict):
        return payload
    extra = 0
    turns = []
    for turn in payload.get("turns") or []:
        content = turn.get("content")
        cleaned = scrub_text(
            content, secrets=True, pii=True, paths=True, urls=True, hosts=True, entropy=True,
            url_mode="all",
        )
        if cleaned != content:
            extra += 1
        turns.append({"index": turn["index"], "role": turn["role"], "content": cleaned})
    hardened = {"turns": turns, "redacted_spans": payload.get("redacted_spans", 0) + extra}
    if "summary" in payload:
        summary = payload.get("summary")
        cleaned = scrub_text(
            summary, secrets=True, pii=True, paths=True, urls=True, hosts=True, entropy=True,
            url_mode="all",
        ) if isinstance(summary, str) else summary
        if cleaned != summary:
            hardened["redacted_spans"] += 1
        hardened["summary"] = cleaned
    return hardened


def _spans(text, pattern, kind):
    return [
        {"kind": kind, "start": match.start(), "end": match.end(), "match": match.group(0)}
        for match in pattern.finditer(text)
    ]


def _secret_query_spans(text):
    found = []
    for match in _SECRET_QUERY.finditer(text):
        found.append({
            "kind": "secret_query",
            "start": match.start(2),
            "end": match.end(2),
            "match": match.group(2),
        })
    return found


def _sensitive_url_spans(text):
    found = []
    for match in _URL.finditer(text):
        url = match.group(0)
        if _URL_USERINFO.search(url) or _SECRET_QUERY.search(url) or _INTERNAL_HOST.search(url):
            found.append({
                "kind": "url",
                "start": match.start(),
                "end": match.end(),
                "match": url,
            })
    return found


def _entropy_spans(text, already):
    occupied = [(item["start"], item["end"]) for item in already]
    found = []
    for match in _HIGH_ENTROPY.finditer(text):
        token = match.group(0)
        if not _is_high_entropy(token):
            continue
        start, end = match.start(), match.end()
        if any(start < other_end and end > other_start for other_start, other_end in occupied):
            continue
        found.append({"kind": "high_entropy", "start": start, "end": end, "match": token})
    return found


def _is_high_entropy(token):
    if len(token) < 24 or token.startswith("[REDACTED"):
        return False
    if token.lower() in PUBLIC_TOOL_KINDS:
        return False
    hexish = all(char in "0123456789abcdefABCDEF" for char in token)
    if hexish:
        return len(token) >= 32
    classes = (
        any(char.islower() for char in token)
        + any(char.isupper() for char in token)
        + any(char.isdigit() for char in token)
    )
    if classes < 2:
        return False
    return _shannon(token) >= 3.8


def _shannon(text):
    if not text:
        return 0.0
    counts = {}
    for char in text:
        counts[char] = counts.get(char, 0) + 1
    length = len(text)
    return -sum((count / length) * math.log2(count / length) for count in counts.values())


def _dedupe_spans(spans):
    ordered = sorted(spans, key=lambda item: (item["start"], -(item["end"] - item["start"])))
    kept = []
    for span in ordered:
        if span["end"] <= span["start"]:
            continue
        if kept and span["start"] < kept[-1]["end"]:
            continue
        kept.append(span)
    return kept


def _marker_for(kind):
    return {
        "pem": PEM_MARKER,
        "email": EMAIL_MARKER,
        "phone": PHONE_MARKER,
        "ipv4": IP_MARKER,
        "ipv6": IP_MARKER,
        "path": PATH_MARKER,
        "url": URL_MARKER,
        "url_credential": URL_MARKER,
        "hostname": HOST_MARKER,
    }.get(kind, SECRET_MARKER)


if __name__ == "__main__":
    harden = False
    args = sys.argv[1:]
    if args[:1] == ["--harden"]:
        harden = True
        args = args[1:]
    if len(args) != 1:
        print("usage: python3 reference/redactor.py [--harden] candidate.json", file=sys.stderr)
        sys.exit(2)
    try:
        envelope = redact(json.loads(pathlib.Path(args[0]).read_text()), harden=harden)
    except Rejection as exc:
        print(json.dumps({
            "blocked_by_invariant": exc.blocked_by_invariant,
            "problems": exc.problems,
        }, indent=2))
        sys.exit(1)
    print(json.dumps(envelope, indent=2))
