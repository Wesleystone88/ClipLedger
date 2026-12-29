#!/usr/bin/env python3
"""End-to-end ClipLedger builder for one raw agent trace.

Reads a raw trace (chat turns and/or an agentic tool trace) plus a
scope-policy document and runs the client-side pipeline in one command:

  1. Bound the window. At most 6 chat turns and 24 tool steps.
     ``routine_wake`` and ``background_run`` may include 0 turns.
     Older items are dropped and counted in ``out_of_window_dropped``.
     ``--strict-window`` aborts instead of trimming.
  2. Resolve tiers and taint with ``taint_check.py`` (strictest-wins,
     default-private, no silent flips).
  3. Split mechanics from payload and redact with ``redactor.py``.
     Private connector output becomes ``[REDACTED_CONNECTOR: <name>]``
     and browser state becomes ``[REDACTED_BROWSER_STATE]``.
  4. Write a schema-valid clip and a pre-upload receipt of the exact bytes.
  5. Optionally append that receipt to a hash-chained ledger. The new
     line's ``prev_entry_sha256`` is the SHA-256 of the previous line's
     exact bytes, so ``verify_ledger.py`` accepts the file.

Nothing is uploaded. ``--approve`` records that the user accepted the
receipt bytes (SPEC 7.1). ``--append-ledger`` writes the receipt locally
and implies ``--approve`` for an export. A blocked trace can still append
a ``blocked`` ledger entry.

``--on-taint`` chooses what happens when a private reference is in the
window:

  - ``policy`` (default): follow ``taint_policy.private_ref_action``.
    ``redact-then-reevaluate`` redacts the private refs and recomputes.
    ``block-payload`` refuses the payload.
  - ``block``: refuse the payload even if the policy would allow redaction.
  - ``mechanics-only``: downgrade a tainted window to mechanics-only
    (SPEC 4.4). A clean window keeps its shareable tier.

Raw trace (see ``examples/raw-trace.json``)::

    {
      "trace_kind": "agent-trace",
      "captured_at": "2026-12-21T18:40:00Z",
      "run": {
        "kind": "interactive",
        "thread": {"id": "thread-1"},
        "model_id": "example-model",
        "client_version": "0.1.0"
      },
      "flag": {
        "trigger": "user_disengagement_flag",
        "failure_tag": "context_drift",
        "summary": "Short failure summary"
      },
      "turns": [{"id": "t_1", "role": "user", "content": "..."}],
      "tool_steps": [{
        "step": 1,
        "kind": "file_read",
        "status": "ok",
        "subject": {"kind": "file", "id": "README.md"},
        "markers": ["private excerpt quoted in a turn"]
      }]
    }

Subjects on tool steps, and objects in ``references``, are the clip's
references. A reference with ``turn_id`` or ``step`` is dropped when that
turn or step falls outside the window. ``markers`` (and a tool step's
``output``) are the private excerpts the redactor must remove. ``mechanics``
carries controlled identifiers and the context-pressure counts from SPEC 6.2.

Usage:
    python3 reference/clip_builder.py \\
        --trace examples/raw-trace.json \\
        --policy examples/scope-policy.json \\
        --out-clip clip.json \\
        --out-receipt receipt.json \\
        --append-ledger ledger.jsonl \\
        --approve
"""
import argparse
import hashlib
import json
import os
import pathlib
import re
import secrets
import sys
import time

try:
    import fcntl
except ImportError:  # pragma: no cover - non-POSIX fallback
    fcntl = None

try:
    import msvcrt
except ImportError:  # pragma: no cover - POSIX
    msvcrt = None

import jsonschema

import redactor
import taint_check

ROOT = pathlib.Path(__file__).resolve().parent.parent
_POLICY_SCHEMA = json.loads((ROOT / "schemas" / "scope-policy.json").read_text(encoding="utf-8"))
_LEDGER_SCHEMA = json.loads((ROOT / "schemas" / "ledger-entry.json").read_text(encoding="utf-8"))
_FORMAT = jsonschema.Draft202012Validator.FORMAT_CHECKER
_POLICY_VALIDATOR = jsonschema.Draft202012Validator(_POLICY_SCHEMA, format_checker=_FORMAT)
_LEDGER_VALIDATOR = jsonschema.Draft202012Validator(_LEDGER_SCHEMA, format_checker=_FORMAT)

UPLOADABLE = ("mechanics-only", "clip-shareable", "attributed-open")
SHAREABLE = ("clip-shareable", "attributed-open")
RANK = {tier: index for index, tier in enumerate(("private",) + UPLOADABLE)}
CLIP_ID = re.compile(r"^cl_[A-Za-z0-9_-]{6,64}$")
ENTRY_ID = re.compile(r"^le_[A-Za-z0-9_-]{4,64}$")
CONTROLLED = re.compile(r"^[a-z0-9_-]{1,64}$")
MECHANICS_COPY = (
    "dropped_constraints", "retry_count", "model_id", "client_version",
    "thread_turn_count", "compaction_count", "approx_context_tokens", "constraint_age_turns",
)
ON_TAINT = ("policy", "block", "mechanics-only")


class BuildError(Exception):
    """The trace or the flags cannot be packaged. Not an invariant refusal."""


def build(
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
):
    """Run the pipeline.

    Returns a dict with ``ok``, ``envelope``, ``exported_bytes``,
    ``envelope_sha256``, ``receipt``, ``receipt_kind`` (``export``,
    ``blocked``, or ``preview``), ``problems``, ``blocked_by_invariant``,
    and ``dropped``. ``approve`` makes a successful receipt an export
    ledger entry. Without it, the receipt is a preview and must not be
    appended.
    """
    _require_trace(trace)
    if not isinstance(policy, dict):
        raise BuildError("policy must be a JSON object")
    chosen_taint = on_taint if on_taint is not None else trace.get("on_taint", "policy")
    if chosen_taint not in ON_TAINT:
        raise BuildError(f"on_taint must be one of {', '.join(ON_TAINT)}")
    requested = export_tier if export_tier is not None else trace.get("export_tier", trace.get("scope_tier"))
    if requested == "private":
        requested_block = "private"
    elif requested is not None and requested not in UPLOADABLE:
        raise BuildError(f"export_tier {requested!r} cannot be packaged")
    else:
        requested_block = None
    ctx = {
        "clip_id": _mint("cl_", clip_id or trace.get("clip_id"), CLIP_ID),
        "entry_id": _mint("le_", entry_id or trace.get("entry_id"), ENTRY_ID),
        "recorded_at": recorded_at or trace.get("recorded_at") or trace["captured_at"],
        "destination": destination or trace.get("destination") or "local-preview",
        "approve": bool(approve),
    }
    if requested_block == "private":
        return _blocked(ctx, "default-private", ["export_tier 'private' cannot be packaged"])

    schema_errors = sorted(_POLICY_VALIDATOR.iter_errors(policy), key=lambda err: list(err.path))
    if schema_errors:
        return _blocked(ctx, "default-private", [f"scope policy is not schema-valid: {schema_errors[0].message}"])
    probe = _probe_policy(policy, trace.get("tier_changes") or [])
    if probe is not None:
        return _blocked(ctx, probe["blocked_by_invariant"], probe["problems"])

    primary_kind, primary_id = _primary(trace, policy)
    bounded = _bound_window(trace, strict_window or bool(trace.get("strict_window")))
    if bounded["blocked"]:
        return _blocked(ctx, "bounded-window", bounded["problems"], bounded["dropped"])

    prepared = _prepare_subjects(
        trace, policy, bounded, (primary_kind, primary_id), ctx["recorded_at"],
    )
    if prepared["blocked"]:
        return _blocked(ctx, prepared["invariant"], prepared["problems"], bounded["dropped"])

    plan = _plan(
        prepared["eval_policy"],
        bounded["window"],
        prepared["references"],
        requested,
        chosen_taint,
        trace.get("tier_changes") or [],
        policy["taint_policy"]["private_ref_action"],
    )
    plan["policy"] = prepared["eval_policy"]
    if plan["action"] == "block":
        return _blocked(
            ctx, plan["blocked_by_invariant"], plan["problems"], bounded["dropped"],
        )
    if plan["action"] == "share":
        missing = missing_redaction_material(
            prepared["references"],
            plan.get("redacted_ids") or [],
            trace.get("redact_texts") or [],
        )
        if missing:
            return _blocked(ctx, "client-side-redaction", missing, bounded["dropped"])

    candidate = _candidate(trace, ctx, bounded, prepared["references"], plan)
    try:
        envelope = redactor.redact(candidate)
    except redactor.Rejection as exc:
        return _blocked(ctx, exc.blocked_by_invariant, exc.problems, bounded["dropped"])
    if isinstance(envelope.get("payload"), dict):
        if envelope.get("payload_sha256") != redactor.payload_sha256(envelope["payload"]):
            raise BuildError("payload_sha256 does not match the canonical payload")
    return _packaged(ctx, envelope, bounded["dropped"])


def ledger_prev_hash(path):
    """SHA-256 of the last ledger line's exact bytes, or None if there is none.

    Matches ``verify_ledger.py``: the hash covers the line without its
    trailing newline.
    """
    path = pathlib.Path(path)
    if not path.exists():
        return None
    raw_lines = path.read_bytes().split(b"\n")
    if raw_lines and raw_lines[-1] == b"":
        raw_lines.pop()
    if not raw_lines:
        return None
    return hashlib.sha256(raw_lines[-1]).hexdigest()


def append_ledger(path, entry):
    """Append ``entry`` and set ``prev_entry_sha256`` from the current tail.

    Returns the entry that was written. Does not mutate ``entry``.
    Refuses a preview and an export the user has not approved.

    Concurrent writers are serialized with an exclusive file lock. The
    previous-line hash is re-read while that lock is held, then the new
    line is flushed and ``os.fsync``'d so a crash cannot leave a torn
    append that two processes both chained from the same tail.
    """
    path = pathlib.Path(path)
    if not isinstance(entry, dict):
        raise BuildError("ledger entry must be an object")
    if entry.get("entry_type") not in ("export", "blocked", "revocation"):
        raise BuildError("only an export or a blocked receipt can be appended")
    if entry.get("entry_type") == "export" and entry.get("approved_by_user") is not True:
        raise BuildError("refusing to append an export the user has not approved")
    path.parent.mkdir(parents=True, exist_ok=True)
    with _ledger_lock(path):
        with path.open("a+b") as handle:
            _lock_handle(handle)
            try:
                handle.seek(0)
                existing = handle.read()
                body = dict(entry)
                body["prev_entry_sha256"] = _prev_hash_from_bytes(existing)
                _require_ledger(body)
                raw = json.dumps(body, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
                prefix = b"\n" if existing and not existing.endswith(b"\n") else b""
                handle.seek(0, os.SEEK_END)
                handle.write(prefix + raw + b"\n")
                handle.flush()
                os.fsync(handle.fileno())
            finally:
                _unlock_handle(handle)
    return body


def _prev_hash_from_bytes(existing):
    """SHA-256 of the last ledger line in ``existing``, or None."""
    if not existing:
        return None
    raw_lines = existing.split(b"\n")
    if raw_lines and raw_lines[-1] == b"":
        raw_lines.pop()
    if not raw_lines:
        return None
    return hashlib.sha256(raw_lines[-1]).hexdigest()


class _ledger_lock:
    """Exclusive cross-process lock for one ledger path."""

    def __init__(self, path):
        self.path = pathlib.Path(path)
        self._sidecar_fd = None
        self._sidecar_path = None

    def __enter__(self):
        if fcntl is not None or msvcrt is not None:
            return self
        self._sidecar_path = pathlib.Path(str(self.path) + ".lock")
        deadline = time.time() + 30
        while True:
            try:
                self._sidecar_fd = os.open(
                    str(self._sidecar_path), os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o644,
                )
                os.write(self._sidecar_fd, str(os.getpid()).encode("ascii"))
                return self
            except FileExistsError:
                if time.time() >= deadline:
                    raise BuildError("timed out waiting for ledger lock")
                time.sleep(0.01)

    def __exit__(self, exc_type, exc, tb):
        if self._sidecar_fd is not None:
            os.close(self._sidecar_fd)
            self._sidecar_fd = None
        if self._sidecar_path is not None:
            try:
                self._sidecar_path.unlink()
            except OSError:
                pass
            self._sidecar_path = None
        return False


def _lock_handle(handle):
    if fcntl is not None:
        fcntl.flock(handle.fileno(), fcntl.LOCK_EX)
        return
    if msvcrt is not None:  # pragma: no cover - Windows
        handle.seek(0)
        msvcrt.locking(handle.fileno(), msvcrt.LK_LOCK, 1)


def _unlock_handle(handle):
    if fcntl is not None:
        fcntl.flock(handle.fileno(), fcntl.LOCK_UN)
        return
    if msvcrt is not None:  # pragma: no cover - Windows
        handle.seek(0)
        try:
            msvcrt.locking(handle.fileno(), msvcrt.LK_UNLCK, 1)
        except OSError:
            pass


def _require_trace(trace):
    if not isinstance(trace, dict):
        raise BuildError("trace must be a JSON object")
    if trace.get("trace_kind") != "agent-trace":
        raise BuildError('trace_kind must be "agent-trace"')
    if not isinstance(trace.get("captured_at"), str) or not trace["captured_at"]:
        raise BuildError("captured_at must be an RFC 3339 timestamp")
    if not isinstance(trace.get("turns"), list):
        raise BuildError("turns must be a list")
    if "tool_steps" in trace and not isinstance(trace["tool_steps"], list):
        raise BuildError("tool_steps must be a list")
    if "run" in trace and trace["run"] is not None and not isinstance(trace["run"], dict):
        raise BuildError("run must be an object")
    if "flag" in trace and trace["flag"] is not None and not isinstance(trace["flag"], dict):
        raise BuildError("flag must be an object")
    if "selection" in trace and trace["selection"] is not None and not isinstance(trace["selection"], dict):
        raise BuildError("selection must be an object")
    if "references" in trace and not isinstance(trace["references"], list):
        raise BuildError("references must be a list")
    seen = set()
    for turn in trace["turns"]:
        if not isinstance(turn, dict):
            raise BuildError("turn must be an object")
        turn_id = turn.get("id", turn.get("turn_id"))
        if not isinstance(turn_id, str) or not turn_id:
            raise BuildError("turn id must be a non-empty string")
        if turn_id in seen:
            raise BuildError(f"duplicate turn id {turn_id}")
        seen.add(turn_id)
        turn["id"] = turn_id
        if turn.get("role") not in ("user", "assistant", "tool", "system"):
            raise BuildError(f"turn {turn_id} has an unknown role")
        if not isinstance(turn.get("content"), str):
            raise BuildError(f"turn {turn_id} content must be a string")
    seen_steps = set()
    for ordinal, step in enumerate(trace.get("tool_steps") or [], 1):
        if not isinstance(step, dict):
            raise BuildError("tool step must be an object")
        number = step.get("step", ordinal)
        if isinstance(number, bool) or not isinstance(number, int):
            raise BuildError(f"tool step {ordinal} has a non-integer step number")
        if number in seen_steps:
            raise BuildError(f"duplicate tool step number {number}")
        seen_steps.add(number)
        if not isinstance(step.get("kind"), str) or not CONTROLLED.fullmatch(step["kind"]):
            raise BuildError(f"tool step {number} kind must be a controlled identifier")
        if not isinstance(step.get("status"), str) or not CONTROLLED.fullmatch(step["status"]):
            raise BuildError(f"tool step {number} status must be a controlled identifier")
        error_class = step.get("error_class")
        if error_class is not None and (not isinstance(error_class, str) or len(error_class) > 128):
            raise BuildError(f"tool step {number} error_class must be a string of at most 128 characters")
        subject = step.get("subject")
        if subject is not None and (
            not isinstance(subject, dict)
            or not isinstance(subject.get("kind"), str)
            or not isinstance(subject.get("id"), str)
            or not subject["id"]
        ):
            raise BuildError(f"tool step {number} subject must have a kind and an id")


def _probe_policy(policy, tier_changes):
    """Return a failing taint result when the policy itself is illegal.

    Mechanics-only clears ordinary private taint, so a failure here is a
    structural problem or a silent tier change, not a private file in the
    window.
    """
    result = taint_check.evaluate({
        "policy": policy,
        "window": {
            "turns_included": 1,
            "turn_ids": ["t_probe"],
            "trigger": "user_bug_report",
        },
        "references": [],
        "export_tier": "mechanics-only",
        "tier_changes": tier_changes,
    })
    if result["passed"]:
        return None
    return result


def _primary(trace, policy):
    run = trace.get("run") if isinstance(trace.get("run"), dict) else {}
    run_kind = run.get("kind") or "interactive"
    thread = run.get("thread")
    routine = run.get("routine")
    if run_kind in taint_check.AGENTIC_RUNS and _subject_id(routine):
        return routine.get("kind") or "routine", routine["id"]
    if _subject_id(thread):
        kind = thread.get("kind") or "thread"
        if kind not in taint_check.SUBJECT_KINDS:
            raise BuildError(f"unknown subject kind {kind}")
        return kind, thread["id"]
    if _subject_id(routine):
        return "routine", routine["id"]
    subject = policy.get("subject") if isinstance(policy.get("subject"), dict) else {}
    if subject.get("kind") in ("thread", "routine", "bot") and isinstance(subject.get("id"), str) and subject["id"]:
        return subject["kind"], subject["id"]
    raise BuildError("trace must name run.thread or run.routine")


def _subject_id(subject):
    return isinstance(subject, dict) and isinstance(subject.get("id"), str) and bool(subject["id"])


def _bound_window(trace, strict):
    run = trace.get("run") if isinstance(trace.get("run"), dict) else {}
    raw_kind = run.get("kind")
    problems = []
    if raw_kind is None:
        run_kind = "interactive"
    elif raw_kind not in taint_check.RUN_KINDS:
        problems.append(f"window.run_kind {raw_kind!r} is not a known run kind")
        run_kind = "interactive"
    else:
        run_kind = raw_kind
    flag = trace.get("flag") if isinstance(trace.get("flag"), dict) else {}
    trigger = flag.get("trigger")
    if trigger not in taint_check.TRIGGERS:
        problems.append("window.trigger must be an explicit user action")
    failure_tag = flag.get("failure_tag")
    if failure_tag is not None and not isinstance(failure_tag, str):
        raise BuildError("failure_tag must be a string")
    if isinstance(failure_tag, str) and failure_tag and not CONTROLLED.fullmatch(failure_tag):
        problems.append("failure_tag is not a controlled identifier")

    turns = _select_turns(trace)
    steps = _select_steps(trace)
    if len(turns) > taint_check.MAX_TURNS and strict:
        problems.append(
            f"window.turns_included exceeds {taint_check.MAX_TURNS} "
            f"({len(turns)} selected)"
        )
    if len(steps) > taint_check.MAX_TOOL_STEPS and strict:
        problems.append(
            f"window.tool_steps_included exceeds {taint_check.MAX_TOOL_STEPS} "
            f"({len(steps)} selected)"
        )
    if problems:
        return {"blocked": True, "problems": problems, "dropped": _drop_count(trace, turns, steps)}

    turns = turns[-taint_check.MAX_TURNS:]
    steps = steps[-taint_check.MAX_TOOL_STEPS:]
    if run_kind not in taint_check.AGENTIC_RUNS and not turns:
        return {
            "blocked": True,
            "problems": ["an interactive window needs at least one turn"],
            "dropped": _drop_count(trace, turns, steps),
        }
    dropped = _drop_count(trace, turns, steps)
    window = {
        "turns_included": len(turns),
        "turn_ids": [turn["id"] for turn in turns],
        "includes_tool_trace": bool(steps),
        "tool_steps_included": len(steps),
        "trigger": trigger,
        "run_kind": run_kind,
        "out_of_window_dropped": dropped["out_of_window_dropped"],
    }
    if isinstance(failure_tag, str) and failure_tag:
        window["failure_tag"] = failure_tag
    return {
        "blocked": False,
        "problems": [],
        "turns": turns,
        "steps": steps,
        "window": window,
        "dropped": dropped,
    }


def _select_turns(trace):
    turns = list(trace["turns"])
    selection = trace.get("selection") if isinstance(trace.get("selection"), dict) else {}
    if "turn_ids" not in selection:
        return turns
    wanted = selection["turn_ids"]
    if not isinstance(wanted, list) or any(not isinstance(item, str) or not item for item in wanted):
        raise BuildError("selection.turn_ids must be a list of turn ids")
    by_id = {turn["id"]: turn for turn in turns}
    chosen = [by_id[turn_id] for turn_id in wanted if turn_id in by_id]
    order = {turn["id"]: index for index, turn in enumerate(turns)}
    chosen.sort(key=lambda turn: order[turn["id"]])
    return chosen


def _select_steps(trace):
    numbered = []
    for ordinal, step in enumerate(trace.get("tool_steps") or [], 1):
        numbered.append((step.get("step", ordinal), step))
    selection = trace.get("selection") if isinstance(trace.get("selection"), dict) else {}
    if "tool_steps" not in selection:
        return numbered
    wanted = selection["tool_steps"]
    if not isinstance(wanted, list) or any(isinstance(item, bool) or not isinstance(item, int) for item in wanted):
        raise BuildError("selection.tool_steps must be a list of step numbers")
    wanted_set = set(wanted)
    return [pair for pair in numbered if pair[0] in wanted_set]


def _drop_count(trace, kept_turns, kept_steps):
    """Count context that will not be packaged.

    ``prior_dropped``, when set, is the count of items that were never in
    the trace arrays. Otherwise a ``mechanics.thread_turn_count`` larger
    than the trace's turn list contributes the difference.
    """
    if "prior_dropped" in trace:
        prior = trace["prior_dropped"]
        if isinstance(prior, bool) or not isinstance(prior, int) or prior < 0:
            raise BuildError("prior_dropped must be a non-negative integer")
    else:
        mechanics = trace.get("mechanics") if isinstance(trace.get("mechanics"), dict) else {}
        total = mechanics.get("thread_turn_count")
        if isinstance(total, bool) or not isinstance(total, int):
            prior = 0
        else:
            prior = max(0, total - len(trace["turns"]))
    turns_dropped = len(trace["turns"]) - len(kept_turns)
    steps_dropped = len(trace.get("tool_steps") or []) - len(kept_steps)
    return {
        "turns": turns_dropped,
        "tool_steps": steps_dropped,
        "prior": prior,
        "out_of_window_dropped": prior + turns_dropped + steps_dropped,
    }


def _prepare_subjects(trace, policy, bounded, primary, set_at):
    """Resolve tiers with ``taint_check`` and scope the gate to the flagged subject.

    The caller's policy (often a private workspace) stays the source of
    overrides. The gate's subject is the flagged thread or routine, so the
    workspace itself is not a reference inside the clip.
    """
    raw_refs = _gather_refs(trace, bounded, primary)
    resolved = []
    upgrades = []
    for ref in raw_refs:
        item, upgrade = taint_check._resolve_one(policy, _claim(ref), set())
        if upgrade:
            upgrades.append(upgrade)
        resolved.append((ref, item))
    if upgrades:
        return {"blocked": True, "invariant": "no-silent-flips", "problems": upgrades}

    by_key = {}
    for ref, item in resolved:
        by_key[(item["kind"], item["id"])] = item
    primary_item = by_key.get(primary)
    if primary_item is None or primary_item["tier"] not in RANK:
        return {
            "blocked": True,
            "invariant": "default-private",
            "problems": ["flagged subject tier cannot be resolved; failing closed"],
        }
    overrides = []
    for (kind, id_), item in by_key.items():
        if (kind, id_) == primary:
            continue
        overrides.append({
            "subject": {"kind": kind, "id": id_},
            "tier": item["tier"],
            "set_by": "user",
            "set_at": set_at,
        })
    eval_policy = {
        "spec": "clipledger/0.1",
        "policy_id": policy["policy_id"],
        "subject": {"kind": primary[0], "id": primary[1]},
        "tier": primary_item["tier"],
        "default_tier": "private",
        "taint_policy": policy["taint_policy"],
        "inherit": False,
        "overrides": overrides,
    }
    return {
        "blocked": False,
        "eval_policy": eval_policy,
        "references": [_outbound(ref) for ref, _item in resolved],
    }


def _gather_refs(trace, bounded, primary):
    kept_turn_ids = {turn["id"] for turn in bounded["turns"]}
    kept_steps = {number for number, _step in bounded["steps"]}
    refs = [{"kind": primary[0], "id": primary[1], "markers": []}]
    for number, step in bounded["steps"]:
        subject = step.get("subject")
        if not isinstance(subject, dict):
            continue
        refs.append({
            "kind": subject["kind"],
            "id": subject["id"],
            "tier": subject.get("tier", step.get("tier")),
            "markers": _markers(step.get("markers"), subject.get("markers"), [step.get("output")]),
            "connector": step.get("connector") or subject.get("connector"),
            "sha256": subject.get("sha256"),
            "output": step.get("output"),
            "output_truncated": bool(step.get("output_truncated") or subject.get("output_truncated")),
        })
    for ref in trace.get("references") or []:
        if not isinstance(ref, dict):
            raise BuildError("reference must be an object")
        if ref.get("turn_id") and ref["turn_id"] not in kept_turn_ids:
            continue
        if "step" in ref and ref["step"] not in kept_steps:
            continue
        subject = ref["subject"] if isinstance(ref.get("subject"), dict) else ref
        if not isinstance(subject.get("kind"), str) or not isinstance(subject.get("id"), str) or not subject["id"]:
            raise BuildError("reference must have a kind and an id")
        refs.append({
            "kind": subject["kind"],
            "id": subject["id"],
            "tier": ref.get("tier", subject.get("tier")),
            "markers": _markers(ref.get("markers"), subject.get("markers"), [ref.get("output"), subject.get("output")]),
            "connector": ref.get("connector") or subject.get("connector"),
            "sha256": subject.get("sha256"),
            "output": ref.get("output") or subject.get("output"),
            "output_truncated": bool(
                ref.get("output_truncated") or subject.get("output_truncated")
            ),
        })
    return _merge_refs(refs)


def _markers(*groups):
    found = []
    for group in groups:
        if isinstance(group, str):
            group = [group]
        if not isinstance(group, list):
            continue
        found.extend(item for item in group if isinstance(item, str) and item)
    return found


def _merge_tier(current, incoming):
    """Strictest-wins merge for duplicate reference tier claims.

    Unknown or malformed tiers fail closed to ``private``. A missing claim
    does not loosen a known claim.
    """
    if incoming is None:
        return current if current is None or current in RANK else "private"
    if incoming not in RANK:
        return "private"
    if current is None:
        return incoming
    if current not in RANK:
        return "private"
    return current if RANK[current] <= RANK[incoming] else incoming


def _merge_refs(refs):
    merged = []
    index = {}
    for ref in refs:
        key = (ref["kind"], ref["id"])
        if key not in index:
            index[key] = {
                "kind": ref["kind"],
                "id": ref["id"],
                "markers": list(ref.get("markers") or []),
            }
            if ref.get("tier") is not None:
                index[key]["tier"] = ref["tier"] if ref["tier"] in RANK else "private"
            if ref.get("connector"):
                index[key]["connector"] = ref["connector"]
            if ref.get("sha256"):
                index[key]["sha256"] = ref["sha256"]
            if ref.get("output_truncated"):
                index[key]["output_truncated"] = True
            merged.append(index[key])
            continue
        current = index[key]
        current["markers"].extend(ref.get("markers") or [])
        if ref.get("tier") is not None or "tier" in current:
            merged_tier = _merge_tier(current.get("tier"), ref.get("tier"))
            if merged_tier is not None:
                current["tier"] = merged_tier
        if ref.get("connector") and "connector" not in current:
            current["connector"] = ref["connector"]
        if ref.get("sha256") and "sha256" not in current:
            current["sha256"] = ref["sha256"]
        if ref.get("output_truncated"):
            current["output_truncated"] = True
    for ref in merged:
        ref["markers"] = _dedupe(ref["markers"])
    return merged


CONTENT_KINDS = {
    "file", "tool-output", "memory", "prompt-file",
    "connector-output", "browser-state", "directory",
}


def missing_redaction_material(references, redacted_ids, redact_texts=None):
    """Fail closed when a private reference cannot be verified as removed.

    Shareable packaging needs the local confidential text (markers or full
    tool output) so the redactor can prove quoted secrets left the payload.
    Truncated markers are never treated as complete.
    """
    problems = []
    texts = [text for text in (redact_texts or []) if isinstance(text, str) and text]
    by_id = {}
    for ref in references or []:
        if not isinstance(ref, dict) or not isinstance(ref.get("id"), str):
            continue
        by_id.setdefault(ref["id"], []).append(ref)
    for ref_id in redacted_ids or []:
        if not isinstance(ref_id, str) or not ref_id:
            problems.append("private reference is missing an id; failing closed")
            continue
        group = by_id.get(ref_id) or []
        markers = []
        truncated = False
        kinds = set()
        for ref in group:
            kinds.add(ref.get("kind"))
            if ref.get("output_truncated") or ref.get("truncated"):
                truncated = True
            for marker in ref.get("markers") or []:
                if isinstance(marker, str) and marker:
                    markers.append(marker)
            output = ref.get("output")
            if isinstance(output, str) and output:
                markers.append(output)
        if truncated:
            problems.append(
                f"private reference {ref_id} has truncated redaction material; failing closed"
            )
            continue
        if markers:
            continue
        if not group:
            if texts:
                continue
            problems.append(
                f"private reference {ref_id} is missing redaction material; failing closed"
            )
            continue
        if kinds & CONTENT_KINDS or not kinds:
            problems.append(
                f"private reference {ref_id} is missing redaction material; failing closed"
            )
            continue
        if "bot" in kinds and not texts:
            problems.append(
                f"private reference {ref_id} is missing redaction material; failing closed"
            )
    return problems


def _dedupe(items):
    seen, out = set(), []
    for item in items:
        if item in seen:
            continue
        seen.add(item)
        out.append(item)
    return out


def _claim(ref):
    body = {"kind": ref["kind"], "id": ref["id"]}
    if ref.get("tier") is not None:
        body["tier"] = ref["tier"]
    if ref.get("sha256"):
        body["sha256"] = ref["sha256"]
    return body


def _outbound(ref):
    """Reference passed to the gate and the redactor. Tier claims stay on the policy."""
    body = {"kind": ref["kind"], "id": ref["id"], "markers": list(ref.get("markers") or [])}
    if ref.get("connector"):
        body["connector"] = ref["connector"]
    if ref.get("output_truncated"):
        body["output_truncated"] = True
    if isinstance(ref.get("output"), str) and ref["output"]:
        body["output"] = ref["output"]
    return body


def _plan(eval_policy, window, references, requested, on_taint, tier_changes, action):
    def gate(export_tier, redacted_ids):
        return taint_check.evaluate({
            "policy": eval_policy,
            "window": window,
            "references": references,
            "redacted_ids": sorted(set(redacted_ids)),
            "export_tier": export_tier,
            "tier_changes": tier_changes,
        })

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
    tier = requested or computed
    if tier == "mechanics-only":
        return {"action": "mechanics", "redacted_ids": []}
    return {"action": "share", "tier": tier, "redacted_ids": list(redacted_ids)}


def _candidate(trace, ctx, bounded, references, plan):
    tier = "mechanics-only" if plan["action"] == "mechanics" else plan["tier"]
    redacted = set(plan.get("redacted_ids") or [])
    outbound = []
    for ref in references:
        body = dict(ref)
        body["markers"] = list(ref.get("markers") or [])
        if ref["id"] in redacted:
            body["redact"] = True
        outbound.append(body)
    payload_turns = [
        {"index": index, "role": turn["role"], "content": turn["content"]}
        for index, turn in enumerate(bounded["turns"], 1)
    ]
    candidate = {
        "clip_id": ctx["clip_id"],
        "captured_at": trace["captured_at"],
        "scope_tier": tier,
        "window": bounded["window"],
        "mechanics": _mechanics(trace, bounded["steps"]),
        "turns": payload_turns,
        "policy": plan["policy"],
        "references": outbound,
        "redact_spans": _redact_spans(trace, bounded["turns"]),
        "redact_texts": [text for text in (trace.get("redact_texts") or []) if isinstance(text, str)],
        "tier_changes": trace.get("tier_changes") or [],
    }
    summary = _summary(trace)
    if summary is not None:
        candidate["summary"] = summary
    provenance = trace.get("provenance")
    if tier in SHAREABLE and isinstance(provenance, dict):
        candidate["provenance"] = provenance
    elif tier == "attributed-open":
        candidate["provenance"] = provenance
    return candidate


def _summary(trace):
    flag = trace.get("flag") if isinstance(trace.get("flag"), dict) else {}
    summary = flag.get("summary", trace.get("summary"))
    if summary is None:
        return None
    if not isinstance(summary, str):
        raise BuildError("summary must be a string")
    return summary


def _mechanics(trace, kept_steps):
    raw = trace.get("mechanics") if isinstance(trace.get("mechanics"), dict) else {}
    run = trace.get("run") if isinstance(trace.get("run"), dict) else {}
    mechanics = {key: raw[key] for key in MECHANICS_COPY if key in raw}
    if "model_id" not in mechanics and isinstance(run.get("model_id"), str):
        mechanics["model_id"] = run["model_id"]
    if "client_version" not in mechanics and isinstance(run.get("client_version"), str):
        mechanics["client_version"] = run["client_version"]
    sequence = []
    for index, (_number, step) in enumerate(kept_steps, 1):
        item = {"step": index, "kind": step["kind"], "status": step["status"]}
        if isinstance(step.get("error_class"), str) and step["error_class"]:
            item["error_class"] = step["error_class"]
        sequence.append(item)
    if sequence:
        mechanics["tool_sequence"] = sequence
    return mechanics


def _redact_spans(trace, kept_turns):
    """Translate ``turn_id`` spans onto the kept payload indexes."""
    id_to_index = {turn["id"]: index for index, turn in enumerate(kept_turns, 1)}
    spans = []
    for span in trace.get("redact_spans") or []:
        if not isinstance(span, dict):
            raise BuildError("redact span must be an object")
        if "turn_id" in span:
            index = id_to_index.get(span["turn_id"])
            if index is None:
                continue
            spans.append({"turn_index": index, "start": span["start"], "end": span["end"]})
        else:
            spans.append(span)
    return spans


def _packaged(ctx, envelope, dropped):
    exported = json.dumps(envelope, indent=2, ensure_ascii=False) + "\n"
    digest = hashlib.sha256(exported.encode("utf-8")).hexdigest()
    if ctx["approve"]:
        receipt = _ledger_body(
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
        _require_ledger(receipt)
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


def _blocked(ctx, invariant, problems, dropped=None):
    receipt = _ledger_body(
        entry_type="blocked",
        clip_id=ctx["clip_id"],
        entry_id=ctx["entry_id"],
        recorded_at=ctx["recorded_at"],
        destination=None,
        scope_tier="private",
        envelope_sha256=None,
        payload_sha256=None,
        exported_bytes=None,
        approved=False,
        blocked_by=invariant,
    )
    _require_ledger(receipt)
    return {
        "ok": False,
        "blocked_by_invariant": invariant,
        "problems": list(problems),
        "envelope": None,
        "exported_bytes": None,
        "envelope_sha256": None,
        "receipt": receipt,
        "receipt_kind": "blocked",
        "dropped": dropped,
    }


def _ledger_body(
    *,
    entry_type,
    clip_id,
    entry_id,
    recorded_at,
    destination,
    scope_tier,
    envelope_sha256,
    payload_sha256,
    exported_bytes,
    approved,
    blocked_by,
):
    return {
        "spec": "clipledger/0.1",
        "entry_id": entry_id,
        "entry_type": entry_type,
        "clip_id": clip_id,
        "recorded_at": recorded_at,
        "destination": destination,
        "scope_tier": scope_tier,
        "envelope_sha256": envelope_sha256,
        "payload_sha256": payload_sha256,
        "exported_bytes": exported_bytes,
        "approved_by_user": approved,
        "blocked_by_invariant": blocked_by,
        "revoked": False,
        "revoked_at": None,
        "prev_entry_sha256": None,
    }


def _require_ledger(entry):
    errors = sorted(_LEDGER_VALIDATOR.iter_errors(entry), key=lambda err: list(err.path))
    if errors:
        detail = "; ".join(err.message for err in errors[:3])
        raise BuildError(f"receipt is not a valid ledger entry: {detail}")


def _mint(prefix, explicit, pattern):
    if explicit is None:
        return prefix + secrets.token_hex(8)
    if not isinstance(explicit, str) or not pattern.fullmatch(explicit):
        raise BuildError(f"identifier {explicit!r} does not match {pattern.pattern}")
    return explicit


def main(argv=None):
    parser = argparse.ArgumentParser(
        description="Build a ClipLedger clip, receipt, and optional ledger entry from a raw agent trace.",
    )
    parser.add_argument("--trace", required=True, help="Raw agent trace JSON (trace_kind agent-trace)")
    parser.add_argument("--policy", required=True, help="Scope policy JSON (schemas/scope-policy.json)")
    parser.add_argument("--out-clip", help="Write the schema-valid clip envelope here")
    parser.add_argument("--out-receipt", help="Write the pre-upload receipt JSON here")
    parser.add_argument(
        "--append-ledger",
        help="Append the receipt to this JSONL ledger, continuing prev_entry_sha256. Implies --approve for an export.",
    )
    parser.add_argument("--destination", help="Receipt destination label (default: local-preview)")
    parser.add_argument(
        "--approve",
        action="store_true",
        help="Accept the exact receipt bytes. Required to record an export unless --append-ledger is set.",
    )
    parser.add_argument(
        "--on-taint",
        choices=ON_TAINT,
        help="How to treat a private reference: policy (default), block, or mechanics-only",
    )
    parser.add_argument("--export-tier", choices=UPLOADABLE, help="Requested tier. Cannot raise the effective tier.")
    parser.add_argument("--clip-id", help="Clip id (default: generated, or the trace's clip_id)")
    parser.add_argument("--entry-id", help="Ledger entry id (default: generated)")
    parser.add_argument("--recorded-at", help="RFC 3339 time for the receipt (default: captured_at)")
    parser.add_argument(
        "--strict-window",
        action="store_true",
        help="Abort when the trace exceeds 6 turns or 24 tool steps instead of trimming",
    )
    args = parser.parse_args(argv)
    try:
        trace = json.loads(pathlib.Path(args.trace).read_text(encoding="utf-8"))
        policy = json.loads(pathlib.Path(args.policy).read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        print(f"clip_builder: {exc}", file=sys.stderr)
        return 2
    try:
        result = build(
            trace,
            policy,
            destination=args.destination,
            approve=bool(args.approve or args.append_ledger),
            on_taint=args.on_taint,
            export_tier=args.export_tier,
            clip_id=args.clip_id,
            entry_id=args.entry_id,
            recorded_at=args.recorded_at,
            strict_window=args.strict_window,
        )
    except BuildError as exc:
        print(f"clip_builder: {exc}", file=sys.stderr)
        return 2

    entry = result["receipt"]
    if args.append_ledger:
        try:
            entry = append_ledger(args.append_ledger, entry)
        except BuildError as exc:
            print(f"clip_builder: {exc}", file=sys.stderr)
            return 2
    try:
        if args.out_clip and result["exported_bytes"] is not None:
            pathlib.Path(args.out_clip).write_text(result["exported_bytes"], encoding="utf-8")
        if args.out_receipt:
            pathlib.Path(args.out_receipt).write_text(
                json.dumps(entry, indent=2, ensure_ascii=False) + "\n",
                encoding="utf-8",
            )
    except OSError as exc:
        print(f"clip_builder: {exc}", file=sys.stderr)
        return 2

    if result["ok"]:
        envelope = result["envelope"]
        print(f"clip_id: {envelope['clip_id']}")
        print(f"scope_tier: {envelope['scope_tier']}")
        print(
            "window: "
            f"turns_included={envelope['window']['turns_included']} "
            f"tool_steps_included={envelope['window'].get('tool_steps_included', 0)} "
            f"out_of_window_dropped={envelope['window'].get('out_of_window_dropped', 0)}"
        )
        taint = envelope["taint_check"]
        print(
            "taint_check: passed "
            f"private_refs_redacted={taint['private_refs_redacted']} "
            f"private_refs_in_payload={taint['private_refs_in_payload']}"
        )
        print(f"envelope_sha256: {result['envelope_sha256']}")
        print(f"receipt: {result['receipt_kind']}")
        if args.append_ledger:
            print(f"ledger: {args.append_ledger}")
        print("approved locally; nothing transmitted")
        return 0

    print(f"blocked_by_invariant: {result['blocked_by_invariant']}")
    for problem in result["problems"]:
        print(f"  {problem}")
    if args.append_ledger:
        print(f"ledger: {args.append_ledger}")
    return 1


if __name__ == "__main__":
    sys.exit(main())
