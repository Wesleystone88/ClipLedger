#!/usr/bin/env python3
"""Reference taint gate for a candidate ClipLedger clip window.

Evaluates a candidate window and the subjects it references against a
scope-policy document (schemas/scope-policy.json). Enforces SPEC sections
4 and 5:

  1. default-private — missing, unknown, or unreadable tiers fail closed
  2. no silent flips — a tier is raised only by an explicit user action
  3. taint propagation — a remaining private file, memory, tool output,
     connector output, browser state, or incorporated subagent /
     teammate output blocks payload upload; strictest-wins across the
     window and across handoff chains (bot A -> subagent B -> subagent
     C). Connector output and browser state stay private unless a user
     override raises that subject. A mechanics-only hop lowers a
     clip-shareable parent to mechanics-only. A clean handoff does not.
  4. bounded window — interactive turns_included is 1..6; routine_wake
     and background_run may be 0..6; tool_steps_included is 0..24.
     Triggers stay explicit user actions.

On success ``taint_check`` matches the object in schemas/clip-envelope.json
(status passed, private_refs_in_payload 0). On failure ``taint_check`` is
null and ``blocked_by_invariant`` names the invariant that fired. A tainted
window can still pass when ``export_tier`` is ``mechanics-only``: the payload
is treated as fully redacted at the boundary (SPEC 4.4, 6.3).

Candidate JSON::

    {
      "policy": { ... scope-policy.json ... },
      "window": {"turns_included": 2, "turn_ids": ["t_1", "t_2"]},
      "references": [
        {"kind": "thread", "id": "thread-1"},
        {"kind": "file", "id": "proofs/lemma.md", "tier": "private"}
      ],
      "redacted_ids": ["proofs/lemma.md"],
      "export_tier": "clip-shareable",
      "tier_changes": [],
      "handoff": [{
        "source_id": "subagent-b",
        "source_scope_tier": "clip-shareable",
        "kind": "subagent",
        "taint_inherited": true,
        "delegated_from": {
          "source_id": "subagent-c",
          "source_scope_tier": "private",
          "kind": "subagent",
          "taint_inherited": true
        }
      }]
    }

``handoff`` (or ``delegated_from`` when ``handoff`` is omitted) records
output the parent turn or clip incorporated from another bot. The same
object may sit on a reference. ``taint_inherited: false`` does not drop
a stricter ``source_scope_tier``. Unknown, cyclic, or over-deep hops
fail closed to private.

``redacted_ids`` lists subjects removed on the client before this check is
recomputed. ``tier_changes`` lists proposed tier edits
(``from_tier``, ``to_tier``, ``set_by``, optional ``event``). Updates,
migrations, sync, and re-auth may not raise a tier.

Usage: python3 reference/taint_check.py candidate.json
"""
import json, pathlib, re, sys
import jsonschema

ROOT = pathlib.Path(__file__).resolve().parent.parent
_ENVELOPE = json.loads((ROOT / "schemas" / "clip-envelope.json").read_text())
_TAINT_VALIDATOR = jsonschema.Draft202012Validator(_ENVELOPE["properties"]["taint_check"])

TIERS = ("private", "mechanics-only", "clip-shareable", "attributed-open")
RANK = {tier: index for index, tier in enumerate(TIERS)}
UPLOADABLE = TIERS[1:]
SUBJECT_KINDS = {
    "workspace", "bot", "repo", "directory", "file",
    "thread", "turn", "memory", "tool-output", "prompt-file",
    "connector-output", "browser-state", "routine",
}
CONTAINS = {
    "workspace": {
        "bot", "repo", "directory", "file", "thread", "turn", "memory",
        "tool-output", "prompt-file", "connector-output", "browser-state", "routine",
    },
    "bot": {
        "thread", "turn", "memory", "tool-output",
        "connector-output", "browser-state", "routine",
    },
    "repo": {"directory", "file", "prompt-file"},
    "directory": {"directory", "file", "prompt-file"},
    "thread": {"turn", "tool-output", "connector-output", "browser-state"},
}
# Third-party data. A shareable parent must not inherit onto these.
STRICT_PRIVATE_KINDS = {"connector-output", "browser-state"}
RUN_KINDS = ("interactive", "routine_wake", "background_run")
AGENTIC_RUNS = {"routine_wake", "background_run"}
TRIGGERS = ("user_disengagement_flag", "user_manual_selection", "user_bug_report")
MAX_TURNS = 6
MAX_TOOL_STEPS = 24
SILENT_ACTORS = {
    "update", "app-update", "app", "migration", "sync",
    "re-auth", "reauth", "re-authentication", "system",
}
HANDOFF_KINDS = {"subagent", "teammate"}
MAX_HANDOFF_DEPTH = 8
_SOURCE_ID = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.:-]{0,127}$")


def evaluate(candidate):
    """Return ``{passed, blocked_by_invariant, problems, taint_check, resolved}``."""
    policy = candidate.get("policy") if isinstance(candidate.get("policy"), dict) else {}
    window = candidate.get("window") if isinstance(candidate.get("window"), dict) else {}
    references = candidate.get("references") if isinstance(candidate.get("references"), list) else []
    redacted_ids = set(candidate.get("redacted_ids") or [])
    export_tier = candidate.get("export_tier")
    problems = []

    structural = _policy_problems(policy)
    if structural:
        return _block(structural[0], structural[1])
    problems.extend(_override_problems(policy.get("overrides") or []))
    problems.extend(_change_problems(candidate.get("tier_changes") or []))
    if problems:
        return _block("no-silent-flips", problems)

    window_problem = _window_problem(window)
    if window_problem:
        return _block("bounded-window", [window_problem])

    if export_tier is not None and export_tier not in UPLOADABLE:
        return _block("default-private", [f"export_tier {export_tier!r} cannot be packaged"])

    resolved, upgrades = _resolve_all(
        policy, references, redacted_ids, _declared_handoff(candidate))
    if upgrades:
        return _block("no-silent-flips", upgrades, resolved)

    return _decide(policy, resolved, export_tier, problems)


def _policy_problems(policy):
    if policy.get("default_tier") != "private":
        return ("default-private", ["default_tier must be private; failing closed"])
    subject = policy.get("subject") if isinstance(policy.get("subject"), dict) else {}
    if subject.get("kind") not in SUBJECT_KINDS or not isinstance(subject.get("id"), str) or not subject.get("id"):
        return ("default-private", ["policy subject is missing or unknown; failing closed"])
    if policy.get("tier") not in RANK:
        return ("default-private", ["policy tier is missing or unknown; failing closed"])
    taint = policy.get("taint_policy") if isinstance(policy.get("taint_policy"), dict) else {}
    if taint.get("unresolved_ref_tier") != "private":
        return ("default-private", ["unresolved references must be treated as private"])
    if taint.get("combine") != "strictest-wins":
        return ("no-silent-flips", ["taint combine must be strictest-wins"])
    if taint.get("private_ref_action") not in ("block-payload", "redact-then-reevaluate"):
        return ("taint-propagation", ["private_ref_action is missing or unknown"])
    order = taint.get("tier_order", list(TIERS))
    if list(order) != list(TIERS):
        return ("no-silent-flips", ["tier_order does not match the normative order"])
    return None


def _override_problems(overrides):
    problems = []
    for override in overrides:
        if not isinstance(override, dict):
            problems.append("disallowed override: entry is not an object")
            continue
        subject = override.get("subject") if isinstance(override.get("subject"), dict) else {}
        label = f"{subject.get('kind')}:{subject.get('id')}"
        tier = override.get("tier")
        previous = override.get("previous_tier")
        set_by = override.get("set_by")
        event = str(override.get("event") or override.get("source") or "").lower()
        if tier not in RANK:
            problems.append(f"disallowed override {label}: unknown tier {tier!r}")
            continue
        raising = previous in RANK and RANK[tier] > RANK[previous]
        silent = set_by != "user" or event in SILENT_ACTORS
        if silent and (raising or tier != "private"):
            actor = event or set_by
            problems.append(f"disallowed override {label}: {actor!r} cannot set tier {tier}")
    return problems


def _change_problems(changes):
    problems = []
    if not isinstance(changes, list):
        return ["disallowed override: tier_changes is not a list"]
    for change in changes:
        if not isinstance(change, dict):
            problems.append("disallowed override: tier change is not an object")
            continue
        subject = change.get("subject") if isinstance(change.get("subject"), dict) else change
        label = f"{subject.get('kind')}:{subject.get('id')}"
        previous = change.get("from_tier", change.get("from"))
        tier = change.get("to_tier", change.get("to"))
        set_by = change.get("set_by")
        event = str(change.get("event") or change.get("source") or "").lower()
        if tier not in RANK:
            problems.append(f"disallowed override {label}: unknown tier {tier!r}")
            continue
        raising = previous not in RANK or RANK[tier] > RANK[previous]
        silent = set_by != "user" or event in SILENT_ACTORS
        if silent and raising and not (tier == "private" and previous not in RANK):
            actor = event or set_by
            problems.append(
                f"disallowed override {label}: {actor!r} cannot raise {previous!r} to {tier}")
    return problems


def _window_problem(window):
    if "run_kind" in window and window.get("run_kind") not in RUN_KINDS:
        return f"window.run_kind {window.get('run_kind')!r} is not a known run kind"
    run_kind = window.get("run_kind") or "interactive"
    turns = window.get("turns_included")
    floor = 0 if run_kind in AGENTIC_RUNS else 1
    if isinstance(turns, bool) or not isinstance(turns, int) or not floor <= turns <= MAX_TURNS:
        if run_kind in AGENTIC_RUNS:
            return (
                f"window.turns_included must be between 0 and {MAX_TURNS} "
                f"for {run_kind}, got {turns!r}"
            )
        return f"window.turns_included must be between 1 and {MAX_TURNS}, got {turns!r}"
    if "tool_steps_included" in window:
        steps = window.get("tool_steps_included")
        if isinstance(steps, bool) or not isinstance(steps, int) or not 0 <= steps <= MAX_TOOL_STEPS:
            return (
                f"window.tool_steps_included must be between 0 and {MAX_TOOL_STEPS}, "
                f"got {steps!r}"
            )
    if window.get("trigger") not in TRIGGERS:
        return "window.trigger must be an explicit user action"
    turn_ids = window.get("turn_ids")
    if turn_ids is not None:
        if (
            not isinstance(turn_ids, list)
            or len(turn_ids) != turns
            or len(set(turn_ids)) != len(turn_ids)
            or any(not isinstance(item, str) or not item for item in turn_ids)
        ):
            return f"window.turn_ids must be {turns} unique non-empty ids (max {MAX_TURNS})"
    return None


def _resolve_all(policy, references, redacted_ids, handoff=None):
    subject = policy["subject"]
    items = []
    seen = set()
    upgrades = []
    incoming = list(references)
    if not any(_same_subject(_ref_subject(ref), subject) for ref in incoming):
        incoming.insert(0, {"kind": subject["kind"], "id": subject["id"], "sha256": subject.get("sha256")})
    for ref in incoming:
        if not isinstance(ref, dict):
            items.append(_private_item("<missing>", "<missing>", untagged=True, redacted=False))
            continue
        sub = _ref_subject(ref)
        key = (sub.get("kind"), sub.get("id"))
        if key in seen:
            continue
        seen.add(key)
        item, upgrade = _resolve_one(policy, ref, redacted_ids)
        items.append(item)
        if upgrade:
            upgrades.append(upgrade)
    blobs = []
    if handoff is not None:
        blobs.append(handoff)
    for ref in references:
        blob = _declared_handoff(ref)
        if blob is not None:
            blobs.append(blob)
    hop_items = []
    for blob in blobs:
        hop_items.extend(_handoff_items(blob, redacted_ids))
    _merge_handoff_items(items, hop_items)
    return items, upgrades


def _resolve_one(policy, ref, redacted_ids):
    sub = _ref_subject(ref)
    kind, id_, sha = sub.get("kind"), sub.get("id"), sub.get("sha256")
    claimed = ref.get("tier", sub.get("tier"))
    parent = policy["subject"]
    label = f"{kind}:{id_}"
    if kind not in SUBJECT_KINDS or not isinstance(id_, str) or not id_:
        redacted = _marked_redacted(kind, id_, redacted_ids, parent)
        return _private_item(kind, id_, untagged=True, redacted=redacted), None

    override = _matching_override(policy, kind, id_, sha)
    source = None
    if override is not None:
        tier = override.get("tier")
        source = "override"
    elif _same_subject(sub, parent):
        tier = policy.get("tier")
        source = "policy"
    elif policy.get("inherit") and _contained(parent, kind, id_):
        if kind in STRICT_PRIVATE_KINDS:
            tier = "private"
            source = "strict-default"
        else:
            tier = policy.get("tier")
            source = "inherit"
    elif claimed == "private":
        tier = "private"
        source = "claim"
    elif claimed in RANK:
        redacted = _marked_redacted(kind, id_, redacted_ids, parent)
        item = _private_item(kind, id_, untagged=True, redacted=redacted)
        return item, (
            f"disallowed override {label}: claimed {claimed} without a user policy declaration")
    else:
        tier = "private"
        source = "untagged"

    if tier not in RANK:
        redacted = _marked_redacted(kind, id_, redacted_ids, parent)
        return _private_item(kind, id_, untagged=True, redacted=redacted), None

    upgrade = None
    if claimed in RANK and RANK[claimed] > RANK[tier]:
        upgrade = f"disallowed override {label}: claimed {claimed} is less restrictive than {tier}"
    elif claimed in RANK and RANK[claimed] < RANK[tier]:
        tier = claimed
        source = "claim"
    elif claimed is not None and claimed not in RANK:
        redacted = _marked_redacted(kind, id_, redacted_ids, parent)
        return _private_item(kind, id_, untagged=True, redacted=redacted), None

    redacted = _marked_redacted(kind, id_, redacted_ids, parent)
    return {
        "kind": kind,
        "id": id_,
        "tier": tier,
        "untagged": source == "untagged",
        "explicit_private": tier == "private" and source != "untagged",
        "redacted": redacted,
        "source": source,
    }, upgrade


def _decide(policy, resolved, export_tier, problems):
    action = policy["taint_policy"]["private_ref_action"]
    if export_tier == "mechanics-only":
        for item in resolved:
            if item["tier"] == "private":
                item["redacted"] = True
        return _ok(_taint_object(resolved, "mechanics-only"), resolved)

    untagged_open = [item for item in resolved if item["untagged"] and item["tier"] == "private" and not item["redacted"]]
    if untagged_open:
        labels = ", ".join(f"{item['kind']}:{item['id']}" for item in untagged_open)
        problems.append(f"untagged subject treated as private: {labels}")
        return _block("default-private", problems, resolved)

    private_items = [item for item in resolved if item["tier"] == "private"]
    if action == "block-payload" and private_items:
        problems.append("private reference blocks payload upload")
        return _block("taint-propagation", problems, resolved)

    explicit_open = [item for item in private_items if item["explicit_private"] and not item["redacted"]]
    if explicit_open:
        labels = ", ".join(f"{item['kind']}:{item['id']}" for item in explicit_open)
        problems.append(f"private reference remains in payload: {labels}")
        return _block("taint-propagation", problems, resolved)

    active = [item for item in resolved if not item["redacted"]]
    computed = min(active, key=lambda item: RANK[item["tier"]])["tier"]
    if computed == "private":
        problems.append("effective tier is private; payload upload is blocked")
        return _block("taint-propagation", problems, resolved)
    if export_tier is None:
        export_tier = computed
    elif RANK[export_tier] > RANK[computed]:
        problems.append(f"cannot raise effective tier {computed} to {export_tier}")
        return _block("no-silent-flips", problems, resolved)
    return _ok(_taint_object(resolved, export_tier), resolved)


def _taint_object(resolved, effective_tier):
    private_items = [item for item in resolved if item["tier"] == "private"]
    seen = len(private_items)
    redacted = sum(1 for item in private_items if item["redacted"])
    return {
        "status": "passed",
        "refs_examined": len(resolved),
        "private_refs_seen": seen,
        "private_refs_redacted": redacted,
        "private_refs_in_payload": seen - redacted,
        "unresolved_refs": sum(1 for item in private_items if item["untagged"] and not item["redacted"]),
        "effective_tier": effective_tier,
    }


def _declared_handoff(mapping):
    """Handoff record on a candidate or reference, or None when it declares none.

    ``delegated_from`` aliases the whole record only when ``handoff`` is omitted.
    Nested ``delegated_from`` hops are walked by ``_iter_hops``.
    """
    if not isinstance(mapping, dict):
        return None
    if "handoff" in mapping:
        return mapping.get("handoff")
    if "delegated_from" in mapping:
        return mapping.get("delegated_from")
    return None


def _handoff_items(blob, redacted_ids):
    return [_hop_item(hop, redacted_ids) for hop in _iter_hops(blob, 1, set())]


def _iter_hops(node, depth, seen):
    """Yield each hop dict. Malformed, cyclic, and over-deep nodes fail closed."""
    if depth > MAX_HANDOFF_DEPTH:
        yield {"source_id": "<handoff-depth>", "_malformed": True}
        return
    if isinstance(node, list):
        for item in node:
            yield from _iter_hops(item, depth, seen)
        return
    if not isinstance(node, dict):
        yield {"source_id": "<malformed-handoff>", "_malformed": True}
        return
    source_id = node.get("source_id")
    if isinstance(source_id, str) and source_id in seen:
        yield {"source_id": source_id, "_malformed": True}
        return
    if isinstance(source_id, str) and source_id:
        seen.add(source_id)
    yield node
    prior = node.get("delegated_from")
    if prior is not None:
        yield from _iter_hops(prior, depth + 1, seen)
    if isinstance(source_id, str) and source_id in seen:
        seen.discard(source_id)


def _hop_item(hop, redacted_ids):
    source_id = hop.get("source_id")
    label = source_id if isinstance(source_id, str) and source_id else "<malformed-handoff>"
    redacted = label in redacted_ids or f"bot:{label}" in redacted_ids
    if hop.get("_malformed") or not _well_formed_hop(hop):
        item = _private_item("bot", label, untagged=True, redacted=redacted)
        item["source"] = "handoff"
        return item
    return {
        "kind": "bot",
        "id": source_id,
        "tier": hop["source_scope_tier"],
        "untagged": False,
        "explicit_private": hop["source_scope_tier"] == "private",
        "redacted": redacted,
        "source": "handoff",
        "handoff_kind": hop["kind"],
    }


def _well_formed_hop(hop):
    source_id = hop.get("source_id")
    return (
        isinstance(hop, dict)
        and hop.get("kind") in HANDOFF_KINDS
        and isinstance(source_id, str)
        and _SOURCE_ID.fullmatch(source_id) is not None
        and hop.get("source_scope_tier") in RANK
        and isinstance(hop.get("taint_inherited"), bool)
    )


def _merge_handoff_items(items, hop_items):
    """Fold handoff hops into the reference set. A hop only tightens a tier."""
    for hop in hop_items:
        found = next(
            (item for item in items if item["kind"] == hop["kind"] and item["id"] == hop["id"]),
            None,
        )
        if found is None:
            items.append(hop)
            continue
        if RANK[hop["tier"]] < RANK[found["tier"]]:
            found["tier"] = hop["tier"]
            found["source"] = "handoff"
            found["explicit_private"] = hop["explicit_private"]
            found["untagged"] = hop["untagged"]
        elif hop["tier"] == "private" and hop["explicit_private"]:
            found["explicit_private"] = True
            found["untagged"] = False
        elif hop["untagged"] and found["tier"] == "private" and not found["explicit_private"]:
            found["untagged"] = True
        found["redacted"] = bool(found["redacted"] and hop["redacted"])


def _matching_override(policy, kind, id_, sha):
    found = None
    for override in policy.get("overrides") or []:
        if not isinstance(override, dict):
            continue
        subject = override.get("subject") if isinstance(override.get("subject"), dict) else {}
        if subject.get("kind") != kind or subject.get("id") != id_:
            continue
        if "sha256" in subject and subject.get("sha256") != sha:
            continue
        found = override
    return found


def _contained(parent, kind, id_):
    if kind not in CONTAINS.get(parent.get("kind"), ()):
        return False
    parent_id = parent.get("id") or ""
    if "/" in parent_id or "/" in (id_ or ""):
        parent_id = parent_id.rstrip("/")
        return id_ == parent_id or id_.startswith(parent_id + "/")
    return True


def _marked_redacted(kind, id_, redacted_ids, parent):
    if _same_subject({"kind": kind, "id": id_}, parent):
        return False
    return id_ in redacted_ids or f"{kind}:{id_}" in redacted_ids


def _ref_subject(ref):
    subject = ref.get("subject")
    if isinstance(subject, dict):
        return subject
    return ref


def _same_subject(left, right):
    return left.get("kind") == right.get("kind") and left.get("id") == right.get("id")


def _private_item(kind, id_, untagged, redacted):
    return {
        "kind": kind,
        "id": id_,
        "tier": "private",
        "untagged": untagged,
        "explicit_private": False,
        "redacted": redacted,
        "source": "untagged" if untagged else "claim",
    }


def _block(invariant, problems, resolved=None):
    return {
        "passed": False,
        "blocked_by_invariant": invariant,
        "problems": list(problems),
        "taint_check": None,
        "resolved": resolved or [],
    }


def _ok(taint, resolved):
    errors = sorted(_TAINT_VALIDATOR.iter_errors(taint), key=lambda err: list(err.path))
    if errors:
        raise RuntimeError("taint_check does not match schema: " + errors[0].message)
    return {
        "passed": True,
        "blocked_by_invariant": None,
        "problems": [],
        "taint_check": taint,
        "resolved": resolved,
    }


if __name__ == "__main__":
    if len(sys.argv) != 2:
        print("usage: python3 reference/taint_check.py candidate.json", file=sys.stderr)
        sys.exit(2)
    result = evaluate(json.loads(pathlib.Path(sys.argv[1]).read_text()))
    if result["passed"]:
        print(json.dumps(result["taint_check"], indent=2))
        sys.exit(0)
    print(json.dumps({
        "blocked_by_invariant": result["blocked_by_invariant"],
        "problems": result["problems"],
    }, indent=2))
    sys.exit(1)
