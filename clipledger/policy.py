"""Scope-policy helpers. New subjects start private (Invariant 1)."""
from __future__ import annotations

import json
import re
import secrets
from datetime import datetime, timezone
from pathlib import Path

from clipledger.errors import ClipLedgerError

SPEC = "clipledger/0.1"
TIERS = ("private", "mechanics-only", "clip-shareable", "attributed-open")
RANK = {tier: index for index, tier in enumerate(TIERS)}
UPLOADABLE = TIERS[1:]
SHAREABLE = ("clip-shareable", "attributed-open")
POLICY_ID = re.compile(r"^sp_[A-Za-z0-9_-]{4,64}$")
CONTROLLED = re.compile(r"^[a-z0-9_-]{1,64}$")
SOURCE_ID = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.:-]{0,127}$")
CLIP_ID = re.compile(r"^cl_[A-Za-z0-9_-]{6,64}$")
ENTRY_ID = re.compile(r"^le_[A-Za-z0-9_-]{4,64}$")
MAX_TURNS = 6
MAX_TOOL_STEPS = 24
TRIGGERS = ("user_disengagement_flag", "user_manual_selection", "user_bug_report")
RUN_KINDS = ("interactive", "routine_wake", "background_run")
AGENTIC_RUNS = {"routine_wake", "background_run"}
HANDOFF_KINDS = {"subagent", "teammate"}
ROLES = ("user", "assistant", "tool", "system")
STRICT_PRIVATE_KINDS = {"connector-output", "browser-state"}
SUBJECT_KINDS = {
    "workspace", "bot", "repo", "directory", "file",
    "thread", "turn", "memory", "tool-output", "prompt-file",
    "connector-output", "browser-state", "routine",
}


def utc_now():
    """RFC 3339 UTC timestamp with a trailing Z."""
    return datetime.now(timezone.utc).replace(microsecond=0).strftime("%Y-%m-%dT%H:%M:%SZ")


def mint(prefix, explicit, pattern):
    if explicit is None:
        return prefix + secrets.token_hex(8)
    if not isinstance(explicit, str) or not pattern.fullmatch(explicit):
        raise ClipLedgerError(f"identifier {explicit!r} does not match {pattern.pattern}")
    return explicit


def strictest(*tiers):
    """Return the most restrictive known tier. Unknown values fail closed."""
    known = [tier if tier in RANK else "private" for tier in tiers if tier is not None]
    if not known:
        return "private"
    return min(known, key=lambda tier: RANK[tier])


def controlled_id(value, fallback="tool"):
    """Coerce a tool or failure name into a mechanics controlled identifier."""
    text = re.sub(r"[^a-z0-9_-]+", "_", str(value or "").strip().lower()).strip("_")
    text = text[:64]
    if text and CONTROLLED.fullmatch(text):
        return text
    return fallback


def load_policy(policy):
    """Accept a policy dict, a JSON path, or None."""
    if policy is None:
        return None
    if isinstance(policy, dict):
        return json.loads(json.dumps(policy))
    path = Path(policy)
    try:
        loaded = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        raise ClipLedgerError(f"cannot read scope policy {path}: {exc}") from exc
    if not isinstance(loaded, dict):
        raise ClipLedgerError("scope policy must be a JSON object")
    return loaded


def default_taint_policy(action="redact-then-reevaluate"):
    if action not in ("block-payload", "redact-then-reevaluate"):
        raise ClipLedgerError(f"unknown private_ref_action {action!r}")
    return {
        "combine": "strictest-wins",
        "private_ref_action": action,
        "unresolved_ref_tier": "private",
        "tier_order": list(TIERS),
    }


def thread_policy(
    thread_id,
    tier="private",
    *,
    kind="thread",
    inherit=True,
    overrides=None,
    action="redact-then-reevaluate",
    policy_id=None,
):
    """Build a schema-shaped policy. ``tier`` other than private is an explicit raise."""
    if kind not in SUBJECT_KINDS:
        raise ClipLedgerError(f"unknown subject kind {kind!r}")
    if not isinstance(thread_id, str) or not thread_id:
        raise ClipLedgerError("thread id must be a non-empty string")
    if tier not in RANK:
        raise ClipLedgerError(f"unknown scope tier {tier!r}")
    return {
        "spec": SPEC,
        "policy_id": mint("sp_", policy_id, POLICY_ID) if policy_id else "sp_" + secrets.token_hex(6),
        "subject": {"kind": kind, "id": thread_id},
        "tier": tier,
        "default_tier": "private",
        "taint_policy": default_taint_policy(action),
        "inherit": bool(inherit),
        "overrides": list(overrides or []),
    }


def user_override(kind, subject_id, tier, *, previous="private", reason=None, set_at=None, sha256=None):
    """Record an explicit user tier declaration."""
    if kind not in SUBJECT_KINDS:
        raise ClipLedgerError(f"unknown subject kind {kind!r}")
    if not isinstance(subject_id, str) or not subject_id:
        raise ClipLedgerError("subject id must be a non-empty string")
    if tier not in RANK:
        raise ClipLedgerError(f"unknown scope tier {tier!r}")
    if previous is not None and previous not in RANK:
        raise ClipLedgerError(f"unknown previous tier {previous!r}")
    if previous in RANK and RANK[tier] > RANK[previous] and kind in STRICT_PRIVATE_KINDS:
        # Raising connector/browser is allowed only as an explicit user override,
        # which this helper is. Inheritance still cannot raise them.
        pass
    subject = {"kind": kind, "id": subject_id}
    if sha256:
        subject["sha256"] = sha256
    body = {
        "subject": subject,
        "tier": tier,
        "set_by": "user",
        "set_at": set_at or utc_now(),
    }
    if previous is not None:
        body["previous_tier"] = previous
    if reason:
        body["reason"] = reason
    return body


def upsert_override(policy, override):
    """Replace any existing override for the same subject."""
    overrides = list(policy.get("overrides") or [])
    key = (override["subject"]["kind"], override["subject"]["id"])
    kept = [
        item for item in overrides
        if not (
            isinstance(item, dict)
            and isinstance(item.get("subject"), dict)
            and (item["subject"].get("kind"), item["subject"].get("id")) == key
        )
    ]
    kept.append(override)
    policy["overrides"] = kept
    policy["updated_at"] = override["set_at"]
    return policy


def resolve_subject_tier(policy, kind, subject_id, claimed=None):
    """Best-effort local tier lookup used while recording. Fail closed."""
    if claimed == "private":
        return "private"
    overrides = policy.get("overrides") or []
    for override in reversed(overrides):
        if not isinstance(override, dict):
            continue
        subject = override.get("subject") if isinstance(override.get("subject"), dict) else {}
        if subject.get("kind") == kind and subject.get("id") == subject_id:
            tier = override.get("tier")
            resolved = tier if tier in RANK else "private"
            if claimed in RANK and RANK[claimed] < RANK[resolved]:
                return claimed
            return resolved
    parent = policy.get("subject") if isinstance(policy.get("subject"), dict) else {}
    if parent.get("kind") == kind and parent.get("id") == subject_id:
        tier = policy.get("tier") if policy.get("tier") in RANK else "private"
        if claimed in RANK and RANK[claimed] < RANK[tier]:
            return claimed
        return tier
    if kind in STRICT_PRIVATE_KINDS:
        return "private"
    if policy.get("inherit") and policy.get("tier") in RANK:
        tier = policy["tier"]
        if claimed in RANK and RANK[claimed] < RANK[tier]:
            return claimed
        return tier
    if claimed in RANK:
        # A shareable claim without a user declaration is ignored; fail closed.
        return "private" if claimed != "private" else "private"
    return "private"


def handoff_chain_tier(hop):
    """Strictest source_scope_tier in a hop and its delegated_from chain."""
    if not isinstance(hop, dict):
        return "private"
    tier = hop.get("source_scope_tier")
    current = tier if tier in RANK else "private"
    prior = hop.get("delegated_from")
    if isinstance(prior, dict):
        current = strictest(current, handoff_chain_tier(prior))
    elif isinstance(prior, list):
        for item in prior:
            current = strictest(current, handoff_chain_tier(item))
    elif prior is not None:
        current = "private"
    if hop.get("kind") not in HANDOFF_KINDS:
        return "private"
    source_id = hop.get("source_id")
    if not isinstance(source_id, str) or not SOURCE_ID.fullmatch(source_id):
        return "private"
    if not isinstance(hop.get("taint_inherited"), bool):
        return "private"
    return current
