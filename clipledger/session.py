"""High-level ClipLedger session for instrumenting an agent loop."""
from __future__ import annotations

import functools
from dataclasses import dataclass, field
from pathlib import Path

from clipledger.adapters import (
    anthropic_message,
    infer_subject,
    openai_message,
    stringify_output,
    tool_calls_from_response,
    unpack_message,
)
from clipledger.errors import ClipBlocked, ClipLedgerError
from clipledger.ledger import append_entry, envelope_digest, find_export, revocation_entry
from clipledger.pipeline import hop_markers, package_trace
from clipledger.policy import (
    AGENTIC_RUNS,
    CLIP_ID,
    ENTRY_ID,
    HANDOFF_KINDS,
    RANK,
    RUN_KINDS,
    SOURCE_ID,
    SUBJECT_KINDS,
    TRIGGERS,
    controlled_id,
    handoff_chain_tier,
    load_policy,
    mint,
    resolve_subject_tier,
    strictest,
    thread_policy,
    upsert_override,
    user_override,
    utc_now,
)


@dataclass
class ClipResult:
    """Outcome of ``disengage`` / ``export_clip``."""

    ok: bool
    clip_id: str
    envelope: dict | None
    exported_bytes: str | None
    envelope_sha256: str | None
    receipt: dict
    receipt_kind: str
    blocked_by_invariant: str | None = None
    problems: list = field(default_factory=list)
    dropped: dict | None = None
    ledger_entry: dict | None = None
    effective_tier: str = "private"

    def raise_for_block(self):
        if not self.ok:
            raise ClipBlocked(self.blocked_by_invariant, self.problems, result=self)
        return self


@dataclass(frozen=True)
class ClipPreview:
    """Immutable preview of the exact envelope bytes a user may approve.

    Approval must hash these bytes. Packaging is not re-run, so the receipt
    commits to the same clip id, capture timestamp, and SHA-256 the user saw.
    """

    ok: bool
    clip_id: str
    envelope: dict | None
    exported_bytes: str | None
    envelope_sha256: str | None
    receipt: dict
    receipt_kind: str
    blocked_by_invariant: str | None = None
    problems: tuple = ()
    dropped: dict | None = None
    ledger_entry: dict | None = None
    effective_tier: str = "private"
    destination: str | None = None
    recorded_at: str | None = None
    payload_sha256: str | None = None

    def raise_for_block(self):
        if not self.ok:
            raise ClipBlocked(self.blocked_by_invariant, list(self.problems), result=self)
        return self


class ClipLedgerSession:
    """Record turns, tools, and handoffs, then export a bounded clip.

    Usable as a context manager or as a long-lived stateful object. New
    sessions start ``private``. Raising a tier is an explicit constructor
    argument or ``raise_scope`` call. Nothing is packaged until
    ``disengage`` or ``export_clip``.
    """

    def __init__(
        self,
        thread_id=None,
        *,
        policy=None,
        scope_tier=None,
        ledger_path=None,
        destination="local-preview",
        model_id=None,
        client_version="clipledger-sdk/0.1.0",
        run_kind="interactive",
        routine_id=None,
        on_taint="policy",
        inherit=True,
        private_ref_action="redact-then-reevaluate",
        private_key=None,
        author_id=None,
        license=None,
        captured_at=None,
        subject_kind=None,
    ):
        loaded = load_policy(policy)
        if loaded is None:
            if not thread_id and not routine_id:
                raise ClipLedgerError("thread_id or routine_id is required")
            kind = subject_kind or ("routine" if routine_id and not thread_id else "thread")
            subject_id = routine_id if kind == "routine" else thread_id
            tier = scope_tier or "private"
            loaded = thread_policy(
                subject_id,
                tier=tier,
                kind=kind,
                inherit=inherit,
                action=private_ref_action,
            )
        elif scope_tier is not None:
            subject = loaded.get("subject") if isinstance(loaded.get("subject"), dict) else {}
            current = loaded.get("tier") if loaded.get("tier") in RANK else "private"
            if RANK.get(scope_tier, -1) > RANK.get(current, 0):
                upsert_override(
                    loaded,
                    user_override(
                        subject.get("kind") or "thread",
                        subject.get("id") or thread_id,
                        scope_tier,
                        previous=current,
                        reason="explicit user raise for this session",
                    ),
                )
                if subject.get("kind") in (None, "thread", "routine", "bot"):
                    loaded["tier"] = scope_tier
            elif scope_tier in RANK and RANK[scope_tier] < RANK.get(current, 0):
                loaded["tier"] = scope_tier
        if thread_id is None:
            subject = loaded.get("subject") if isinstance(loaded.get("subject"), dict) else {}
            if subject.get("kind") == "thread":
                thread_id = subject.get("id")
        if run_kind not in RUN_KINDS:
            raise ClipLedgerError(f"unknown run_kind {run_kind!r}")
        if on_taint not in ("policy", "block", "mechanics-only"):
            raise ClipLedgerError("on_taint must be policy, block, or mechanics-only")

        self.thread_id = thread_id
        self.routine_id = routine_id
        self.policy = loaded
        self.ledger_path = Path(ledger_path) if ledger_path else None
        self.destination = destination
        self.model_id = model_id
        self.client_version = client_version
        self.run_kind = run_kind
        self.on_taint = on_taint
        self.private_key = private_key
        self.author_id = author_id
        self.license = license
        self.captured_at = captured_at
        self.turns = []
        self.tool_steps = []
        self.references = []
        self.handoffs = []
        self.mechanics = {
            "retry_count": 0,
        }
        self._turn_seq = 0
        self._step_seq = 0
        self._last_result = None
        if model_id:
            self.mechanics["model_id"] = model_id
        if client_version:
            self.mechanics["client_version"] = client_version

    def __enter__(self):
        return self

    def __exit__(self, exc_type, exc, tb):
        return False

    @property
    def scope_tier(self):
        tier = self.policy.get("tier")
        return tier if tier in RANK else "private"

    @property
    def effective_tier(self):
        """Strictest tier among the session subject, references, and handoffs."""
        tiers = [self.scope_tier]
        for ref in self.references:
            tiers.append(resolve_subject_tier(
                self.policy, ref.get("kind"), ref.get("id"), claimed=ref.get("tier"),
            ))
        for step in self.tool_steps:
            subject = step.get("subject")
            if isinstance(subject, dict):
                tiers.append(resolve_subject_tier(
                    self.policy,
                    subject.get("kind"),
                    subject.get("id"),
                    claimed=subject.get("tier", step.get("tier")),
                ))
        for hop in self.handoffs:
            tiers.append(handoff_chain_tier(hop))
        return strictest(*tiers)

    def raise_scope(self, tier, *, kind=None, subject_id=None, reason=None):
        """Explicitly raise a subject. Updates never call this."""
        if tier not in RANK:
            raise ClipLedgerError(f"unknown scope tier {tier!r}")
        kind = kind or (self.policy.get("subject") or {}).get("kind") or "thread"
        subject_id = subject_id or (self.policy.get("subject") or {}).get("id") or self.thread_id
        previous = resolve_subject_tier(self.policy, kind, subject_id)
        upsert_override(
            self.policy,
            user_override(kind, subject_id, tier, previous=previous, reason=reason),
        )
        parent = self.policy.get("subject") or {}
        if parent.get("kind") == kind and parent.get("id") == subject_id:
            self.policy["tier"] = tier
        return self

    def set_mechanics(self, **fields):
        """Set zero-payload mechanics counts and controlled identifiers."""
        allowed = {
            "dropped_constraints", "retry_count", "model_id", "client_version",
            "thread_turn_count", "compaction_count", "approx_context_tokens",
            "constraint_age_turns",
        }
        unknown = set(fields) - allowed
        if unknown:
            raise ClipLedgerError(f"unknown mechanics fields: {', '.join(sorted(unknown))}")
        self.mechanics.update(fields)
        return self

    def record_turn(self, role=None, content=None, *, turn_id=None, references=None, tier=None):
        """Record one chat turn. ``role`` may be a mapping or provider message."""
        if content is None and not isinstance(role, str):
            unpacked_role, text, inferred_id = unpack_message(role)
        else:
            unpacked_role, text, inferred_id = unpack_message(None, role, content if content is not None else "")
        turn_id = turn_id or inferred_id or self._next_turn_id()
        if any(turn["id"] == turn_id for turn in self.turns):
            raise ClipLedgerError(f"duplicate turn id {turn_id}")
        turn = {"id": turn_id, "role": unpacked_role, "content": text}
        if tier is not None:
            turn["tier"] = tier
        self.turns.append(turn)
        for ref in references or []:
            self.add_reference(ref, turn_id=turn_id)
        self.mechanics["thread_turn_count"] = max(
            int(self.mechanics.get("thread_turn_count") or 0),
            len(self.turns),
        )
        return turn_id

    def record_messages(self, messages):
        """Record a sequence of duck-typed chat messages."""
        ids = []
        for message in messages:
            ids.append(self.record_turn(message))
        return ids

    def record_model_response(self, response, *, provider=None):
        """Record an assistant turn from an OpenAI, xAI, Anthropic, or custom response."""
        provider = (provider or "").lower()
        if provider in ("anthropic", "claude") or (
            not provider and _looks_anthropic(response)
        ):
            message = anthropic_message(response)
        else:
            message = openai_message(response)
        turn_id = self.record_turn(message)
        for name, arguments, _call_id in tool_calls_from_response(response):
            if not name:
                continue
            self.record_tool_call(
                name,
                status="ok",
                arguments=arguments,
                subject=infer_subject(arguments, default_id=f"tool-output:{controlled_id(name)}"),
            )
        return turn_id

    def add_reference(self, ref, *, turn_id=None, step=None):
        if not isinstance(ref, dict):
            raise ClipLedgerError("reference must be an object")
        subject = ref["subject"] if isinstance(ref.get("subject"), dict) else ref
        kind, subject_id = subject.get("kind"), subject.get("id")
        if kind not in SUBJECT_KINDS or not isinstance(subject_id, str) or not subject_id:
            raise ClipLedgerError("reference must have a known kind and an id")
        body = {
            "kind": kind,
            "id": subject_id,
            "markers": list(ref.get("markers") or subject.get("markers") or []),
        }
        if ref.get("tier", subject.get("tier")) is not None:
            body["tier"] = ref.get("tier", subject.get("tier"))
        if ref.get("connector") or subject.get("connector"):
            body["connector"] = ref.get("connector") or subject.get("connector")
        if turn_id:
            body["turn_id"] = turn_id
        if step is not None:
            body["step"] = step
        self.references.append(body)
        return body

    def record_tool_call(
        self,
        kind,
        *,
        status="ok",
        subject=None,
        output=None,
        error_class=None,
        markers=None,
        connector=None,
        tier=None,
        arguments=None,
        step=None,
    ):
        """Record one tool step. ``kind`` is coerced to a controlled identifier."""
        self._step_seq += 1
        number = step if step is not None else self._step_seq
        if any(item.get("step") == number for item in self.tool_steps):
            raise ClipLedgerError(f"duplicate tool step number {number}")
        tool_kind = controlled_id(kind)
        tool_status = controlled_id(status, fallback="error" if status != "ok" else "ok")
        body = {"step": number, "kind": tool_kind, "status": tool_status}
        if error_class:
            body["error_class"] = str(error_class)[:128]
        resolved_subject = subject
        if resolved_subject is None and arguments is not None:
            resolved_subject = infer_subject(arguments, default_id=tool_kind)
        if isinstance(resolved_subject, str):
            resolved_subject = {"kind": "tool-output", "id": resolved_subject}
        if isinstance(resolved_subject, dict):
            subject_kind = resolved_subject.get("kind") or "tool-output"
            subject_id = resolved_subject.get("id") or f"tool-output:{tool_kind}:{number}"
            if subject_id == tool_kind:
                subject_id = f"tool-output:{tool_kind}:{number}"
            subject_body = {"kind": subject_kind, "id": subject_id}
            if subject_body["kind"] not in SUBJECT_KINDS:
                raise ClipLedgerError(f"unknown subject kind {subject_body['kind']!r}")
            claimed = tier if tier is not None else resolved_subject.get("tier")
            if claimed is not None:
                subject_body["tier"] = claimed
            marker_list = list(markers or resolved_subject.get("markers") or [])
            output_text = stringify_output(output)
            resolved_tier = resolve_subject_tier(
                self.policy, subject_body["kind"], subject_body["id"], claimed=claimed,
            )
            # Keep tool output off the mechanics path. Markers exist so a private
            # excerpt quoted in a turn can be stripped before export. Unresolved
            # subjects are private, so their full local output is retained.
            private_material = (
                resolved_tier == "private"
                or subject_body["kind"] in ("connector-output", "browser-state")
            )
            if output_text and private_material:
                marker_list.append(output_text)
            if marker_list:
                subject_body["markers"] = marker_list
                body["markers"] = marker_list
            connector_name = connector or resolved_subject.get("connector")
            if connector_name:
                body["connector"] = connector_name
                subject_body["connector"] = connector_name
            body["subject"] = subject_body
            if output_text:
                # Keep the full local output so packaging can recover markers
                # even if a later taint pass classifies the subject as private.
                body["output"] = output_text
            if resolved_subject.get("output_truncated") or (
                isinstance(output, str) and output_text and output.strip() != output_text
                and len(output.strip()) > len(output_text)
            ):
                body["output_truncated"] = True
                subject_body["output_truncated"] = True
        elif markers or output is not None:
            marker_list = list(markers or [])
            output_text = stringify_output(output)
            if output_text:
                marker_list.append(output_text)
                body["output"] = output_text
            if marker_list:
                body["markers"] = marker_list
        if tier is not None:
            body["tier"] = tier
        self.tool_steps.append(body)
        self._step_seq = max(self._step_seq, number)
        return body

    def record_handoff(
        self,
        source_id,
        source_scope_tier,
        kind="subagent",
        *,
        delegated_from=None,
        quoted=None,
        markers=None,
        taint_inherited=None,
        turn_id=None,
    ):
        """Record output incorporated from a subagent or teammate bot."""
        if kind not in HANDOFF_KINDS:
            raise ClipLedgerError("handoff kind must be subagent or teammate")
        if not isinstance(source_id, str) or not SOURCE_ID.fullmatch(source_id):
            raise ClipLedgerError("source_id must be a controlled identifier")
        if source_scope_tier not in RANK:
            raise ClipLedgerError(f"unknown source_scope_tier {source_scope_tier!r}")
        hop = {
            "source_id": source_id,
            "source_scope_tier": source_scope_tier,
            "kind": kind,
        }
        if delegated_from is not None:
            hop["delegated_from"] = delegated_from
        marker_list = [item for item in (markers or []) if isinstance(item, str) and item]
        if isinstance(quoted, str) and quoted:
            marker_list.append(quoted)
            hop["quoted"] = quoted
        if marker_list:
            hop["markers"] = marker_list
        chain_tier = handoff_chain_tier({**hop, "taint_inherited": False})
        if taint_inherited is None:
            taint_inherited = RANK[chain_tier] < RANK[self.effective_tier]
        hop["taint_inherited"] = bool(taint_inherited)
        if turn_id:
            hop["turn_id"] = turn_id
        self.handoffs.append(hop)
        return hop

    def track_tool(self, kind=None, *, subject=None, subject_kind=None, connector=None, tier=None):
        """Decorator that records a tool call around an existing function.

        ``@session.track_tool`` and ``@session.track_tool("file_read")`` both work.
        """
        def decorator(fn, tool_kind=None):
            name = tool_kind or kind or getattr(fn, "__name__", "tool")

            @functools.wraps(fn)
            def wrapped(*args, **kwargs):
                resolved = _resolve_subject(subject, subject_kind, args, kwargs, name)
                try:
                    result = fn(*args, **kwargs)
                except Exception as exc:
                    self.record_tool_call(
                        name,
                        status="error",
                        subject=resolved,
                        error_class=type(exc).__name__,
                        connector=connector,
                        tier=tier,
                    )
                    raise
                self.record_tool_call(
                    name,
                    status="ok",
                    subject=resolved,
                    output=result,
                    connector=connector,
                    tier=tier,
                )
                return result

            wrapped.__clipledger_tool__ = name
            return wrapped

        if callable(kind) and subject is None and subject_kind is None:
            return decorator(kind, getattr(kind, "__name__", "tool"))
        return lambda fn: decorator(fn, kind)

    def wrap_tool(self, fn, kind=None, **kwargs):
        """Wrap a callable tool in one line."""
        return self.track_tool(kind or getattr(fn, "__name__", "tool"), **kwargs)(fn)

    def wrap_dispatcher(self, dispatcher, *, subject_from=None):
        """Wrap an MCP-style ``dispatch(name, arguments)`` callable."""

        @functools.wraps(dispatcher)
        def wrapped(name, arguments=None, **kwargs):
            args = arguments if arguments is not None else kwargs
            subject = None
            if callable(subject_from):
                subject = subject_from(name, args)
            elif args is not None:
                subject = infer_subject(args, default_id=f"tool-output:{controlled_id(name)}")
            try:
                if arguments is None and kwargs:
                    result = dispatcher(name, **kwargs)
                elif arguments is None:
                    result = dispatcher(name)
                else:
                    result = dispatcher(name, arguments)
            except Exception as exc:
                self.record_tool_call(
                    name, status="error", subject=subject, error_class=type(exc).__name__,
                    arguments=args if isinstance(args, dict) else None,
                )
                raise
            self.record_tool_call(
                name, status="ok", subject=subject, output=result,
                arguments=args if isinstance(args, dict) else None,
            )
            return result

        return wrapped

    def to_trace(self, *, trigger=None, failure_tag=None, summary=None, turn_ids=None, tool_steps=None):
        """Return a raw agent-trace document for the reference builder."""
        run = {
            "kind": self.run_kind,
            "model_id": self.model_id,
            "client_version": self.client_version,
        }
        if self.thread_id:
            run["thread"] = {"kind": "thread", "id": self.thread_id}
        if self.routine_id:
            run["routine"] = {"kind": "routine", "id": self.routine_id}
        mechanics = dict(self.mechanics)
        mechanics.setdefault("thread_turn_count", len(self.turns))
        trace = {
            "trace_kind": "agent-trace",
            "captured_at": self.captured_at or utc_now(),
            "run": run,
            "turns": [dict(turn) for turn in self.turns],
            "tool_steps": [self._trace_tool_step(step) for step in self.tool_steps],
            "references": [self._trace_reference(ref) for ref in self.references],
            "mechanics": mechanics,
            "handoff": [dict(hop) for hop in self.handoffs],
            "on_taint": self.on_taint,
        }
        if trigger or failure_tag or summary:
            flag = {}
            if trigger:
                flag["trigger"] = trigger
            if failure_tag:
                flag["failure_tag"] = controlled_id(failure_tag, fallback="")
                if not flag["failure_tag"]:
                    raise ClipLedgerError("failure_tag must be a controlled identifier")
            if summary:
                flag["summary"] = summary
            trace["flag"] = flag
        selection = {}
        if turn_ids is not None:
            selection["turn_ids"] = list(turn_ids)
        if tool_steps is not None:
            selection["tool_steps"] = list(tool_steps)
        if selection:
            trace["selection"] = selection
        markers = hop_markers(trace)
        if markers:
            trace["redact_texts"] = markers
        return trace

    def disengage(self, **kwargs):
        """Flag a disengagement and export a bounded clip."""
        kwargs.setdefault("trigger", "user_disengagement_flag")
        return self.export_clip(**kwargs)

    def prepare_clip(self, **kwargs):
        """Package an immutable preview. Nothing is appended or transmitted."""
        kwargs["approve"] = False
        return self.export_clip(**kwargs)

    def export_clip(
        self,
        *,
        trigger="user_manual_selection",
        failure_tag=None,
        summary=None,
        export_tier=None,
        on_taint=None,
        approve=False,
        destination=None,
        turn_ids=None,
        tool_steps=None,
        strict_window=False,
        clip_id=None,
        entry_id=None,
        recorded_at=None,
        append=None,
        raise_on_block=False,
        sign=None,
        private_key=None,
        author_id=None,
        license=None,
        signed_at=None,
    ):
        """Bound the window, redact, write a receipt, and optionally append the ledger."""
        if trigger not in TRIGGERS:
            raise ClipLedgerError("trigger must be an explicit user action")
        if self.run_kind not in AGENTIC_RUNS and not self.turns:
            result = self._blocked_result(
                "bounded-window",
                ["an interactive window needs at least one turn"],
                clip_id=clip_id,
                entry_id=entry_id,
                recorded_at=recorded_at,
            )
            return self._finish(result, append=append, raise_on_block=raise_on_block)

        requested = export_tier
        if requested is None and (sign or (self.scope_tier == "attributed-open" and (private_key or self.private_key))):
            requested = "attributed-open" if self.effective_tier == "attributed-open" or self.scope_tier == "attributed-open" else requested
        if sign and requested is None:
            requested = "attributed-open" if self.effective_tier == "attributed-open" else None

        trace = self.to_trace(
            trigger=trigger,
            failure_tag=failure_tag,
            summary=summary,
            turn_ids=turn_ids,
            tool_steps=tool_steps,
        )
        try:
            packaged = package_trace(
                trace,
                self.policy,
                destination=destination or self.destination,
                approve=approve,
                on_taint=on_taint or self.on_taint,
                export_tier=requested,
                clip_id=clip_id,
                entry_id=entry_id,
                recorded_at=recorded_at,
                strict_window=strict_window,
                private_key=private_key if private_key is not None else self.private_key,
                author_id=author_id or self.author_id,
                license=license or self.license,
                signed_at=signed_at,
            )
        except ClipLedgerError:
            raise

        clip_id = (packaged.get("envelope") or packaged["receipt"]).get("clip_id") or packaged["receipt"]["clip_id"]
        effective = packaged["envelope"]["scope_tier"] if packaged.get("envelope") else "private"
        if not approve and packaged["ok"]:
            envelope = packaged.get("envelope") or {}
            preview = ClipPreview(
                ok=True,
                clip_id=clip_id,
                envelope=envelope,
                exported_bytes=packaged.get("exported_bytes"),
                envelope_sha256=packaged.get("envelope_sha256"),
                receipt=dict(packaged["receipt"]),
                receipt_kind="preview",
                blocked_by_invariant=None,
                problems=tuple(packaged.get("problems") or []),
                dropped=packaged.get("dropped"),
                effective_tier=effective,
                destination=destination or self.destination,
                recorded_at=packaged["receipt"].get("recorded_at"),
                payload_sha256=envelope.get("payload_sha256"),
            )
            return self._finish(preview, append=append, approve=False, raise_on_block=raise_on_block)

        result = ClipResult(
            ok=packaged["ok"],
            clip_id=clip_id,
            envelope=packaged.get("envelope"),
            exported_bytes=packaged.get("exported_bytes"),
            envelope_sha256=packaged.get("envelope_sha256"),
            receipt=packaged["receipt"],
            receipt_kind=packaged["receipt_kind"],
            blocked_by_invariant=packaged.get("blocked_by_invariant"),
            problems=list(packaged.get("problems") or []),
            dropped=packaged.get("dropped"),
            effective_tier=effective,
        )
        return self._finish(result, append=append, approve=approve, raise_on_block=raise_on_block)

    def approve_preview(
        self,
        preview,
        *,
        approved_sha256,
        entry_id=None,
        recorded_at=None,
        append=None,
        raise_on_block=False,
    ):
        """Write an export receipt from immutable preview bytes.

        ``approved_sha256`` must equal ``preview.envelope_sha256``, and those
        bytes are hashed again before the receipt is written. The clip is not
        rebuilt.
        """
        if not isinstance(preview, ClipPreview):
            raise ClipLedgerError("approve_preview requires a ClipPreview")
        if not preview.ok or not preview.exported_bytes or not preview.envelope_sha256:
            result = ClipResult(
                ok=False,
                clip_id=preview.clip_id,
                envelope=None,
                exported_bytes=None,
                envelope_sha256=None,
                receipt=dict(preview.receipt),
                receipt_kind=preview.receipt_kind or "blocked",
                blocked_by_invariant=preview.blocked_by_invariant,
                problems=list(preview.problems),
                dropped=preview.dropped,
                effective_tier="private",
            )
            return self._finish(result, append=append, approve=True, raise_on_block=raise_on_block)
        if not isinstance(approved_sha256, str) or not approved_sha256:
            raise ClipLedgerError("approved_sha256 is required")
        digest = envelope_digest(preview.exported_bytes)
        if approved_sha256 != preview.envelope_sha256 or digest != preview.envelope_sha256:
            raise ClipLedgerError("approved_sha256 does not match the preview bytes")
        if digest != approved_sha256:
            raise ClipLedgerError("preview bytes do not match approved_sha256")

        from clipledger._reference import load_reference
        load_reference()
        from clipledger import _reference

        envelope = preview.envelope if isinstance(preview.envelope, dict) else None
        if envelope is None:
            raise ClipLedgerError("preview is missing the envelope")
        payload_sha256 = preview.payload_sha256
        if payload_sha256 is None:
            payload_sha256 = envelope.get("payload_sha256")
        recorded = recorded_at or preview.recorded_at or self.captured_at or utc_now()
        destination = preview.destination or self.destination
        try:
            receipt = _reference.clip_builder._ledger_body(
                entry_type="export",
                clip_id=preview.clip_id,
                entry_id=mint("le_", entry_id, ENTRY_ID),
                recorded_at=recorded,
                destination=destination,
                scope_tier=envelope.get("scope_tier") or preview.effective_tier,
                envelope_sha256=preview.envelope_sha256,
                payload_sha256=payload_sha256,
                exported_bytes=preview.exported_bytes,
                approved=True,
                blocked_by=None,
            )
            _reference.clip_builder._require_ledger(receipt)
        except _reference.clip_builder.BuildError as exc:
            raise ClipLedgerError(str(exc)) from exc
        result = ClipResult(
            ok=True,
            clip_id=preview.clip_id,
            envelope=envelope,
            exported_bytes=preview.exported_bytes,
            envelope_sha256=preview.envelope_sha256,
            receipt=receipt,
            receipt_kind="export",
            dropped=preview.dropped,
            effective_tier=envelope.get("scope_tier") or preview.effective_tier,
        )
        return self._finish(result, append=append, approve=True, raise_on_block=raise_on_block)

    def revoke_clip(
        self,
        clip_id=None,
        *,
        reason,
        entry_id=None,
        destination=None,
        revoked_at=None,
        recorded_at=None,
        tombstone_id=None,
    ):
        """Append a revocation tombstone. Earlier export bytes stay unchanged."""
        if self.ledger_path is None:
            raise ClipLedgerError("revoke_clip needs a ledger_path")
        if clip_id is None and self._last_result is not None:
            clip_id = self._last_result.clip_id
        if clip_id is None and entry_id is None:
            raise ClipLedgerError("revoke_clip needs a clip_id or entry_id")
        target = find_export(self.ledger_path, clip_id=clip_id, entry_id=entry_id)
        tombstone = revocation_entry(
            target,
            reason=reason,
            destination=destination,
            revoked_at=revoked_at,
            recorded_at=recorded_at,
            entry_id=tombstone_id,
        )
        return append_entry(self.ledger_path, tombstone)

    def _trace_tool_step(self, step):
        body = dict(step)
        subject = body.get("subject")
        if isinstance(subject, dict):
            subject = dict(subject)
            body["subject"] = subject
            resolved = resolve_subject_tier(
                self.policy,
                subject.get("kind"),
                subject.get("id"),
                claimed=subject.get("tier", body.get("tier")),
                sha256=subject.get("sha256"),
            )
            output_text = body.get("output") if isinstance(body.get("output"), str) else None
            markers = list(body.get("markers") or subject.get("markers") or [])
            if resolved == "private" and output_text and output_text not in markers:
                markers.append(output_text)
            if markers:
                body["markers"] = markers
                subject["markers"] = markers
        return body

    def _trace_reference(self, ref):
        body = dict(ref)
        resolved = resolve_subject_tier(
            self.policy,
            body.get("kind"),
            body.get("id"),
            claimed=body.get("tier"),
            sha256=body.get("sha256"),
        )
        if resolved == "private":
            markers = list(body.get("markers") or [])
            output_text = body.get("output") if isinstance(body.get("output"), str) else None
            if output_text and output_text not in markers:
                markers.append(output_text)
            if markers:
                body["markers"] = markers
        return body

    def _next_turn_id(self):
        self._turn_seq += 1
        candidate = f"t_{self._turn_seq}"
        while any(turn["id"] == candidate for turn in self.turns):
            self._turn_seq += 1
            candidate = f"t_{self._turn_seq}"
        return candidate

    def _blocked_result(self, invariant, problems, *, clip_id=None, entry_id=None, recorded_at=None):
        from clipledger._reference import load_reference
        load_reference()
        from clipledger import _reference

        ctx = {
            "clip_id": mint("cl_", clip_id, CLIP_ID),
            "entry_id": mint("le_", entry_id, ENTRY_ID),
            "recorded_at": recorded_at or self.captured_at or utc_now(),
            "destination": self.destination,
            "approve": False,
        }
        packaged = _reference.clip_builder._blocked(ctx, invariant, problems)
        return ClipResult(
            ok=False,
            clip_id=packaged["receipt"]["clip_id"],
            envelope=None,
            exported_bytes=None,
            envelope_sha256=None,
            receipt=packaged["receipt"],
            receipt_kind="blocked",
            blocked_by_invariant=invariant,
            problems=list(problems),
            dropped=packaged.get("dropped"),
            effective_tier="private",
        )

    def _finish(self, result, *, append=None, approve=False, raise_on_block=False):
        should_append = self.ledger_path is not None if append is None else bool(append)
        if should_append:
            if self.ledger_path is None:
                raise ClipLedgerError("append requires ledger_path")
            if result.receipt_kind == "preview":
                pass
            elif result.receipt_kind == "export" and not approve:
                pass
            else:
                written = append_entry(self.ledger_path, result.receipt)
                if isinstance(result, ClipPreview):
                    result = ClipResult(
                        ok=result.ok,
                        clip_id=result.clip_id,
                        envelope=result.envelope,
                        exported_bytes=result.exported_bytes,
                        envelope_sha256=result.envelope_sha256,
                        receipt=written,
                        receipt_kind=result.receipt_kind,
                        blocked_by_invariant=result.blocked_by_invariant,
                        problems=list(result.problems),
                        dropped=result.dropped,
                        ledger_entry=written,
                        effective_tier=result.effective_tier,
                    )
                else:
                    result.ledger_entry = written
                    result.receipt = written
        self._last_result = result
        if raise_on_block:
            result.raise_for_block()
        return result


def _looks_anthropic(response):
    content = None
    if isinstance(response, dict):
        content = response.get("content")
        if response.get("type") == "message" and isinstance(content, list):
            return True
    else:
        content = getattr(response, "content", None)
        if getattr(response, "type", None) == "message" and isinstance(content, list):
            return True
    return isinstance(content, list) and content and isinstance(content[0], (dict,)) and "type" in content[0]


def _resolve_subject(subject, subject_kind, args, kwargs, name):
    if callable(subject):
        resolved = subject(*args, **kwargs)
        if isinstance(resolved, str):
            return {"kind": subject_kind or "tool-output", "id": resolved}
        return resolved
    if isinstance(subject, dict):
        return subject
    if isinstance(subject, str):
        return {"kind": subject_kind or "file", "id": subject}
    if subject_kind:
        ident = None
        if args:
            ident = args[0]
        elif kwargs:
            ident = next(iter(kwargs.values()))
        if ident is not None:
            return {"kind": subject_kind, "id": str(ident)[:1024]}
    if args or kwargs:
        merged = dict(kwargs)
        if args and "path" not in merged:
            merged.setdefault("path", args[0] if isinstance(args[0], str) else None)
        return infer_subject(merged, default_id=f"tool-output:{controlled_id(name)}")
    return {"kind": "tool-output", "id": f"tool-output:{controlled_id(name)}"}
