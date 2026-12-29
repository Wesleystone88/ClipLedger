"""Duck-typed helpers for OpenAI, Anthropic, xAI, and custom agent loops.

No third-party LLM SDK is imported. Objects are read by attribute or key.
"""
from __future__ import annotations

from clipledger.errors import ClipLedgerError
from clipledger.policy import ROLES


def _get(obj, *names, default=None):
    if obj is None:
        return default
    if isinstance(obj, dict):
        for name in names:
            if name in obj and obj[name] is not None:
                return obj[name]
        return default
    for name in names:
        if hasattr(obj, name):
            value = getattr(obj, name)
            if value is not None:
                return value
    return default


def content_text(content):
    """Flatten a string, block list, or nested content object into text."""
    if content is None:
        return ""
    if isinstance(content, str):
        return content
    if isinstance(content, bytes):
        return content.decode("utf-8", errors="replace")
    if isinstance(content, dict):
        text = _get(content, "text", "content", "output_text")
        if isinstance(text, str):
            return text
        if text is not None and text is not content:
            return content_text(text)
        return ""
    if isinstance(content, (list, tuple)):
        parts = [content_text(item) for item in content]
        return "".join(part for part in parts if part)
    text = _get(content, "text", "content", "output_text")
    if text is None or text is content:
        return str(content)
    return content_text(text)


def unpack_message(message, role=None, content=None):
    """Return ``(role, content, turn_id)`` from a turn argument or mapping."""
    turn_id = None
    if role is None and content is None:
        if isinstance(message, (list, tuple)) and len(message) >= 2:
            role, content = message[0], message[1]
            if len(message) >= 3:
                turn_id = message[2]
        else:
            role = _get(message, "role")
            content = _get(message, "content", "text")
            turn_id = _get(message, "id", "turn_id")
            if role is None and content is None:
                raise ClipLedgerError("turn must provide a role and content")
    elif content is None and not isinstance(role, str):
        nested = role
        role = _get(nested, "role")
        content = _get(nested, "content", "text")
        turn_id = _get(nested, "id", "turn_id")
    role = str(role) if role is not None else None
    if role not in ROLES:
        raise ClipLedgerError(f"turn role must be one of {', '.join(ROLES)}")
    return role, content_text(content), turn_id


def openai_message(response):
    """Extract the assistant message from an OpenAI- or xAI-shaped response."""
    choices = _get(response, "choices")
    if isinstance(choices, (list, tuple)) and choices:
        message = _get(choices[0], "message", "delta")
        if message is not None:
            return message
    message = _get(response, "message")
    if message is not None:
        return message
    return response


def anthropic_message(response):
    """Extract role and content from an Anthropic-shaped response."""
    role = _get(response, "role") or "assistant"
    content = _get(response, "content", "text")
    return {"role": role, "content": content_text(content), "id": _get(response, "id")}


def tool_calls_from_response(response):
    """Yield ``(name, arguments, call_id)`` from common tool-call shapes."""
    found = []
    message = openai_message(response)
    raw_calls = _get(message, "tool_calls", "tool_call")
    if raw_calls is None:
        raw_calls = _get(response, "tool_calls")
    if isinstance(raw_calls, (list, tuple)):
        for call in raw_calls:
            function = _get(call, "function") or call
            name = _get(function, "name") or _get(call, "name")
            arguments = _get(function, "arguments", "args", "input") or _get(call, "arguments", "input")
            found.append((name, arguments, _get(call, "id")))
    content = _get(response, "content")
    if isinstance(content, (list, tuple)):
        for block in content:
            kind = _get(block, "type")
            if kind in ("tool_use", "tool_call", "function"):
                found.append((
                    _get(block, "name"),
                    _get(block, "input", "arguments", "args"),
                    _get(block, "id"),
                ))
    return found


def infer_subject(arguments, *, default_kind="tool-output", default_id=None):
    """Pick a subject from common tool argument names."""
    mapping = arguments
    if isinstance(arguments, str):
        return {"kind": default_kind, "id": default_id or arguments[:1024] or "tool"}
    if not isinstance(mapping, dict):
        mapping = {}
        if arguments is not None:
            for key in ("path", "file", "uri", "url", "id", "query"):
                value = _get(arguments, key)
                if value is not None:
                    mapping[key] = value
    for key, kind in (
        ("path", "file"),
        ("file", "file"),
        ("filepath", "file"),
        ("uri", "file"),
        ("connector", "connector-output"),
        ("channel", "connector-output"),
        ("url", "browser-state"),
    ):
        value = mapping.get(key)
        if isinstance(value, str) and value:
            subject = {"kind": kind, "id": value[:1024]}
            if kind == "connector-output":
                subject["connector"] = _connector_name(value)
            return subject
    return {"kind": default_kind, "id": (default_id or "tool")[:1024]}


def _connector_name(value):
    text = "".join(ch if ch.isalnum() or ch in "_-" else "_" for ch in value.lower())
    text = text.strip("_")[:64]
    return text or "connector"


def stringify_output(value, limit=None):
    """Turn a tool result into a redaction marker. Mechanics never store this.

    Private redaction material must keep the full local text. A truncated
    marker cannot prove that a quoted secret was removed. ``limit`` is
    accepted only for non-redaction display paths; recording private output
    leaves it unset.
    """
    if value is None:
        return None
    if isinstance(value, str):
        text = value
    elif isinstance(value, bytes):
        text = value.decode("utf-8", errors="replace")
    else:
        text = content_text(value) or str(value)
    text = text.strip()
    if not text:
        return None
    if isinstance(limit, int) and limit >= 0 and len(text) > limit:
        return text[:limit]
    return text
