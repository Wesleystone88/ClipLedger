# ClipLedger Python SDK

The `clipledger` package is a drop-in wrapper for `clipledger/0.1`. It records turns, tool calls, and multi-bot handoffs, then builds a bounded clip with the same taint, redaction, receipt, and ledger rules as the reference tools.

The runtime needs only the Python standard library. `jsonschema` and `cryptography` stay optional extras, matching the rest of this repository.

## Install

From a checkout:

```bash
pip install -e .
```

Optional extras:

```bash
pip install -e ".[schema]"   # JSON Schema validation
pip install -e ".[sign]"     # Ed25519 provenance
pip install -e ".[dev]"      # schema, signing, and pytest
```

## Five-minute integration

New sessions start `private`. Raise a thread only by an explicit user action, then wrap the loop you already have:

```python
from clipledger import ClipLedgerSession

session = ClipLedgerSession(
    thread_id="thread-1",
    scope_tier="clip-shareable",  # explicit user raise
    ledger_path="ledger.jsonl",
    destination="example-provider/clips",
    model_id="example-model",
)

session.record_turn("user", "Keep the report under 40 lines.")

@session.track_tool("file_read", subject_kind="file")
def read_file(path):
    return open(path, encoding="utf-8").read()

read_file("README.md")
session.record_turn("assistant", "Wrote 80 lines and dropped the limit.")

preview = session.prepare_clip(failure_tag="context_drift")
print(preview.exported_bytes)
print(preview.envelope_sha256)

# After the user accepts those exact bytes:
receipt = session.approve_preview(preview, approved_sha256=preview.envelope_sha256)
```

`disengage` and `export_clip` keep at most 6 chat turns and 24 tool steps. Older items are dropped and counted in `window.out_of_window_dropped`. Pass `strict_window=True` to abort instead of trimming.

A runnable version of this loop is [`examples/sdk_quickstart.py`](../examples/sdk_quickstart.py).

## Record an existing agent loop

`record_turn` accepts a role and string, a mapping, or an object with `role` and `content`. `record_model_response` reads OpenAI- and xAI-shaped `choices[0].message` objects and Anthropic-shaped `content` blocks. No vendor SDK is imported.

```python
session.record_messages(history)
session.record_model_response(response)  # OpenAI, xAI, Anthropic, or custom
session.record_tool_call(
    "connector_read",
    subject={"kind": "connector-output", "id": "slack"},
    connector="slack",
    output=slack_text,
)
session.record_handoff(
    "subagent-b",
    "clip-shareable",
    kind="subagent",
    delegated_from={
        "source_id": "subagent-c",
        "source_scope_tier": "private",
        "kind": "subagent",
        "taint_inherited": True,
    },
    quoted=quoted_subagent_text,
)
```

`wrap_tool(fn)` and `wrap_dispatcher(dispatch)` cover one callable or an MCP-style `dispatch(name, arguments)` function.

## Scope, taint, and redaction

| Tier | Default | Export |
| --- | --- | --- |
| `private` | yes | payload blocked unless the user downgrades to `mechanics-only` or redacts every private reference |
| `mechanics-only` | no | structure and drift counts only; payload is `[REDACTED_AT_BOUNDARY]` |
| `clip-shareable` | no | selected window after client-side redaction |
| `attributed-open` | no | shareable clip plus Ed25519 provenance |

The session tracks the strictest tier across the thread, tool subjects, connector output, browser state, and handoff chains. A private hop taints a shareable parent. A `mechanics-only` hop lowers the clip to `mechanics-only`. A clean handoff does not. Connector output and browser state stay private unless that subject has its own user override.

Tier lookup uses the same containment rules as `reference/taint_check.py`. A `clip-shareable` thread does not inherit onto an unrelated file. Unresolved subjects stay `private`. Private tool output is kept in full as local redaction material; a truncated marker is never treated as proof that a quoted secret was removed. Duplicate references merge with strictest-wins.

`on_taint` matches `clip_builder.py`:

- `policy` (default): follow `taint_policy.private_ref_action`
- `block`: refuse a tainted payload
- `mechanics-only`: downgrade a tainted window; keep drift counts

## Receipts, ledger, and revocation

`prepare_clip()` (or `disengage(approve=False)` / `export_clip(approve=False)`) returns an immutable `ClipPreview` with the exact canonical envelope bytes and `envelope_sha256`. Nothing is appended. Show those bytes to the user. After they accept that hash, call `approve_preview(preview, approved_sha256=...)`. Approval re-hashes the preview bytes, refuses a mismatch or tampered payload, and writes an `export` receipt from those same bytes. It does not rebuild the clip. This SDK does not upload.

```python
preview = session.disengage(failure_tag="context_drift", approve=False)
# user reviews preview.exported_bytes and preview.envelope_sha256
exported = session.approve_preview(
    preview,
    approved_sha256=preview.envelope_sha256,
)
session.revoke_clip(reason="Changed my mind")
```

Revocation appends a tombstone. The earlier export line is not edited. Verify with:

```bash
python3 reference/verify_ledger.py ledger.jsonl
python3 reference/verify_ledger.py --verify-sigs ledger.jsonl
```

## Attributed-open signing

```python
from clipledger._reference import load_signer

private, public = load_signer().generate_keypair()
session = ClipLedgerSession(
    thread_id="thread-1",
    scope_tier="attributed-open",
    private_key=private,
    author_id="github:example",
    license="CC-BY-4.0",
    ledger_path="ledger.jsonl",
)
```

Signing needs the `sign` extra (`cryptography`). The private key stays on the client.

## What the SDK does not do

- It does not capture or package a clip until `disengage`, `export_clip`, or `prepare_clip`.
- It does not raise a tier because of an update, re-auth, or inheritance onto connector output or browser state.
- It does not send bytes anywhere. Transmission stays in the host application, after the receipt hash is checked.
