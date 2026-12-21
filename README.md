# ClipLedger

[![CI](https://github.com/Wesleystone88/ClipLedger/actions/workflows/ci.yml/badge.svg)](https://github.com/Wesleystone88/ClipLedger/actions/workflows/ci.yml)

**Share the bug, not your unpublished work.**

Tesla FSD does not upload the whole drive when the car disengages. It keeps a bounded disengagement clip around that moment. ClipLedger (`clipledger/0.1`) is that split for AI assistants: a **bounded disengagement clip**, not an all-or-nothing global "share my chats for training" toggle.

You flag one incident. A short window can leave the machine only after a client-side taint check, redaction, and an exact-byte receipt. The window is a few chat turns, or the tool steps of a routine wake or background run. Connector output and browser state stay private unless you explicitly raise them. Long-thread drift is reported as counts (turns, compactions, approximate tokens, constraint age), not as the transcript.

> Status: **draft v0.1**. Protocol identifier: `clipledger/0.1`. Full protocol: **[SPEC.md](SPEC.md)**.

## Quickstart

```bash
pip install "jsonschema[format]" pytest
python3 reference/clip_demo.py
```

The demo needs no services and no credentials. It runs the whole loop in a temp directory: flag a disengagement, taint-check it, redact connector and browser references, print the exact-byte receipt and SHA-256, append a hash-chained ledger, and verify that ledger with `reference/verify_ledger.py`. Nothing is uploaded.

```bash
python3 scripts/validate_examples.py
python3 reference/verify_ledger.py examples/ledger.jsonl
pytest
```

`scripts/validate_examples.py` checks every schema and every example, including `examples/scope-policy.json` and `examples/ledger.jsonl`. To run the gate or the redactor on one candidate document:

```bash
python3 reference/taint_check.py candidate.json
python3 reference/redactor.py candidate.json
```

The candidate carries a `scope-policy` object, the clip `window`, and the referenced subjects. When the gate passes, `taint_check.py` prints the envelope's `taint_check` object. `redactor.py` prints the full envelope.

`reference/clip_builder.py` runs that gate and the redactor on a raw agent trace. It bounds the window (at most 6 turns and 24 tool steps; a routine or background run may have zero turns), writes a schema-valid clip and a pre-upload receipt, and can append the receipt to a hash-chained ledger:

```bash
python3 reference/clip_builder.py \
  --trace examples/raw-trace.json \
  --policy examples/scope-policy.json \
  --out-clip /tmp/clip.json \
  --out-receipt /tmp/receipt.json \
  --append-ledger /tmp/ledger.jsonl \
  --approve
```

`--approve` records that those exact bytes were accepted. `--append-ledger` continues `prev_entry_sha256` from the ledger's last line and implies `--approve` for an export. A private reference is redacted when the policy says `redact-then-reevaluate`, refused when it says `block-payload`, or downgraded with `--on-taint mechanics-only`. `--strict-window` aborts instead of trimming an over-limit trace.

## The problem

Most AI products give you one switch: share *every* conversation for training, or share nothing. That fails when the useful report is a tool failure or context drift, and the cost of sending it would be unpublished work, someone else's Slack thread, or a logged-in browser tab.

## What a clip keeps

1. **Default-private.** Every workspace, bot, file, thread, connector output, browser state, and routine starts as `private`.
2. **Bounded clips.** When *you* flag a failure, only a short window is captured. Interactive chats are 1–6 turns. A routine wake or background run may have zero chat turns and at most 24 tool steps. The trigger is still your action. A routine finishing does not package a clip by itself.
3. **Mechanics separated from payload.** Tool errors, retries, dropped constraints, and context-pressure counts are split from your content and redacted on your device. Private connector and browser references become `[REDACTED_CONNECTOR: <name>]` and `[REDACTED_BROWSER_STATE]`. Optional Ed25519 provenance binds `author_id`, `license`, and `payload_sha256`.
4. **Exact-byte receipts.** You see the exact bytes that would be sent. They are hashed and written to a local append-only ledger (`clip_id`, timestamp, SHA-256, exported bytes), and revocations are recorded there too.

## Flow

```mermaid
flowchart TD
    A["1. Workspace, thread, or file<br/>(scope tier, default: private)"] -->|"User flags a disengagement"| B["2. Capture bounded clip<br/>(1–6 turns, or a routine/background tool trace)"]
    B --> C{"3. Boundary taint gate<br/>(any private ref?)"}
    C -->|"Private refs remain"| X["Blocked: nothing uploaded<br/>(log 'blocked' ledger entry)"]
    C -->|"No private refs, or all redacted out"| D["4. Mechanics vs. payload split<br/>+ client-side redaction<br/>(+ optional Ed25519 provenance)"]
    D --> E["5. Exact-byte receipt preview<br/>(SHA-256 shown to user)"]
    E -->|"User approves and hash matches"| F["6. Append to local ledger → upload"]
    E -->|"User declines or hash mismatch"| X
```

Everything in steps 2–6 runs **inside your boundary**, before any network transmission.

## Four scope tiers

| Tier | Default | What can leave in a clip | Intended use |
| --- | --- | --- | --- |
| `private` | **Yes** | Nothing. Hard-blocked at the boundary | Unpublished work, personal data, connector output, browser state |
| `mechanics-only` | No | Turn structure, tool errors, retry counts, drift counts; payload redacted | Reporting bot bugs without exposing subject matter |
| `clip-shareable` | No | User-selected window + mechanics, after preview | Everyday workflow tasks, public open-source builds |
| `attributed-open` | No | Selected clip + signed author ID, timestamp, and content hash | Sharing original reasoning when the author wants provenance credit |

When a clip touches several items, **the strictest tier wins**. A single `private` reference blocks payload upload unless it is redacted out. Connector outputs and browser state do not inherit a looser workspace or thread tier. See [SPEC.md §4.6](SPEC.md#46-connector-outputs-browser-state-and-routines).

## Six non-negotiable invariants

1. **Default-private**: new items start private; untagged items are treated as private.
2. **No silent flips**: updates, re-auth, or inheritance never raise a tier. Connector output and browser state stay private until you override that subject.
3. **Taint propagation**: any private file, memory, tool output, connector output, or browser state in the window taints the payload.
4. **Client-side redaction**: redaction happens before transmission, never on the server.
5. **Exact-byte receipt**: uploaded bytes must match the SHA-256 shown in the preview.
6. **Bounded window**: only the explicitly selected turns (at most 6; zero only for a routine or background run) and at most 24 tool steps are included.

## Repository layout

```text
clipledger/
├── LICENSE                   # Apache License 2.0
├── README.md                 # This overview
├── SPEC.md                   # Formal v0.1 protocol specification
├── schemas/
│   ├── scope-policy.json     # Workspace/file/thread/connector tier policy (JSON Schema 2020-12)
│   ├── clip-envelope.json    # Bounded disengagement clip envelope (JSON Schema 2020-12)
│   └── ledger-entry.json     # Local append-only receipt entry (JSON Schema 2020-12)
├── examples/
│   ├── scope-policy.json     # Default-private workspace, connector/browser subjects, one user override
│   ├── mechanics-only.json   # Redacted mechanics-only bug-report clip
│   ├── attributed-clip.json  # Signed attributed-open clip (github:Wesleystone88)
│   ├── drift-clip.json       # clip-shareable clip of a multi-turn context-drift failure
│   ├── ledger.jsonl          # Hash-chained local ledger: one export, one blocked, one revocation
│   └── raw-trace.json        # Raw agent trace input for clip_builder.py
├── reference/
│   ├── clip_builder.py       # Raw trace → taint, redact, clip, receipt, ledger append
│   ├── clip_demo.py          # One-command loop: flag, taint, redact, receipt, ledger, verify
│   ├── verify_ledger.py      # Verifies ledger schema, hash chain, and exported-bytes hashes
│   ├── taint_check.py        # Boundary taint gate: default-private, strictest-wins, window caps
│   └── redactor.py           # Client-side mechanics/payload split, typed stubs, canonical hash
├── scripts/
│   └── validate_examples.py  # Validates every example against Draft 2020-12
└── tests/
    ├── test_clip_builder.py  # Builder: window caps, taint, redaction, ledger append
    └── test_reference.py     # Schema, ledger, taint-gate, redactor, and demo tests
```

`examples/scope-policy.json` is a private workspace. Slack, the open browser tab, and a routine stay private. One thread is raised to `clip-shareable` by an explicit user override. `reference/taint_check.py` evaluates a candidate window against a policy like that one. Untagged subjects stay private, a private reference blocks payload upload, tiers are never raised silently, interactive windows are 1–6 turns, routine and background windows may be 0 turns, and tool traces cap at 24 steps. `reference/redactor.py` splits mechanics from payload on the client and emits a schema-valid envelope. Mechanics-only exports keep the context-pressure counts and replace the payload with `[REDACTED_AT_BOUNDARY]`. Shareable exports hash the canonical payload and leave typed stubs where connector or browser content was removed. `reference/clip_builder.py` applies both tools to a raw trace such as `examples/raw-trace.json` and, when asked, appends the receipt to a local ledger.

## Open questions for v0.2

- How should model providers expose which `clip_id`s entered a given training run?
- How should multi-AI workflows, such as a file-backed prompt hub shared across tools, tag shared prompt files?

See [SPEC.md §9](SPEC.md#9-open-questions-for-v02).

## License

Copyright 2026 Wesleystone88. Licensed under the [Apache License, Version 2.0](LICENSE).
