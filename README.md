# ClipLedger

[![CI](https://github.com/Wesleystone88/ClipLedger/actions/workflows/ci.yml/badge.svg)](https://github.com/Wesleystone88/ClipLedger/actions/workflows/ci.yml)

**Share the bug, not your unpublished work.**

Tesla FSD does not upload the whole drive when the car disengages. It keeps a bounded disengagement clip around that moment. ClipLedger (`clipledger/0.1`) is that split for AI assistants: a **bounded disengagement clip**, not an all-or-nothing global "share my chats for training" toggle.

You flag one incident. A short window can leave the machine only after a client-side taint check, redaction, and an exact-byte receipt. The window is a few chat turns, or the tool steps of a routine wake or background run. Connector output and browser state stay private unless you explicitly raise them. When a parent bot quotes a subagent or teammate bot, that source's tier crosses the bot boundary, including a chain of delegations, and the strictest tier wins. Long-thread drift is reported as counts (turns, compactions, approximate tokens, constraint age), not as the transcript.

> Status: **draft v0.1**. Protocol identifier: `clipledger/0.1`. Full protocol: **[SPEC.md](SPEC.md)**.

## Quickstart

```bash
pip install "jsonschema[format]" pytest cryptography
python3 reference/clip_demo.py
```

The demo needs no services and no credentials. It runs the whole loop in a temp directory: flag a disengagement, taint-check it, redact connector and browser references, print the exact-byte receipt and SHA-256, append a hash-chained ledger, and verify that ledger with `reference/verify_ledger.py`. Nothing is uploaded.

To instrument an existing agent, LLM, or MCP tool loop without hand-building JSON, use the drop-in Python SDK. The 5-minute pattern is in **[docs/SDK.md](docs/SDK.md)**:

```bash
pip install -e .
python3 examples/sdk_quickstart.py
```

```bash
python3 scripts/validate_examples.py
python3 reference/verify_ledger.py examples/ledger.jsonl
python3 reference/verify_ledger.py --summary examples/ledger.jsonl
python3 reference/verify_ledger.py --verify-sigs examples/ledger.jsonl
pytest
```

`cryptography` is what the optional Ed25519 tools import. An unsigned ledger still verifies. To sign a receipt with a key that stays on the client:

```bash
python3 reference/sign_receipt.py keygen --private author.pem --public author.pub
python3 reference/sign_receipt.py sign examples/drift-clip.json \
  --private-key author.pem \
  --author-id github:example \
  --license CC-BY-4.0 \
  --signed-at 2026-12-21T16:06:00Z \
  --out signed.json
python3 reference/sign_receipt.py verify signed.json --public-key author.pub
```

`sign` also accepts a draft `ledger.jsonl`. It signs each export receipt, then rebuilds `envelope_sha256` and the hash chain over the exact bytes `verify_ledger.py` checks. The signature input is the seven-line string in [SPEC.md §7.3](SPEC.md#73-provenance-optional-required-for-attributed-open). `payload_sha256` is the canonical payload hash from [§6.4](SPEC.md#64-payload-hash). `key_id` is the hex SHA-256 of the raw public key and is not itself signed.

`scripts/validate_examples.py` checks every schema and every example, including `examples/scope-policy.json` and `examples/ledger.jsonl`. To run the gate or the redactor on one candidate document:

```bash
python3 reference/taint_check.py candidate.json
python3 reference/redactor.py candidate.json
python3 reference/redactor.py --harden candidate.json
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

## Playground

[`docs/index.html`](docs/index.html) is a single-file playground for `clipledger/0.1`. Open it in a browser, or publish the `docs/` folder with GitHub Pages (a `.nojekyll` file is included so Pages serves the page as-is). Load a Grok Bot trace, set the scope tier on a turn or a tool step, and watch strictest-wins taint, the mechanics/payload split, the pre-upload receipt, and a SHA-256 hash chain. The page has no build step and does not upload the clip.

## The problem

Most AI products give you one switch: share *every* conversation for training, or share nothing. That fails when the useful report is a tool failure or context drift, and the cost of sending it would be unpublished work, someone else's Slack thread, or a logged-in browser tab.

## What a clip keeps

1. **Default-private.** Every workspace, bot, file, thread, connector output, browser state, and routine starts as `private`.
2. **Bounded clips.** When *you* flag a failure, only a short window is captured. Interactive chats are 1–6 turns. A routine wake or background run may have zero chat turns and at most 24 tool steps. The trigger is still your action. A routine finishing does not package a clip by itself.
3. **Mechanics separated from payload.** Tool errors, retries, dropped constraints, and context-pressure counts are split from your content and redacted on your device. Private connector and browser references become `[REDACTED_CONNECTOR: <name>]` and `[REDACTED_BROWSER_STATE]`. Optional Ed25519 provenance binds `author_id`, `license`, and `payload_sha256`, with the public key and an optional `key_id`.
4. **Exact-byte receipts.** You see the exact bytes that would be sent. They are hashed and written to a local append-only ledger (`clip_id`, timestamp, SHA-256, exported bytes). Withdrawing a clip from further training appends a revocation tombstone. The tombstone names the earlier receipt (`revokes_entry_id`) and the same `clip_id`, and records `revocation_reason` and `revoked_at`. The earlier line is not edited.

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

When a clip touches several items, **the strictest tier wins**. A single `private` reference blocks payload upload unless it is redacted out. Connector outputs and browser state do not inherit a looser workspace or thread tier. A `private` subagent or teammate hop taints a `clip-shareable` parent down to `private`. A `mechanics-only` hop taints it down to `mechanics-only`. A clean handoff, where every hop is at the parent's tier or looser, does not tighten the clip. Multi-hop chains (bot A → subagent B → subagent C) keep the strictest tier in the chain. See [SPEC.md §4.6](SPEC.md#46-connector-outputs-browser-state-and-routines) and [SPEC.md §4.7](SPEC.md#47-multi-bot-and-subagent-handoff).

## Six non-negotiable invariants

1. **Default-private**: new items start private; untagged items are treated as private.
2. **No silent flips**: updates, re-auth, or inheritance never raise a tier. Connector output and browser state stay private until you override that subject.
3. **Taint propagation**: any private file, memory, tool output, connector output, browser state, or incorporated subagent or teammate output in the window taints the payload. A mechanics-only hop lowers the clip to mechanics-only.
4. **Client-side redaction**: redaction happens before transmission, never on the server.
5. **Exact-byte receipt**: uploaded bytes must match the SHA-256 shown in the preview.
6. **Bounded window**: only the explicitly selected turns (at most 6; zero only for a routine or background run) and at most 24 tool steps are included.

## Repository layout

```text
clipledger/
├── LICENSE                   # Apache License 2.0
├── README.md                 # This overview
├── SPEC.md                   # Formal v0.1 protocol specification
├── pyproject.toml            # Installable clipledger SDK (stdlib runtime)
├── clipledger/               # ClipLedgerSession, tool wrappers, ledger helpers
├── schemas/
│   ├── scope-policy.json     # Workspace/file/thread/connector tier policy (JSON Schema 2020-12)
│   ├── clip-envelope.json    # Bounded disengagement clip envelope (JSON Schema 2020-12)
│   └── ledger-entry.json     # Local append-only receipt entry (JSON Schema 2020-12)
├── docs/
│   ├── index.html            # Browser playground for GitHub Pages
│   └── SDK.md                # 5-minute Python SDK integration
├── examples/
│   ├── scope-policy.json     # Default-private workspace, connector/browser subjects, one user override
│   ├── mechanics-only.json   # Redacted mechanics-only bug-report clip
│   ├── attributed-clip.json  # Signed attributed-open clip (github:Wesleystone88)
│   ├── drift-clip.json       # clip-shareable clip of a multi-turn context-drift failure
│   ├── handoff-clip.json     # mechanics-only clip tainted by a private multi-hop handoff
│   ├── handoff-clean.json    # clip-shareable clip with a clean subagent and teammate handoff
│   ├── ledger.jsonl          # Hash-chained local ledger: one export, one blocked, one revocation
│   ├── raw-trace.json        # Raw agent trace input for clip_builder.py
│   └── sdk_quickstart.py     # Drop-in SDK loop: wrap a tool, export, verify, revoke
├── reference/
│   ├── clip_builder.py       # Raw trace → taint, redact, clip, receipt, ledger append
│   ├── clip_demo.py          # One-command loop: flag, taint, redact, receipt, ledger, verify
│   ├── sign_receipt.py       # Optional Ed25519 keygen, receipt signing, and verification
│   ├── verify_ledger.py      # Verifies schema, hash chain, tombstones, and optional signatures
│   ├── taint_check.py        # Boundary taint gate: default-private, strictest-wins, window caps
│   └── redactor.py           # Client-side mechanics/payload split, secret scrubbing, optional side-channel hardening
├── scripts/
│   └── validate_examples.py  # Validates every example against Draft 2020-12
└── tests/
    ├── test_adversarial_redaction.py  # Secrets, nested JSON, paths, latency buckets, tool-name hashing
    ├── test_clip_builder.py  # Builder: window caps, taint, redaction, ledger append
    ├── test_reference.py     # Schema, ledger, taint-gate, redactor, and demo tests
    ├── test_sdk.py           # SDK session, wrappers, taint, handoff, ledger, signing
    └── test_sign_receipt.py  # Ed25519 keygen, sign, verify, and unsigned-ledger checks
```

`examples/scope-policy.json` is a private workspace. Slack, the open browser tab, and a routine stay private. One thread is raised to `clip-shareable` by an explicit user override. `reference/taint_check.py` evaluates a candidate window against a policy like that one. Untagged subjects stay private, a private reference blocks payload upload, tiers are never raised silently, interactive windows are 1–6 turns, routine and background windows may be 0 turns, and tool traces cap at 24 steps. A handoff from a subagent or teammate bot joins that check. Private and mechanics-only sources tighten the parent clip, a clean handoff does not, and a chain of delegations stays strictest-wins. Clips with no `handoff` field are unchanged. `reference/redactor.py` splits mechanics from payload on the client and emits a schema-valid envelope. Mechanics-only exports keep the context-pressure counts and replace the payload with `[REDACTED_AT_BOUNDARY]`. Shareable exports hash the canonical payload and leave typed stubs where connector or browser content was removed. Default packaging also scrubs high-confidence secrets from payload text and scrubs secrets, paths, emails, and addresses from mechanics strings. `--harden` is opt-in: it sanitizes error traces, hashes custom tool names, and PII-scrubs shareable payload text. Mechanics-only is not anonymity; residual leaks are listed in [SPEC.md §3.5](SPEC.md#35-threat-model--side-channel-hardening). `reference/clip_builder.py` applies both tools to a raw trace such as `examples/raw-trace.json` and, when asked, appends the receipt to a local ledger. `reference/sign_receipt.py` can then attach Ed25519 provenance, and `reference/verify_ledger.py --verify-sigs` checks a signature when the exported receipt has one.

`examples/ledger.jsonl` is the revocation example: one export (`le_0001`), one blocked entry (`le_0002`), and one tombstone (`le_0003`). The tombstone's `revokes_entry_id` is `le_0001`, its `clip_id` matches that export, `revocation_reason` is `Changed my mind`, and `revoked_at` is the withdrawal time. Line 1 still has `revoked: false`. `reference/verify_ledger.py` checks the hash chain across all three lines, rejects a target that is missing, later, not an export, or already revoked, and prints the active, revoked, and blocked sets. `--summary` lists the entry ids. For this file the active set is empty and the revoked receipt is `le_0001`. A ledger that has no tombstone still verifies: every export stays active. `--verify-sigs` can be combined with `--summary`; this file has no signature, so both succeed.

## Open questions for v0.2

- How should model providers expose which `clip_id`s entered a given training run?
- How should multi-AI workflows, such as a file-backed prompt hub shared across tools, tag shared prompt files?

See [SPEC.md §9](SPEC.md#9-open-questions-for-v02).

## License

Copyright 2026 Wesleystone88. Licensed under the [Apache License, Version 2.0](LICENSE).
