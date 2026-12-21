# ClipLedger

**Share the bug, not your unpublished work.**

ClipLedger is a v0.1 open specification for **bounded, receipted AI training-data sharing**. It replaces the all-or-nothing global "share my chats for training" toggle with per-item, default-private boundaries, short per-incident failure clips, and a local receipt of every byte that leaves your machine.

> Status: **draft v0.1**. The protocol identifier is `clipledger/0.1`.

The full protocol is in **[SPEC.md](SPEC.md)**.

## The problem

Most AI products give you one switch: share *every* conversation for training, or share nothing. That fails builders and researchers who would happily report a tool failure or context drift, but not at the cost of exposing novel math, unpublished proofs, or private architectures.

## The analogy: disengagement clips

When an autonomous car disengages, the report is the short clip around that one moment, not every private conversation that happened in the car. ClipLedger applies the same idea to AI assistants:

1. **Default-private.** Every workspace, bot, file, and thread starts as `private`.
2. **Bounded clips.** When *you* flag a failure, only a short window (for example the last 2–6 turns plus the tool trace) is captured, never the full history.
3. **Mechanics separated from payload.** The failure mechanics (tool errors, retries, dropped constraints) are split from your content, redacted on your device, and optionally signed with Ed25519 provenance (`author_id`, `license`, `payload_sha256`).
4. **Exact-byte receipts.** You see the exact bytes that would be sent. They are hashed and written to a local append-only ledger (`clip_id`, timestamp, SHA-256, exported bytes), and revocations are recorded there too.

## Flow

```mermaid
flowchart TD
    A["1. Workspace, thread, or file<br/>(scope tier, default: private)"] -->|"User flags a disengagement"| B["2. Capture bounded clip<br/>(2–6 turns + tool trace)"]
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
| `private` | **Yes** | Nothing. Hard-blocked at the boundary | Unpublished math, personal data, credentials, private IP |
| `mechanics-only` | No | Turn structure, tool errors, retry counts, drift tags; payload redacted | Reporting bot bugs without exposing subject matter |
| `clip-shareable` | No | User-selected turn window + mechanics, after preview | Everyday workflow tasks, public open-source builds |
| `attributed-open` | No | Selected clip + signed author ID, timestamp, and content hash | Sharing original reasoning when the author wants provenance credit |

When a clip touches several items, **the strictest tier wins**. A single `private` reference in the clip window blocks payload upload unless it is redacted out.

## Six non-negotiable invariants

1. **Default-private**: new items start private; untagged items are treated as private.
2. **No silent flips**: updates or re-auth never change private to shareable.
3. **Taint propagation**: any private file, memory, or tool output in the window taints the payload.
4. **Client-side redaction**: redaction happens before transmission, never on the server.
5. **Exact-byte receipt**: uploaded bytes must match the SHA-256 shown in the preview.
6. **Bounded window**: only the explicitly selected turns are included.

## Repository layout

```text
clipledger/
├── LICENSE                   # Apache License 2.0
├── README.md                 # This overview
├── SPEC.md                   # Formal v0.1 protocol specification
├── schemas/
│   ├── scope-policy.json     # Workspace/file/thread tier policy (JSON Schema 2020-12)
│   ├── clip-envelope.json    # Bounded disengagement clip envelope (JSON Schema 2020-12)
│   └── ledger-entry.json     # Local append-only receipt entry (JSON Schema 2020-12)
├── examples/
    ├── mechanics-only.json   # Redacted mechanics-only bug-report clip
    ├── attributed-clip.json  # Signed attributed-open clip (github:Wesleystone88)
    ├── drift-clip.json       # clip-shareable clip of a multi-turn context-drift failure
    └── ledger.jsonl          # Hash-chained local ledger: one export, one blocked, one revocation
├── reference/
│   ├── verify_ledger.py      # Verifies ledger schema, hash chain, and exported-bytes hashes
│   ├── taint_check.py        # Boundary taint gate: default-private, strictest-wins, 6-turn cap
│   └── redactor.py           # Client-side mechanics/payload split and canonical payload hash
└── tests/
    └── test_reference.py     # Schema, ledger, taint-gate, and redactor tests
```

`reference/taint_check.py` evaluates a candidate window and its referenced files, memories, and tool outputs against a scope policy. Untagged subjects stay private, a private reference blocks payload upload, tiers are never raised silently, and a window longer than 6 turns is refused. `reference/redactor.py` splits mechanics from payload on the client and emits a schema-valid envelope: `[REDACTED_AT_BOUNDARY]` with a null payload hash for mechanics-only, or a canonical SHA-256 of the payload for `clip-shareable` and `attributed-open`.

## Validate the examples

```bash
pip install "jsonschema[format]" pytest
python - <<'PY'
import json, jsonschema
schema = json.load(open("schemas/clip-envelope.json"))
validator = jsonschema.Draft202012Validator(schema, format_checker=jsonschema.Draft202012Validator.FORMAT_CHECKER)
for name in ["examples/mechanics-only.json", "examples/attributed-clip.json", "examples/drift-clip.json"]:
    validator.validate(json.load(open(name)))
    print(name, "OK")
PY
```

## Verify a ledger

```bash
python3 reference/verify_ledger.py examples/ledger.jsonl
```

This checks each line against `schemas/ledger-entry.json`, recomputes the hash chain, and confirms every export's `envelope_sha256` matches its `exported_bytes`. Editing or removing any line breaks the chain and the check fails.

## Run the tests

```bash
pip install "jsonschema[format]" pytest
pytest
python3 reference/verify_ledger.py examples/ledger.jsonl
```

`pytest` validates every schema and the three example clips, reruns the ledger verifier against a tampered line and a removed line, and exercises the taint gate and redactor. To run the gate or the redactor on one candidate document:

```bash
python3 reference/taint_check.py candidate.json
python3 reference/redactor.py candidate.json
```

The candidate carries a `scope-policy` object, the clip `window`, and the referenced subjects. When the gate passes, `taint_check.py` prints the envelope's `taint_check` object. `redactor.py` prints the full envelope.

## Open questions for v0.2

- How should model providers expose which `clip_id`s entered a given training run?
- How should multi-AI workflows, such as a file-backed prompt hub shared across tools, tag shared prompt files?

See [SPEC.md §9](SPEC.md#9-open-questions-for-v02).

## License

Copyright 2026 Wesleystone88. Licensed under the [Apache License, Version 2.0](LICENSE).
