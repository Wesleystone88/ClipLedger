# ClipLedger Protocol Specification v0.1

- **Protocol identifier:** `clipledger/0.1`
- **Status:** Draft
- **Date:** 2026-12-21

## Contents

1. [Conventions](#1-conventions)
2. [Motivation](#2-motivation)
3. [Threat Model & Trust Boundary](#3-threat-model--trust-boundary)
4. [Four-Tier Scope Model & Taint Propagation](#4-four-tier-scope-model--taint-propagation)
5. [Bounded Clip Capture](#5-bounded-clip-capture)
6. [Mechanics vs. Payload Split & Redaction](#6-mechanics-vs-payload-split--redaction)
7. [Local Append-Only Ledger & Provenance](#7-local-append-only-ledger--provenance)
8. [Six Normative Invariants & Failure Modes](#8-six-normative-invariants--failure-modes)
9. [Open Questions for v0.2](#9-open-questions-for-v02)

## 1. Conventions

The key words **MUST**, **MUST NOT**, **SHOULD**, **SHOULD NOT**, and **MAY** are to be interpreted as described in RFC 2119 and RFC 8174 when, and only when, they appear in capitals.

- **Subject**: anything that can carry a sharing tier: a workspace, bot, repo, directory, file, thread, turn, memory, tool output, or prompt file.
- **Clip**: a bounded record of one flagged incident (a "disengagement"), made of a window of turns and an optional tool trace.
- **Envelope**: the JSON object defined by [`schemas/clip-envelope.json`](schemas/clip-envelope.json). It is what the user previews and what is transmitted.
- **Payload**: the user content inside a clip (prompts, responses, file contents, quoted material).
- **Mechanics**: the structural description of what went wrong (tool sequence and outcomes, retries, dropped constraints, failure tag), with user content removed.
- **Client**: the software under the user's control that enforces this spec. It may be the AI app itself, a local proxy, or a plugin.
- **Canonical JSON**: RFC 8785 JSON Canonicalization Scheme (JCS), encoded as UTF-8.

## 2. Motivation

Most AI products expose training-data sharing as a single global, binary toggle: share all conversations, or share none. This has four problems:

1. **No granularity.** A user cannot share a bug report about tool misuse without also sharing the unpublished work the tool was misused on.
2. **Unbounded scope.** Opting in typically covers whole conversation histories, including earlier private context, attached files, and memories.
3. **No visibility.** Users cannot see exactly what was exported, when, or where it went.
4. **Fragile consent.** Settings can be reset or reinterpreted by updates, migrations, or re-authentication.

The analogy is the **disengagement clip** in autonomous driving. When the system is disengaged, the useful artifact is a short recording around that moment, not a recording of everything that happened in the car. ClipLedger brings that model to AI assistants:

- default-private boundaries on every subject;
- bounded failure clips captured only when the user flags an incident;
- client-side separation of failure mechanics from user payload;
- an exact-byte, local, append-only receipt of everything that leaves, with revocation records.

The goal is to let people **share the bug without sharing the unpublished work**.

## 3. Threat Model & Trust Boundary

### 3.1 Trust boundary

The trust boundary is the **user's client**. Everything that decides what may leave (scope resolution, taint propagation, window bounding, redaction, receipt hashing, ledger writes, and signing) MUST happen inside this boundary, before any network transmission.

Outside the boundary are: the model provider, any training or feedback ingestion service, network intermediaries, and any third-party recipient of a clip.

### 3.2 What ClipLedger defends against

| Threat | Defense |
| --- | --- |
| Accidental over-sharing through a global toggle | Default-private tiers; per-clip, per-incident consent |
| Private material pulled into a shareable clip through references (files read by tools, memories, earlier turns) | Strictest-wins taint propagation (Invariant 3) |
| Background history riding along with a clip | Bounded window (Invariant 6) |
| Redaction performed server-side, after the data has already left | Client-side redaction (Invariant 4) |
| Bytes sent differing from bytes previewed | Exact-byte receipt hash match (Invariant 5) |
| Tiers loosened by app updates, migrations, or re-auth | No silent flips (Invariant 2) |
| No record of what was shared | Local append-only ledger with exact exported bytes |
| Attribution stripped or content altered after sharing | Optional Ed25519 provenance binding author, license, and payload hash |

### 3.3 What ClipLedger does not defend against

- A compromised client or device. If malware controls the client, it can bypass any client-side check.
- A provider that uses data it received outside the terms the user agreed to. ClipLedger makes exports visible and attributable, but it does not technically prevent misuse after receipt. Revocation is a **record and a request**, not a guarantee of deletion from trained weights.
- Information that mechanics alone can leak. Tool names, error classes, or constraint identifiers may hint at subject matter. Implementations SHOULD keep mechanics fields to controlled vocabularies (see §6.2).
- Re-identification from content the user chose to share at `clip-shareable` or `attributed-open`.

### 3.4 Trust assumptions

- The user can inspect the receipt preview and the local ledger.
- The client's clock is good enough for ordering ledger entries. Timestamps are informational; the ledger hash chain (§7.2) provides ordering integrity.
- For signed provenance, the author's private key stays on the client.

## 4. Four-Tier Scope Model & Taint Propagation

### 4.1 Tiers

Tiers are ordered from most to least restrictive:

| Rank | Tier | What may leave in a clip |
| --- | --- | --- |
| 0 | `private` (**default**) | Nothing. Payload is hard-blocked at the boundary. |
| 1 | `mechanics-only` | Mechanics only. Payload MUST be replaced by `"[REDACTED_AT_BOUNDARY]"`. |
| 2 | `clip-shareable` | The user-selected turn window plus mechanics, after redaction and preview. |
| 3 | `attributed-open` | As `clip-shareable`, plus signed provenance (`author_id`, `license`, signature over the payload hash). |

A clip MAY always be shared at a tier **more** restrictive than its effective tier (for example, sending a `clip-shareable` incident as `mechanics-only`). A clip MUST NOT be shared at a tier less restrictive than its effective tier.

### 4.2 Defaults and declarations

- Every new subject MUST start as `private` (Invariant 1).
- A subject with no tier, an unknown tier, or a tier that cannot be resolved MUST be treated as `private`.
- Raising a subject's tier (making it less restrictive) MUST be an explicit user action, recorded with a timestamp. Scope policies are described by [`schemas/scope-policy.json`](schemas/scope-policy.json), where every override records `set_by: "user"`.
- Updates, migrations, sync, and re-authentication MUST NOT raise any tier (Invariant 2). If a policy cannot be read after such an event, the affected subjects MUST fall back to `private`.

### 4.3 Inheritance

A policy's `inherit` flag lets contained subjects (files in a workspace, turns in a thread) take the container's tier when they have no declaration of their own. Inheritance MUST NOT loosen a tier. An explicit declaration on a contained subject replaces the inherited tier for that subject, but taint propagation (§4.4) still applies whenever that subject is referenced.

### 4.4 References and taint propagation

A clip window **references** a subject if the subject is quoted, attached, read or written by a tool call in the window, injected from memory, included as system or project instructions, or otherwise present in the content the clip would export.

The **effective tier** of a clip is the **strictest** tier among all referenced subjects and the thread itself ("strictest-wins").

Rules:

1. If any referenced subject is `private`, the payload is **tainted**. A tainted payload MUST NOT be uploaded (Invariant 3).
2. A tainted payload MAY become uploadable only if every private reference is **redacted out** on the client, and the taint check is then **recomputed** over what remains. If no private reference remains, the effective tier is recomputed from the remaining references.
3. If the user does not redact, the clip MAY still be exported as `mechanics-only`, provided the mechanics contain no payload content (§6.2).
4. Unresolved references count as `private`.

The envelope records the outcome in `taint_check`. An uploaded envelope MUST have `taint_check.status = "passed"` and `taint_check.private_refs_in_payload = 0`.

### 4.5 Worked taint example

A thread is marked `clip-shareable`. During the flagged window the assistant reads `proofs/unpublished-lemma.md`, which is `private`, and its reply quotes part of that file.

- Effective tier = strictest(`clip-shareable`, `private`) = `private`. Payload upload is blocked.
- Option A: the user redacts the quoted passage and the file reference on the client. The taint check is recomputed. With no private reference left, the effective tier returns to `clip-shareable`.
- Option B: the clip is exported as `mechanics-only`, with `payload = "[REDACTED_AT_BOUNDARY]"` (see [`examples/mechanics-only.json`](examples/mechanics-only.json)).
- Option C: the user cancels. A `blocked` ledger entry MAY be recorded.

## 5. Bounded Clip Capture

### 5.1 Trigger

A clip MUST be created only by an explicit user action. The `window.trigger` field records which one: `user_disengagement_flag`, `user_manual_selection`, or `user_bug_report`. Clients MUST NOT capture or package clips automatically or in the background.

### 5.2 Window

- A clip window contains the turns the user selected around the incident, typically 2–6 turns, plus the tool trace for those turns if the user includes it.
- v0.1 sets a hard cap: `window.turns_included` MUST be between 1 and 6.
- A clip MUST NOT include background history, earlier turns outside the selection, other threads, memories, or files that are not part of the selected window (Invariant 6).
- Out-of-window context MUST be dropped before packaging. Clients SHOULD record how much was dropped in `window.out_of_window_dropped`.
- If a tool trace is included, it is subject to the same taint and redaction rules as turns.

### 5.3 Identity

Each clip gets a unique `clip_id` matching `^cl_[A-Za-z0-9_-]{6,64}$`, and a `captured_at` RFC 3339 timestamp. The `clip_id` ties together the envelope, ledger entries, provenance, and any later revocation.

## 6. Mechanics vs. Payload Split & Redaction

### 6.1 Split

Before packaging, the client MUST separate the clip into:

- **mechanics**: structural facts about the failure; and
- **payload**: user content.

The split and all redaction MUST run on the client (Invariant 4). If the local redactor cannot run, the upload MUST be aborted.

### 6.2 Mechanics

`mechanics` MAY include `dropped_constraints`, `tool_sequence` (step, kind, status, optional error class), `retry_count`, `model_id`, and `client_version`. These fields SHOULD use controlled identifiers rather than free text, so that user content cannot leak through them. Mechanics MUST NOT contain payload text, file contents, file paths that reveal private subject matter, or memory contents.

### 6.3 Redaction

- For `mechanics-only`, `payload` MUST be exactly `"[REDACTED_AT_BOUNDARY]"`, and `payload_sha256` and `provenance` MUST be `null`.
- For `clip-shareable` and `attributed-open`, `payload` is an object with the selected `turns`, an optional `summary`, and `redacted_spans` counting removed spans. Redacted spans SHOULD be replaced with a visible marker such as `[REDACTED]`.
- Redaction MUST remove private references, not merely hide them visually.
- After redaction, the taint check MUST be recomputed (§4.4).

### 6.4 Payload hash

When `payload` is an object, `payload_sha256` MUST be the lowercase hex SHA-256 of the Canonical JSON serialization of `payload`.

## 7. Local Append-Only Ledger & Provenance

### 7.1 Receipt preview

Before any upload, the client MUST show the user the **exact bytes** of the envelope that would be transmitted, together with their SHA-256 hash and the destination. The user MUST explicitly approve. Declining, closing, or timing out means nothing is sent.

### 7.2 Ledger

The client MUST keep a local, append-only ledger. Each line is one entry conforming to [`schemas/ledger-entry.json`](schemas/ledger-entry.json). Entries MUST NOT be edited or deleted.

Entry types:

| `entry_type` | Meaning |
| --- | --- |
| `export` | An approved envelope left the client. Records `clip_id`, `recorded_at`, `destination`, `scope_tier`, `envelope_sha256`, `payload_sha256`, and the exact `exported_bytes`. |
| `blocked` | Packaging or upload was refused by an invariant. Records `blocked_by_invariant`. Nothing left the client. |
| `revocation` | The user recorded a revocation for a previous export. Records `revokes_entry_id`, `revoked: true`, and `revoked_at`. |

Each entry carries `prev_entry_sha256`, the SHA-256 of the previous line's exact bytes (`null` for the first entry), forming a hash chain so that edits or removals can be detected.

Transmission rules:

1. The client writes the `export` ledger entry **before** transmitting.
2. Immediately before transmission, the client MUST recompute SHA-256 over the bytes it is about to send and compare it with `envelope_sha256` from the approved preview. On mismatch, transmission MUST be rejected (Invariant 5).
3. The ledger SHOULD stay on the user's device and MUST NOT be uploaded as part of a clip.

### 7.3 Provenance (optional, required for `attributed-open`)

`provenance` binds authorship to a clip:

- `author_id`: namespaced author identifier, for example `github:Wesleystone88`.
- `license`: license under which the payload is shared, for example `CC-BY-4.0-training-attribution`.
- `signature`: `ed25519:` + base64url (no padding) Ed25519 signature.
- `public_key`: `ed25519:` + base64url (no padding) raw 32-byte public key.
- `signed_at`: RFC 3339 time of signing.

**Signing input.** The signature is computed over the UTF-8 bytes of these seven fields joined by a single LF (`
`), with no trailing newline:

```text
clipledger/0.1
<clip_id>
<captured_at>
<author_id>
<license>
<payload_sha256>
<signed_at>
```

The signature MUST be created on the client before upload. Verifiers MUST recompute `payload_sha256` from `payload` (§6.4) before checking the signature. A valid signature proves the holder of the key approved that payload hash under that author ID and license. It does not by itself prove that the key belongs to the named account. Binding keys to accounts (for example, publishing the public key on the author's GitHub profile) is left to v0.2.

See [`examples/attributed-clip.json`](examples/attributed-clip.json) for a signed example. Its key is derived from a public label for reproducibility and MUST NOT be used for real signing.

### 7.4 Revocation

A user MAY revoke a previously exported clip. The client appends a `revocation` ledger entry referencing the export, and MAY send a deletion request carrying the `clip_id` to the destination. Providers that honor ClipLedger SHOULD acknowledge revocation requests by `clip_id`. Whether and how a clip can be removed from already-trained models is an open question (§9).

## 8. Six Normative Invariants & Failure Modes

| # | Invariant | Requirement | If violated (required failure mode) |
| --- | --- | --- | --- |
| 1 | **Default-private** | New workspaces, bots, files, and threads start as `private`. | Fail closed: treat untagged or unreadable items as `private`. |
| 2 | **No silent flips** | App updates, migrations, sync, or re-auth flows never change a tier from `private` (or any tier) to a less restrictive one. | Revert to the previous tier, or to `private`; require explicit re-consent showing a diff of the change. |
| 3 | **Taint propagation** | Any private file, memory, or tool output referenced in the window taints the payload. | Block payload upload; allow `mechanics-only` only after full redaction, or after redacting the private refs and recomputing taint. |
| 4 | **Client-side redaction** | Redaction happens before network transmission, never on the server. | Abort upload if the redactor cannot run locally. |
| 5 | **Exact-byte receipt** | The uploaded bytes must match the SHA-256 hash shown in the user preview. | Reject transmission on hash mismatch; require a fresh preview and approval. |
| 6 | **Bounded window** | Clips include only the explicitly selected turns, never background history. | Drop out-of-window context before packaging; if it cannot be separated, abort. |

An implementation is **ClipLedger-conformant** only if it enforces all six invariants. Conformance cannot be claimed for a subset.

## 9. Open Questions for v0.2

1. **Model-run lineage.** How should model providers expose which `clip_id`s entered a given training run or model snapshot? Candidates include provider-published run manifests listing `clip_id`s and envelope hashes, and signed inclusion receipts that users can match against their local ledger. This also bears on what revocation can mean after training.
2. **Multi-AI, file-backed prompt workflows.** When prompts and instructions are stored as files in a repository and read by several AI tools (for example, one assistant writes a prompt file and another coding agent reads and acts on it), how should those shared prompt files carry and propagate scope tiers across tools? Candidates include sidecar policy files, front-matter tier tags, and content-hash-pinned tier declarations (`subject.sha256` in the scope policy schema).
3. **Key-to-account binding** for provenance signatures (§7.3).
4. **Reference implementation.** A small taint-checker and redactor with tests showing that a private file referenced inside a shareable thread cannot leak into a clip payload.
