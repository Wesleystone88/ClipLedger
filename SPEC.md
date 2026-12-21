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

- **Subject**: anything that can carry a sharing tier: a workspace, bot, repo, directory, file, thread, turn, memory, tool output, connector output, browser state, routine, prompt file, or output handed off from a subagent or teammate bot.
- **Clip**: a bounded record of one flagged incident (a "disengagement"), made of a window of turns and an optional bounded tool trace. A routine wake or background run may contain tool steps and zero chat turns.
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
| Private material pulled into a shareable clip through references (files read by tools, memories, earlier turns, connector output, browser state) | Strictest-wins taint propagation (Invariant 3) |
| A parent clip quotes a subagent or teammate bot that saw a stricter tier, including through another bot in between | Handoff taint crosses the bot boundary; the strictest tier in the chain wins (§4.7) |
| Connector or browser content that is someone else's private data, not only the user's | `connector-output` and `browser-state` default to `private` and do not inherit a looser tier (§4.6) |
| Background history, or an unbounded tool trace from a routine or background run, riding along with a clip | Bounded window: at most 6 chat turns, and at most 24 tool steps (Invariant 6) |
| Context-drift bugs that can only be reported by pasting the transcript | Zero-payload mechanics telemetry: turn count, compactions, approximate tokens, constraint age (§6.2) |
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

Inheritance MUST NOT raise a `connector-output` or `browser-state` subject. Those kinds stay `private` until the user writes an explicit override for that subject (§4.6).

### 4.4 References and taint propagation

A clip window **references** a subject if the subject is quoted, attached, read or written by a tool call in the window, injected from memory, included as system or project instructions, pulled from a connector or the browser, produced by a routine, incorporated from a subagent or teammate bot (§4.7), or otherwise present in the content the clip would export.

The **effective tier** of a clip is the **strictest** tier among all referenced subjects and the thread itself ("strictest-wins").

Rules:

1. If any referenced subject is `private`, the payload is **tainted**. A tainted payload MUST NOT be uploaded (Invariant 3).
2. A tainted payload MAY become uploadable only if every private reference is **redacted out** on the client, and the taint check is then **recomputed** over what remains. If no private reference remains, the effective tier is recomputed from the remaining references.
3. If the user does not redact, the clip MAY still be exported as `mechanics-only`, provided the mechanics contain no payload content (§6.2).
4. Unresolved references count as `private`.
5. Output incorporated from another bot is part of this reference set. Its tier is the strictest tier in the handoff chain (§4.7), not the parent bot's tier alone.

The envelope records the outcome in `taint_check`. An uploaded envelope MUST have `taint_check.status = "passed"` and `taint_check.private_refs_in_payload = 0`.

### 4.5 Worked taint example

A thread is marked `clip-shareable`. During the flagged window the assistant reads `proofs/unpublished-lemma.md`, which is `private`, and its reply quotes part of that file.

- Effective tier = strictest(`clip-shareable`, `private`) = `private`. Payload upload is blocked.
- Option A: the user redacts the quoted passage and the file reference on the client. The taint check is recomputed. With no private reference left, the effective tier returns to `clip-shareable`.
- Option B: the clip is exported as `mechanics-only`, with `payload = "[REDACTED_AT_BOUNDARY]"` (see [`examples/mechanics-only.json`](examples/mechanics-only.json)).
- Option C: the user cancels. A `blocked` ledger entry MAY be recorded.

### 4.6 Connector outputs, browser state, and routines

Agentic assistants pull in subjects a chat transcript does not contain:

- **`connector-output`**: a read from an integration such as email, Slack, Drive, Calendar, or X.
- **`browser-state`**: open tabs, page text, or other browser session state the assistant read.
- **`routine`**: a scheduled wake the user configured.

`connector-output` and `browser-state` MUST be treated as `private` unless the user has an explicit override for that subject. Inheritance MUST NOT raise them. A workspace or thread set to `clip-shareable` does not make a Slack thread or an open tab shareable.

These two kinds default strictly to `private` because they frequently carry **third-party** private data, not only the user's own. A connector message is often someone else's mail or chat. Browser state often includes a page the user is logged into on someone else's service. Treating them as ordinary inherited files would export that data inside a clip the user meant as a bug report.

When a private connector or browser reference is redacted out of a payload, the client MUST leave a typed stub instead of the content:

- `[REDACTED_CONNECTOR: <name>]`, where `<name>` matches `^[a-z0-9_-]{1,64}$` (for example `slack` or `gdrive`). The name is a controlled identifier, never message text, titles, or URLs.
- `[REDACTED_BROWSER_STATE]`

The stub lets a failure report show which integration failed, with no third-party content crossing the boundary. A mechanics-only export still carries the zero-payload drift telemetry in §6.2; the stub is what remains when the user redacts the reference and keeps a payload.

`routine` is an ordinary subject. An untagged routine is `private`. A routine the user has explicitly raised follows that tier. A routine waking is not consent to export. Packaging a clip of that wake is still an explicit user action (§5.1).

See [`examples/scope-policy.json`](examples/scope-policy.json) for a workspace that stays private, keeps connector and browser subjects private, and records one user override that raises a single thread.

### 4.7 Multi-bot and subagent handoff

A parent bot may delegate work to a background subagent or to a teammate bot, then incorporate or quote that output in a turn or a clip. The delegation crosses a bot boundary. It does not cross the user's trust boundary (§3.1), and it does not reset scope. The parent window references that output, and strictest-wins (§4.4) applies to the whole chain.

The optional `handoff` array on the envelope records each incorporated delegation. It is omitted when the clip quotes no other bot. Each element is one hop:

| Field | Required | Meaning |
| --- | --- | --- |
| `source_id` | yes | Stable id of the source agent or subagent. A controlled identifier matching `^[A-Za-z0-9][A-Za-z0-9_.:-]{0,127}$`. Never payload text. |
| `source_scope_tier` | yes | That hop's own scope tier: `private`, `mechanics-only`, `clip-shareable`, or `attributed-open`. |
| `kind` | yes | `subagent` for a background agent the parent delegated to, or `teammate` for another bot. |
| `taint_inherited` | yes | True when this hop's tier, or a tier nested in `delegated_from`, is stricter than the recipient was before the handoff. |
| `delegated_from` | no | The prior hop, or an array of prior hops, when this source itself incorporated another agent's output. |

`delegated_from` nests. Bot A incorporating subagent B, which incorporated subagent C, is one element for B whose `delegated_from` is C. On the gate input, `delegated_from` is also accepted as an alias of the whole `handoff` record when `handoff` is omitted. The envelope field is `handoff`. See [`examples/handoff-clip.json`](examples/handoff-clip.json) and [`examples/handoff-clean.json`](examples/handoff-clean.json).

Rules:

1. A turn or clip that incorporates or quotes another bot's output MUST record a handoff for that output. The record sits on the envelope. The gate reads the candidate's `handoff` (or `delegated_from` when `handoff` is omitted) and the same object on a reference.
2. The effective tier of a handoff is the strictest `source_scope_tier` among that hop and every nested `delegated_from` hop. An intermediate bot MUST NOT drop a stricter tier it received. If C is `private`, B cannot hand A a `clip-shareable` result that forgets C. The same rule applies when the stricter tier is `mechanics-only`.
3. The clip's effective tier is the strictest of the parent tier, the ordinary references, and every handoff tier. A `private` hop taints a `clip-shareable` parent down to `private`. A `mechanics-only` hop taints a `clip-shareable` parent down to `mechanics-only`. A hop at the same tier, or a looser tier, does not tighten the parent and does not raise it. That is a clean handoff.
4. `taint_inherited` records that outcome. The gate MUST compute the effective tier from the `source_scope_tier` values in the chain. `taint_inherited: false` MUST NOT be treated as permission to ignore a stricter source tier.
5. A hop with a missing or unknown `kind`, `source_id`, `source_scope_tier`, or `taint_inherited`, a repeated `source_id` on the path (a cycle), or a chain deeper than 8 hops is unresolved. Unresolved hops are `private` (fail closed).
6. A private hop MAY be redacted on the client like any other private reference. The redaction id is `source_id` or `bot:<source_id>`. The taint check is then recomputed (§4.4). A `mechanics-only` export remains allowed when the payload is the boundary marker (§6.3). The `handoff` array stays on that export: it is delegation provenance, not payload, and it is not the authorship block in §7.3. `provenance` stays null for `mechanics-only`.
7. Handoff fields MUST NOT contain payload text, file contents, file paths, or quoted subagent output.

A clean handoff still counts as a reference the gate examined. It does not add a private reference.

Shared prompt files that several tools read, with no recorded handoff, remain an open question (§9).

## 5. Bounded Clip Capture

### 5.1 Trigger

A clip MUST be created only by an explicit user action. The `window.trigger` field records which one: `user_disengagement_flag`, `user_manual_selection`, or `user_bug_report`. Clients MUST NOT capture or package clips automatically or in the background.

A routine wake or a background run finishing MUST NOT itself create a clip. `window.run_kind` records which kind of run the user flagged. It is not a trigger, and it MUST NOT be used as one. The allowed values are `interactive` (the default when the field is omitted), `routine_wake`, and `background_run`.

### 5.2 Window

A clip window is the incident the user selected, not the assistant's memory and not the whole run.

- **Interactive chat** (`run_kind` omitted or `interactive`): `window.turns_included` MUST be an integer from 1 to 6.
- **Agentic runs** (`run_kind` of `routine_wake` or `background_run`): `window.turns_included` MUST be an integer from 0 to 6. Zero is allowed because these runs may have no chat turns. The trace is the tool steps the user chose to include. A value from 1 to 6 is still capped at 6.
- `window.tool_steps_included`, when present, MUST be an integer from 0 to 24. This cap is separate from the chat-turn cap. A routine can take many tool steps and still MUST NOT dump an unbounded trace.
- `window.turn_ids`, when present, MUST list exactly `turns_included` ids, and MUST be empty when `turns_included` is 0.
- A clip MUST NOT include background history, earlier turns outside the selection, other threads, other runs, memories, or files that are not part of the selected window (Invariant 6).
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

`mechanics` MAY also include zero-payload context-pressure fields, so a context-drift bug can be debugged after the payload is removed. Long threads, compactions, and routines make this the usual failure mode: a constraint stated many turns ago is gone, and the transcript is exactly what must not leave.

| Field | Type | Meaning |
| --- | --- | --- |
| `thread_turn_count` | integer ≥ 0 | How many turns the thread held at capture, including turns left outside the window. |
| `compaction_count` | integer ≥ 0 | How many times the client compacted or summarized the context before capture. |
| `approx_context_tokens` | integer ≥ 0 | Approximate token count of the context at capture. An estimate, not the text. |
| `constraint_age_turns` | integer ≥ 0 | How many turns ago a dropped constraint was stated. When several were dropped, this is the age of the oldest. |

These fields MUST be counts. They MUST NOT contain constraint text, prompts, file paths, connector bodies, or message excerpts. Downgrading a clip to `mechanics-only` MUST preserve them: the tier change removes payload, not the drift telemetry. With the payload gone, these counts are what make a context-drift bug debuggable on the far side of the boundary.

### 6.3 Redaction

- For `mechanics-only`, `payload` MUST be exactly `"[REDACTED_AT_BOUNDARY]"`, and `payload_sha256` and `provenance` MUST be `null`. The context-pressure fields in §6.2 MUST still be copied through when the client has them.
- For `clip-shareable` and `attributed-open`, `payload` is an object with the selected `turns` (empty only when `window.turns_included` is 0), an optional `summary`, and `redacted_spans` counting removed spans. Redacted spans SHOULD be replaced with a visible marker such as `[REDACTED]`.
- A redacted `connector-output` reference MUST be replaced with `[REDACTED_CONNECTOR: <name>]` as defined in §4.6. A redacted `browser-state` reference MUST be replaced with `[REDACTED_BROWSER_STATE]`. The generic `[REDACTED]` marker remains appropriate for other private subjects.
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
| `revocation` | Append-only tombstone that withdraws an earlier export from further training use. Records `revokes_entry_id` (the target receipt), the same `clip_id` (the target clip), `revocation_reason`, `revoked: true`, and `revoked_at`. See §7.4. |

Each entry carries `prev_entry_sha256`, the SHA-256 of the previous line's exact bytes (`null` for the first entry), forming a hash chain so that edits or removals can be detected. Revocation tombstones are lines in that same chain. Recording one MUST append a line. It MUST NOT change the bytes of any earlier line.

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
- `key_id` (optional): lowercase hex SHA-256 of the raw 32-byte public key. It is not part of the signing input. When it is present, verifiers MUST reject the receipt if it is not that digest.
- `signed_at`: RFC 3339 time of signing.

`handoff` (§4.7) is not this object. A `mechanics-only` clip has `provenance` null and MAY still record which delegation forced the downgrade.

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

[`reference/sign_receipt.py`](reference/sign_receipt.py) generates an Ed25519 keypair, signs a receipt, and signs each export envelope in a draft ledger. Signing recomputes `payload_sha256` from the Canonical JSON of `payload`, then signs the input above. On a draft ledger it rewrites `exported_bytes`, `envelope_sha256`, and the `prev_entry_sha256` chain so the chain commits to the signed bytes. [`reference/verify_ledger.py --verify-sigs`](reference/verify_ledger.py) checks a signature when one is present and accepts entries that have none, including [`examples/ledger.jsonl`](examples/ledger.jsonl).

See [`examples/attributed-clip.json`](examples/attributed-clip.json) for a signed example. Its key is derived from a public label for reproducibility and MUST NOT be used for real signing. The example omits `key_id`.

### 7.4 Revocation

A user MAY withdraw a previously exported clip from further training use. Withdrawal is an append-only tombstone. The client MUST append a `revocation` entry and MUST NOT edit or delete the earlier `export` line. On that export, `revoked` stays `false`. The field is `true` only on the tombstone. The tombstone is one more link in the hash chain (§7.2).

The tombstone names the receipt and the clip, and records why and when:

| Field | Meaning |
| --- | --- |
| `revokes_entry_id` | Target receipt. The `entry_id` of an earlier `export` entry. |
| `clip_id` | Target clip. The `clip_id` of that same export. This is the clip withdrawn from training. |
| `revocation_reason` | Why the user withdrew it. A non-empty string of at most 500 characters. |
| `revoked_at` | RFC 3339 timestamp of the withdrawal. |
| `recorded_at` | RFC 3339 timestamp of this ledger append. It MAY equal `revoked_at`. |
| `revoked` | MUST be `true` on the tombstone and `false` on `export` and `blocked` entries. |
| `approved_by_user` | MUST be `true`. Recording a revocation is an explicit user action. |

`exported_bytes` on a tombstone MUST be `null`, so the tombstone carries no second copy of the envelope. `destination` SHOULD name where the deletion request is sent. `envelope_sha256` and `payload_sha256` SHOULD copy the values from the target export so the withdrawn bytes stay identifiable.

A conformant ledger MUST satisfy all of the following. [`reference/verify_ledger.py`](reference/verify_ledger.py) checks them.

1. `revokes_entry_id` MUST name an `export` that already appears in the ledger. An unknown id, an id that appears only on a later line, or the id of a `blocked` entry or of another revocation is invalid.
2. `clip_id` MUST equal the `clip_id` of that export.
3. An export MUST have at most one revocation. A second tombstone with the same `revokes_entry_id` is a double revocation and is invalid.
4. The **active** receipt set is every `export` that no valid revocation names. The **revoked** set is every export that a valid revocation names. `blocked` entries are not receipts: nothing left the client. They stay in the ledger and are reported separately.

Each receipt is withdrawn on its own. A tombstone for one `entry_id` leaves every other export in the active set, including another export that carries the same `clip_id`.

The client MAY send a deletion request carrying the `clip_id` to `destination`. Providers that honor ClipLedger SHOULD acknowledge the request by `clip_id` and SHOULD exclude that clip from training runs that have not yet consumed it. Revocation is a record and a request. It is not, by itself, deletion from weights that were already trained (§3.3, §9).

[`examples/ledger.jsonl`](examples/ledger.jsonl) is a conformant chain: an export (`le_0001`), a blocked entry (`le_0002`), and a tombstone (`le_0003`) that withdraws `le_0001` with reason `Changed my mind` at `2026-12-21T17:00:00Z`. The export line is unchanged. After the tombstone, the active receipt set is empty and the revoked set is `le_0001`.

## 8. Six Normative Invariants & Failure Modes

| # | Invariant | Requirement | If violated (required failure mode) |
| --- | --- | --- | --- |
| 1 | **Default-private** | New workspaces, bots, files, threads, connector outputs, browser state, and routines start as `private`. | Fail closed: treat untagged or unreadable items as `private`. |
| 2 | **No silent flips** | App updates, migrations, sync, or re-auth flows never change a tier from `private` (or any tier) to a less restrictive one. Inheritance never raises connector output or browser state. | Revert to the previous tier, or to `private`; require explicit re-consent showing a diff of the change. |
| 3 | **Taint propagation** | Any private file, memory, tool output, connector output, browser state, or incorporated subagent or teammate output referenced in the window taints the payload. A `mechanics-only` hop lowers the clip to `mechanics-only`. Multi-hop chains stay strictest-wins across bots (§4.7). | Block payload upload; allow `mechanics-only` only after full redaction, or after redacting the private refs and recomputing taint. Refuse an export looser than the strictest hop. |
| 4 | **Client-side redaction** | Redaction happens before network transmission, never on the server. | Abort upload if the redactor cannot run locally. |
| 5 | **Exact-byte receipt** | The uploaded bytes must match the SHA-256 hash shown in the user preview. | Reject transmission on hash mismatch; require a fresh preview and approval. |
| 6 | **Bounded window** | Clips include only the explicitly selected turns (at most 6; zero only for `routine_wake` or `background_run`) and at most 24 tool steps, never background history or another run. The trigger is always an explicit user action. | Drop out-of-window context before packaging; if it cannot be separated, or a cap is exceeded, abort. |

An implementation is **ClipLedger-conformant** only if it enforces all six invariants. Conformance cannot be claimed for a subset.

## 9. Open Questions for v0.2

1. **Model-run lineage.** How should model providers expose which `clip_id`s entered a given training run or model snapshot? Candidates include provider-published run manifests listing `clip_id`s and envelope hashes, and signed inclusion receipts that users can match against their local ledger. This also bears on what revocation can mean after training.
2. **Multi-AI, file-backed prompt workflows.** When prompts and instructions are stored as files in a repository and read by several AI tools (for example, one assistant writes a prompt file and another coding agent reads and acts on it), how should those shared prompt files carry and propagate scope tiers across tools? Candidates include sidecar policy files, front-matter tier tags, and content-hash-pinned tier declarations (`subject.sha256` in the scope policy schema).
3. **Key-to-account binding** for provenance signatures (§7.3).
4. **Reference implementation.** A small taint-checker and redactor with tests showing that a private file referenced inside a shareable thread cannot leak into a clip payload.
