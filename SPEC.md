# ClipLedger Protocol Specification v0.1

- **Protocol identifier:** `clipledger/0.1`
- **Status:** Draft
- **Date:** 2026-12-21

## Contents

1. [Conventions](#1-conventions)
2. [Motivation](#2-motivation)
3. [Threat Model & Trust Boundary](#3-threat-model--trust-boundary)
    - [3.5 Threat Model & Side-Channel Hardening](#35-threat-model--side-channel-hardening)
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
- Information that mechanics alone can leak. Tool names, error classes, or constraint identifiers may hint at subject matter. Implementations SHOULD keep mechanics fields to controlled vocabularies (see §6.2). Side-channel leakage from `mechanics-only` traces is specified in §3.5. Pattern redaction reduces accidental leakage; it does not make mechanics anonymous.
- Re-identification from content the user chose to share at `clip-shareable` or `attributed-open`.

### 3.4 Trust assumptions

- The user can inspect the receipt preview and the local ledger.
- The client's clock is good enough for ordering ledger entries. Timestamps are informational; the ledger hash chain (§7.2) provides ordering integrity.
- For signed provenance, the author's private key stays on the client.

### 3.5 Threat Model & Side-Channel Hardening

This subsection is the privacy threat model for **`mechanics-only` traces** and for mechanics fields that ride along with a shareable clip. Replacing `payload` with `"[REDACTED_AT_BOUNDARY]"` removes the transcript. It does not, by itself, make the remaining envelope unlinkable or free of secrets. The adversary in this subsection already holds the exported envelope: a model provider, a feedback ingest, a network intermediary, or any later recipient. The adversary does not need the payload to learn from structure.

ClipLedger's defense here is **client-side minimization and honest residual risk**, not a claim that mechanics are anonymous. Pattern matching and coarse buckets reduce accidental and opportunistic leakage. They do not stop a determined analyst who already knows the user's stack.

#### 3.5.1 Assets and adversary

Assets that `mechanics-only` is meant to keep inside the boundary:

- user payload: prompts, replies, file contents, quoted connector or browser text, memories;
- secrets that happen to appear in tool errors, stack traces, URLs, or nested argument objects;
- identifying locators: file paths, internal hostnames, account ids, emails, phone numbers, IP addresses.

The adversary's goals are to recover payload fragments, recover credentials, infer the unpublished subject, fingerprint the user's environment, or correlate several clips from the same client. ClipLedger assumes the client that builds the envelope is honest and uncompromised (§3.3). A compromised client can skip every check in this subsection.

#### 3.5.2 Leakage vectors in mechanics-only traces

| Vector | What can leak | Why the payload marker is not enough |
| --- | --- | --- |
| Tool names and custom MCP server identifiers | Internal product names, vendor stack, sensitive domains (`payroll-acme`, `mcp.legal-hold.internal`) | `tool_sequence[].kind` is a controlled identifier, but a custom identifier can still name the system it talks to |
| Parameter shapes, key names, and array lengths | Argument structure of a private API, presence of a `ssn` or `api_key` field, how many records a tool returned | Mechanics SHOULD omit raw parameters. If a client copies them, keys and lengths survive even when values are blanked |
| Raw error strings and stack traces | File paths, query strings, request bodies, tokens printed by a failing library | `error_class` is capped at 128 characters and is otherwise free text. A traceback is payload |
| Timing and latency | Cache hits, remote vs local tools, model size, which backend answered | Exact milliseconds are a fingerprint even when the tool name is generic |
| File paths, URLs, hostnames, IPs, emails, account ids | Home directories, customer names in a path, internal hosts, cloud account numbers | These strings often appear in errors and traces rather than in chat turns |
| High-entropy tokens | API keys, session cookies, JWTs, PEM blocks, URL-embedded passwords | A secret in `error_class` or `model_id` leaves even when every turn is redacted |
| Token-count and message-length side channels | Approximate size of the private context, whether a long file was in the window | `approx_context_tokens`, `thread_turn_count`, `constraint_age_turns`, and `out_of_window_dropped` are counts by design (§6.2). Counts are not the text; they still describe the text |
| Cross-clip correlation | Linking two `mechanics-only` exports from the same user, repo, or custom tool | Stable `model_id`, `client_version`, rare tool names, and unbucketed timings identify a client across incidents |

`clip_id` and `captured_at` are required for the ledger and for revocation. They also distinguish clips. They are not anonymization handles.

#### 3.5.3 Required mitigations

A conformant client MUST apply the mechanics rules already in §6.2: controlled identifiers, counts rather than excerpts, and no payload text, file contents, or memory contents in `mechanics`.

In addition, before a `mechanics-only` envelope is previewed:

1. Mechanics strings MUST be scanned for high-confidence secrets: cloud access-key ids, GitHub tokens, `sk-` API keys, `Bearer` credentials, JWTs, PEM private-key blocks, and URL-embedded userinfo or secret query parameters. A match MUST be removed or replaced with a marker. If the client cannot scan, packaging MUST abort (Invariant 4).
2. Mechanics strings MUST NOT retain absolute POSIX or Windows file paths, email addresses, phone numbers, IPv4 or IPv6 addresses, or internal hostnames. Relative subject ids that are private references are already refused when they appear in mechanics (§6.2).
3. `error_class` MUST be an error category, not a traceback. Stack frames, source lines, and exception messages that quote arguments MUST be stripped on the client.
4. Raw tool parameters, nested argument objects, and tool return bodies MUST NOT be copied into `mechanics`. Key names and array lengths of those objects are payload-adjacent and MUST stay inside the boundary.
5. Custom MCP or plugin tool names that are not on the client's public vocabulary SHOULD be normalized or hashed before export when the user asks for side-channel hardening. The hashed form MUST still match the envelope's controlled-identifier pattern.

Clients SHOULD offer the following **opt-in** hardening. These steps change the exported mechanics, so they MUST run before the exact-byte preview (§7.1). They MUST NOT run as a silent rewrite after the user approved a different byte string.

- **Latency:** omit per-step timings, or replace them with coarse buckets (for example `<10ms`, `10-50ms`, `50-200ms`, `200-1000ms`, `1-5s`, `>=5s`). Exact milliseconds SHOULD NOT leave.
- **Tool names:** keep a short public vocabulary (`file_read`, `edit`, `shell`, and similar) and replace any other `kind` with a stable generic label or a truncated hash.
- **Errors:** replace a raw error or traceback with a short class name after secret and path scrubbing.
- **Nested values:** walk dicts and lists and apply the same string scrubbers, so a secret hidden under `cause.headers.authorization` is not skipped.

The reference redactor keeps its default `redact(candidate)` output unchanged for envelopes that already follow §6.2. Callers opt in with `harden=True`, or by calling the scrubbing helpers directly. Default packaging still refuses mechanics that contain the window's payload text or a private reference id.

#### 3.5.4 What shareable payloads still expose

At `clip-shareable` and `attributed-open` the user has chosen to send turn text. Span redaction and private-reference stubs (§6.3) remove marked secrets and private subjects. They do not automatically strip every email, path, or URL the user left in the approved turns. High-confidence secret patterns (keys, JWTs, PEM blocks, URL credentials) SHOULD still be scrubbed from shareable payload text, because a credential is rarely the bug report the user meant to send. Other PII in an approved payload is residual disclosure, not a mechanics side channel.

#### 3.5.5 Non-goals

ClipLedger does **not** claim to provide:

- anonymity or unlinkability of the user, device, or workspace;
- differential privacy, cover traffic, or padding of token counts;
- protection against a recipient who already knows the user's tools and can read a rare `kind` as a fingerprint;
- completeness of secret detection. A novel token format, a secret split across fields, or a low-entropy password will not match a pattern list;
- server-side scrubbing. Any scan that happens after upload is outside the trust boundary (§3.1);
- deletion of inferences a provider already drew from a previously exported clip.

Calling a clip "mechanics-only" means the payload field is the boundary marker and the taint gate passed. It does not mean a forensic reader learns nothing.

#### 3.5.6 Residual risks

Even after the mitigations above, a recipient can still observe:

- which public tool kinds ran, in which order, and whether they failed;
- retry counts and coarse failure tags;
- context-pressure counts, which distinguish a short chat from a long compacted thread;
- `model_id` and `client_version`, which identify a product build;
- coarse latency buckets, which still separate a local cache hit from a slow remote call;
- hashed custom tool names, which stay stable across clips from the same client unless the client salts or rotates the hash;
- anything the user later exports at a looser tier.

These residues are accepted so a bug report can still be debugged. A user who cannot accept them should keep the clip `private` and send nothing. Implementations MUST NOT describe mechanics-only export as secret-free, anonymous, or side-channel-proof.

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

`mechanics` MAY include `dropped_constraints`, `tool_sequence` (step, kind, status, optional error class), `retry_count`, `model_id`, and `client_version`. These fields SHOULD use controlled identifiers rather than free text, so that user content cannot leak through them. Mechanics MUST NOT contain payload text, file contents, file paths that reveal private subject matter, memory contents, summaries, or meaningful excerpts of turns or tool outputs. A client MUST scan mechanics for complete payload strings and for distinctive line, sentence, n-gram, or window fragments of those strings, while ignoring short stop-word fragments that would false-positive on ordinary identifiers. `model_id` MUST match `^[A-Za-z0-9][A-Za-z0-9._:/@+-]{0,127}$` and `client_version` MUST match `^[A-Za-z0-9][A-Za-z0-9._:/@+-]{0,63}$`. On a `mechanics-only` export, `error_class` MUST be a controlled category or exception class name, never a raw exception message or stack trace. Side-channel leakage from these fields, and the mitigations for secrets, paths, timings, and custom tool names, are specified in §3.5.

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

Appends MUST be serialized. A writer MUST take an exclusive lock on the ledger (for example `fcntl.flock` on POSIX, or an equivalent exclusive lock elsewhere), re-read the current tail and `prev_entry_sha256` **while holding that lock**, append one line, then flush and `fsync` the file. Computing the previous hash before the lock lets two writers chain from the same tail and fork the ledger.

**Integrity boundary.** An unanchored local hash chain detects accidental edits, truncated lines, and removed entries: `verify_ledger.py` fails when a line's bytes no longer match the next `prev_entry_sha256`. It does **not** stop an attacker who can rewrite the ledger file from recomputing every later hash and presenting a new consistent chain. Concurrent appends without locking can likewise produce two lines that share one `prev_entry_sha256`. The chain is a tamper-evidence log for the honest client, not a substitute for an external witness.

A client MAY keep an **external checkpoint** of the latest ledger tip: the SHA-256 of the last line's exact bytes, optionally signed with the same Ed25519 key used for provenance, and stored or published outside the JSONL file. A later verify MAY compare that checkpoint with the current tip. Checkpoints do not change the ledger line format, `prev_entry_sha256`, or the existing `verify_ledger.py` flags. [`reference/verify_ledger.py --expect-tip`](reference/verify_ledger.py) accepts a tip hash and fails when the file's current tip differs.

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

The signature MUST be created on the client before upload. Verifiers MUST recompute `payload_sha256` from `payload` (§6.4) before checking the signature. A client that **reuses** a caller-supplied signature and public key MUST cryptographically verify that signature against the **final** post-redaction canonical payload before emitting an `attributed-open` envelope. If the signature is missing, malformed, stale, signed over a payload that redaction later changed, or if cryptographic verification is unavailable, the client MUST fail closed and MUST NOT export an unverified `attributed-open` clip. A valid signature proves the holder of the key approved that payload hash under that author ID and license. It does not by itself prove that the key belongs to the named account. Binding keys to accounts (for example, publishing the public key on the author's GitHub profile) is left to v0.2.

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
5. **Side-channel budget for mechanics.** §3.5 lists residual leaks that v0.1 accepts (tool order, counts, model id, coarse timings). v0.2 should decide which of those fields stay mandatory for debugging and which a client MAY omit. Salted tool-name hashes, latency omission defaults, and a public vocabulary for MCP `kind` values are open. Pattern redaction will remain incomplete; the spec should keep saying so.
