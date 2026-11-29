# Native ingestion v1

Copyright 2026 Aryn Yklas. SPDX-License-Identifier: Apache-2.0.

The server accepts its own closed typed JSON protocol, not an upstream telemetry backend API. In the current implementation intake is a durable **single-host, non-HA** service. The distributed Raft/quorum qualification remains a release blocker.

## Onboarding and authority

A freshly authenticated organization administrator uses the existing HTTPS session, exact Origin and synchronizer CSRF protection:

- `POST /api/v1/sources` with `command_id`, `org`, `project`, `source`, `browser`, `origins`, decimal-string `expires_ns`, `policy`, and a bounded audit `reason`.
- `POST /api/v1/sources/policy` with `command_id`, `source`, decimal-string `expected_revision`, the complete next `policy`, and `reason`.
- `POST /api/v1/sources/revoke` with `source` and `reason`.
- `POST /api/v1/quotas` with command/revision/org identity, optional project, decimal-string `max_bytes` / `max_series`, and `reason` configures a hard organization or project quota. Existing charges are retained when a cap is lowered.

The source creation response discloses its random write-only credential once. Its installation-owned, purpose-separated HMAC authority is persisted; plaintext credentials are not. A lost onboarding response cannot retrieve the plaintext key: the administrator must revoke that source and provision a new source identity. Onboarding command IDs cannot be reused to issue another key. Source credentials never authenticate as a server API bearer, browser session, read grant, artifact grant or elevation.

A descriptor exposes version, org/project/source, routing version 1, 64 slots and the source policy revision. Capture policy retrieval is `POST /ingest/v1/source` with the current source credential. Its Ed25519 envelope has exactly the C09 fields `version`, `algorithm`, `key_id`, `payload`, `signature`; both fresh onboarding and refresh use one canonical payload builder with `version`, `org`, `project`, `source`, `revision`, `expires_ns`, `errors`, `logs`, `traces`, `jobs`, `loss`, `replay`, `bodies`. Each capture boolean is independent and requires current admission authorization, enabled nonclosing policy and its explicit signal kind; replay additionally requires explicit replay enablement. Missing or unknown permissions do not default from another signal. Bodies remain false. Counters and times are canonical decimal strings. The key ID fingerprints the installation signing key. Pin the onboarding/deployment public key out of band; a key map returned by a later source request is not permission to replace the deployment trust root automatically. Unknown or expired policy and invalid signatures must fail closed in a client.

The typed policy registers resource identities, approved labels, operation/dependency/error codes, immutable log template revisions and typed metadata fields with finite allowlisted values. Source onboarding respects existing `source_policy:<source>` settings; it cannot silently enable, rebind or widen an explicitly configured source. Structured logging is the default. A private `restricted_raw` source additionally needs a pre-existing restricted administrative policy with named readers, a real org member/admin owner, rationale, expiration, bounded explicitly restricted template fields and at most seven-day retention. It cannot be a browser source. There is no arbitrary line/message fallback. Restricted reads still require the existing named-source `raw.read` authority.

## Requests and exact values

`POST /ingest/v1/batches` takes:

```json
{"version":1,"project":"<32 lowercase hex>","source":"<32 lowercase hex>","producer":"<32 lowercase hex>","id":"<32 lowercase hex>","policy_revision":"1","route_slot":0,"records":[{"id":"<32 lowercase hex>","kind":"metric","observed_at_ns":"9007199254740993","resource":{"service_id":"11111111111111111111111111111111","environment_id":"22222222222222222222222222222222","build_id":"33333333333333333333333333333333","instance_pseudonym":"registered-opaque-instance","labels":[]},"payload":{"name":"requests_total","labels":[],"sample_kind":"float","value":"3ff0000000000000","unit":"1","type":"counter"}}]}
```

The placeholders in this explanatory example are not valid IDs. A real client must calculate the record's slot; `route_slot:0` is not a default route.

Native service_id, environment_id and build_id are nonzero canonical 128-bit IDs, not human display aliases. Error payload build_id is the same typed identity as the record's approved resource build_id. The authenticated source's project-bound policy contains the closed ResourceRegistry: service_id/environment_id/build_id arrays of canonical IDs and instance_pseudonym approved opaque strings. Missing, zero, uppercase, malformed or unregistered identities deny; there is no alias compatibility parser or default ID selection. Display names belong to separate metadata, not these join keys.

Private credentials use `Authorization: Bearer …`. A browser credential uses `X-Soundpost-Source` and its exact configured HTTPS Origin, without cookies. Duplicate credential/origin headers, mixed credential classes, foreign origins and ingestion cookies deny. Preflight allows only the configured exact origin, POST, Content-Type, Content-Encoding and X-Soundpost-Source. Responses expose Retry-After, X-Soundpost-Receipt, X-Soundpost-Cursor and X-Request-ID. No ingestion endpoint sets a session cookie or Access-Control-Allow-Credentials.

Limits are 1 MiB for a gzip-compressed body, 4 MiB expanded (including an uncompressed body and canonical normalized batch), 256 KiB per input/canonical record, and 512 records. Gzip is optional. Duplicate JSON keys, invalid UTF-8, lone UTF-16 surrogate escapes, excessive nesting, unsupported versions, unknown kinds, overflowing exact integer types, malformed labels and mixed payload tags deny the entire batch before reservation. Unknown optional extensions disappear before hashing/persistence. A payload is a concrete kind-specific DTO, never an arbitrary object bag.

Kinds are metric, log, span, error, job_attempt, replay_chunk, profile_chunk, capability, loss and condition. The canonical Go wire DTOs are `internal/model/telemetry.go`; SDK error `exception_graph` nodes/edges/reasons are part of that closed error payload. Default exception messages, locals, heap/object values, bodies, headers/cookies, prompts, full SQL and URL query/fragment have no payload fields. Frames are bounded metadata with project-relative artifact identities, not source text or stack-memory blobs. Replay accepts masked nodes/events, not raw DOM. Profiling uses frame/stack/sample/interval tables, not registers, locals, heap or raw memory.

IDs are nonzero lowercase canonical hex. Nanoseconds, producer counters and uint64 values use exact decimal strings; floating values use 16 lowercase IEEE-754 hex digits. Native integer and float histograms reuse C01 validation and representations. Counts above 2^53 never pass through float64. Labels are sorted, unique-name lists. An empty SDK log-label object is normalized to the empty list; nonempty label maps are not accepted.

Decimal wire integers use model.Uint64/model.Int64 (or semantic C01 types such as Revision/UnixNano), not Go's permissive plain-integer `,string` decoder. The decoded string must be canonical: `0`, positive digits without leading zeros, or for signed fields a minus followed by nonzero canonical digits. `01`, `+1`, `-0`, exponent/fraction forms, overflow, JSON numbers and null deny. JSON-escaped digits retain existing decoded-string semantics. This validation applies only to declared numeric fields: an approved ordinary metadata string `"01"` remains a string. Required histogram/cursor/native counter presence checks remain separate and mandatory.

Approved logs are rendered once from the immutable template revision and selected safe fields. Caller-provided lines and unknown optional fields are not stored. Replacement values are never recursively interpolated. Stream labels, typed fields and approved structured metadata remain separate. Editing policy cannot rerender already committed history.

## Fixed routing and atomic apply

Owner hashing is SHA-256 over four length-prefixed UTF-8 byte strings: canonical org hex, canonical project hex, kind, owner key. Each prefix is uint32 big-endian byte length. The first uint64 big-endian hash word modulo 64 selects the slot. Metric owner key is canonical JSON of name and sorted labels; log owner key is the canonical stream-label list. Trace/run/replay/profile/occurrence/condition IDs own their respective records. Capability/loss ownership uses canonical source hex + producer hex + kind. Producer identity never changes the owner of a canonical project metric series.

Clients partition normalized records by slot before assigning independent batch IDs and keep one in-flight batch per producer/slot lane. The server verifies every record's owner before any quota reservation. A mixed-slot batch is terminal 422 and accepts zero records. Placement changes must never rehash these 64 logical identities.

Within the single ordered apply path, equal-time canonical metric samples with identical type/value collapse across producers; conflicting samples reject the entire batch. Out-of-order nonconflicting samples remain. Terminal job attempts cannot be rewritten through later ingestion. The state-machine checks run under the same ordering lock as proposal and again at apply, not only in a router preflight.

The hash covers canonical **normalized input**: never server admission time, quota reservation ID, policy epoch/hash metadata, or newly calculated retention/dedup deadlines. The dedup identity is org/project/source/producer/slot/batch. Same identity with changed canonical content is conflict. Receipts and data persist atomically with the applied cursor after the owned WAL is fsynced. Data-group consumption proofs and original receipts are durable, not in-memory acknowledgements. The byte rule of the canonical form and of the hash is under "Canonical bytes and the batch hash" at the end of this document.

## Quotas, barriers and retries

Reservations atomically charge org, project and source admitted bytes and canonical series references before data proposal. Explicit org/project quotas remain authoritative; conservative source-derived caps apply until explicitly configured. Series are canonical per project, not multiplied by producer. Ambiguous writes stay charged. Control finalization verifies the installed owner's durable consumption record. Cancellation requires that same owner to prove receipt absence and commit a permanent cancellation fence before control refunds the charge. TTL, router death and timeout alone never refund. This implementation does not yet reclaim live-byte/cardinality charges through later retention/deletion processing.

For the source tier, each new reservation validates against the exact current fenced source policy's MaxBytes/MaxSeries, including an authorized increase. A source policy raise does not raise configured organization/project caps. A restrictive source policy never erases existing byte charges or canonical-series references; it only denies further admissions when those charges exceed its limits. Historical lookup and idempotent reservation reuse do not recalculate or refund the original charge.

The current local no-commit argument requires a fully recovered ordered prefix and the engine fault latch: cancellation cannot run behind uncertain or unapplied local work. This is not a distributed proof. At 01.06, the Raft owner must use a commit-set watermark proving no committed batch, including committed-but-unapplied proposals, before a durable cancellation fence can authorize refund. Receipt absence alone is not sufficient across that cutover.

Source policy changes first commit closing state and return 202 with a real operation ID. New grants deny while closing. The installed one-voter owner commits a barrier to every one of the 64 slots; control records all cursors before marking complete. `GET /api/v1/operations/{id}` is authenticated admin metadata, not source-key read authority. Restart resumes pending source fences before intake opens. Failed/unavailable groups leave the operation fencing. The current local ordered owner is not a substitute for future distributed quorum fencing, deletion sagas or restored-cluster readiness certificates.

Successful receipts contain version, batch_id, hash, cursor, minimum retain_until_ns, per-kind signal_deadlines and dedup_until_ns. Different signals may have different deadlines. The seven-day dedup deadline and every original receipt field are persisted. No retention/deletion worker or physical reclamation is advertised here; later lifecycle work must enforce those deadlines and retain authoritative receipt coverage.

Network errors, timeouts and retryable errors can be ambiguous. Before a new-admission retry, use `POST /ingest/v1/receipts` with source, producer, route_slot, batch_id and original_hash. This path checks current credential ownership and nonretired scope independently of new-admission capture policy. It neither normalizes nor reserves nor appends. An unchanged original receipt is returned with `historical:true`, even after a restrictive policy or removal/expiry of historical rows; this is not a new write and cannot resurrect data. Invalid, missing, expired or revoked source credentials and retired scopes deny with content-free `forbidden`/403, consistently across source admission, descriptors and receipts. Hash mismatches conflict without revealing payloads.

A 503 can occur after the data receipt committed but before control finalized its charge. Absence of a receipt response/header therefore does not prove absence of a committed batch. Freeze the original identity and canonical bytes, retain the charged/pending outcome, and perform authenticated historical lookup before any new-admission attempt. Do not cancel/refund on the basis of 503, timeout or router death.

Terminal schema/route failures are 422, size failures 413, unsupported encoding 415, source credential denials 403, conflicts 409, quotas 429, and unavailable/stale/ambiguous service failures 503. Browser-session/server-token authentication remains a separate authority and retains its existing 401/403 behavior. Retryable responses include Retry-After. Errors contain only bounded reason codes and request correlation, never rejected content or credentials.

## Canonical bytes and the batch hash

The batch hash is computed by the clients, not only by the server. `packages/core` (`hashBytes(body)` of the frozen batch) and `sdk/python` (`hashlib.sha256(raw)` of the frozen batch) hash the exact bytes they send, require the receipt's `hash` to equal it, and send it as `original_hash` in `POST /ingest/v1/receipts`. The server must therefore derive from a received batch the same digest those bytes have, so the byte rule below is the SDKs' own canonical form (`nativeCanonical` in `packages/core/src/routing.ts`, `native_canonical` in `sdk/python/src/soundpost/routing.py`, which agree), not RFC 8785.

- **Hash.** SHA-256 over the canonical bytes of the normalized batch object (its members are `id`, `policy_revision`, `producer`, `project`, `records`, `route_slot`, `source`, `version`), written as 64 lowercase hex digits in the receipt `hash` and in `original_hash`. A client freezes its body in canonical form, so for a client batch this is SHA-256 of the exact body bytes sent. Normalization (unknown optional extensions disappear, typed decimal-string and ID fields are validated) is a typed step that precedes the byte rule; the byte rule is generic and has no schema.
- **Parsing is strict.** The input is one JSON value in valid UTF-8, optionally surrounded by space, tab, CR or LF (a byte order mark is not whitespace). Duplicate object keys (compared after unescaping, so `"a"` and `"\u0061"` collide), unescaped control characters, unknown escapes, a lone UTF-16 surrogate escape (a high surrogate without a following low one, or a low one on its own), nesting of more than 64 open arrays and objects, and any number that is not an integer or does not fit `[-2^63, 2^64-1]` are `invalid`, and the whole document is refused before any output is produced. A JSON number is never converted to a string and a string is never converted to a number; the replay and policy integer rules belong to their own typed fields.
- **Output.** No whitespace. Object members ordered by the UTF-8 bytes of their unescaped keys (the order of Unicode code points; not UTF-16 code unit order, which RFC 8785 uses and which differs only when a key holds a character above U+FFFF next to one in U+E000 to U+FFFF). Arrays keep their order. `true`, `false` and `null` as written. An integer is its minimal decimal text (`-0` is `0`; there is no `+`, leading zero, fraction or exponent). A string is written between quotes with these and only these escapes: `\"`, `\\`, `\b`, `\f`, `\n`, `\r`, `\t`, the other characters below U+0020 as `\u00xx` with lowercase hex, and U+2028 and U+2029 as `\u2028` and `\u2029` (RFC 8785 writes them raw). Every other character is written as raw UTF-8, including `/`, `<`, `>`, `&`, U+007F and characters above U+FFFF (never as a surrogate pair escape).
- **Browser replay chunks** keep their own chunk-hash rule (`replay-v1.md`): its canonicalizer in `packages/browser` orders keys by UTF-16 code unit, which equals the order above on the closed ASCII replay vocabulary.

Named vectors (the Rust tests `canonical_vectors_from_the_protocol_rules` and `duplicate_keys_are_rejected_before_any_value_is_built` hold the same bytes; the expected bytes are written from the rule, and both SDK canonicalizers were run on them as a consumer cross-check: the Python one reproduces every vector, the core one every vector except `integers`, which it cannot express because 2^64-1 is not a safe JavaScript integer):

| name | input | canonical output |
|---|---|---|
| `key-order` | `{"b":1,"a":2}` | `{"a":2,"b":1}` |
| `nested-order` | `{"z":{"y":[3,{"d":null,"c":true}],"x":false},"a":"s"}` | `{"a":"s","z":{"x":false,"y":[3,{"c":true,"d":null}]}}` |
| `whitespace` | `" \t\r\n{ \"a\" : [ 1 , 2 ] ,\n \"b\" : { } , \"c\": [ ] } \n"` | `{"a":[1,2],"b":{},"c":[]}` |
| `utf8-raw` | `{"k":"é€😀"}` | unchanged |
| `unicode-escapes` | `{"k":"\u00e9\u20ac\ud83d\ude00"}` | `{"k":"é€😀"}` |
| `string-escapes` | `"\/\u0041\u000a\u001f\u007f<>&\b\f\t\r\"\\"` | `"/A\n\u001f` + U+007F raw + `<>&\b\f\t\r\"\\"` |
| `line-separators` | `"\u2028\u2029"` and the same with the raw characters | `"\u2028\u2029"` |
| `key-order-code-point` | `{"\ud800\udc00":1,"\ue000":2}` | the key U+E000 (bytes EE 80 80) first, then U+10000 (F0 90 80 80): `{"` + U+E000 + `":2,"` + U+10000 + `":1}` |
| `integers` | `[0,-0,12,-12,18446744073709551615,-9223372036854775808]` | `[0,0,12,-12,18446744073709551615,-9223372036854775808]` |
| `batch` | a batch with shuffled members, indentation and one metric record (`tests/fixtures/canonical/batch.input.json`) | `tests/fixtures/canonical/batch.expected.json`, SHA-256 `06a9a612bda024b95d0e8c6886486bbd9bdd02872167b49b2ef24742ec1e16c9` |

Refused whole, with no output (`invalid`): `{"a":1,"a":2}`, `{"a":1,"\u0061":2}`, `{"a":{"b":1,"b":2}}`, `"\ud800"`, `"\udc00x"`, `["\ud83d"]`, `1.0`, `1e2`, `01`, `+1`, `18446744073709551616`, `-9223372036854775809`, a string holding a raw control character or the byte 0xFF, and 65 nested arrays (64 are accepted).
