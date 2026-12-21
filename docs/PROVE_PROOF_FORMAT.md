# HSIP: proof format

This is the wire format behind every proof, share link and evidence pack. It is deliberately small so that a third party can reimplement the verifier in an afternoon. The reference implementation is `crates/hsip-proof` (`hsip-proof verify <file>`); checked-in fixtures are in `docs/examples/prove/`, pinned by `crates/hsip-proof/tests/samples.rs`.

Primitives: SHA-256, Ed25519, RFC 8785 JSON Canonicalization (JCS), RFC 6962 Merkle trees. Nothing else. Verifiers must use strict Ed25519 verification (the reference uses `verify_strict`) and must reject small-order public keys, which can "sign" any message under lenient checks. Genuine signatures are unaffected, so issued proofs stay valid.

## Permission format (`hsip-mandate/1`)

```
{ "format": "hsip-mandate/1", "mandate_id": "...", "grantor_key": "<base64 Ed25519 public key>",
  "agent": "<matches envelope.actor>", "valid_from_ms": 0, "valid_until_ms": 0,
  "rules": { "allowed_actions": [], "max_per_period": {"count": 0, "period_secs": 0},
             "max_amount": {"field": "amount", "limit": 0}, "allowed_values": {"payee": ["..."]} },
  "signature": "<base64>" }
```
`signature` = Ed25519 over `SHA256(JCS(all fields except signature))`. Checking records against it: `hsip_proof::evaluate_mandate`.

## 1. Envelope (the signed statement)

```json
{
  "format": "hsip-proof/1",
  "proof_id": "uuid",
  "org_id": "uuid",
  "stream_id": "uuid",
  "seq": "2",
  "actor": "underwriting-model-v3",
  "action": "loan.decision",
  "subject": "application-1002",
  "payload_hash": "64 hex chars, SHA-256 of the customer's record",
  "metadata": { "region": "eu" },
  "prev_hash": "event_hash of seq-1, empty string for seq 1",
  "timestamp_iso": "2026-10-17T09:59:50.761Z",
  "timestamp_ms": "1792231190761"
}
```

`seq` and `timestamp_ms` are strings so no verifier loses precision on large integers. `metadata` is a flat string map.

## 2. Hashing and signature

```
event_hash = SHA256( JCS(envelope) )            // 32 bytes, hex in bundles
signature  = Ed25519_sign(org_key, event_hash)  // over the 32 raw bytes, base64
```

The organization's public key (`org_verify_key`, base64 of the 32-byte Ed25519 key) travels in the bundle. A verifier recomputes `event_hash` from the envelope, checks it equals the stated one, and checks the signature. Editing any envelope field changes the hash; re-hashing an edited envelope invalidates the signature.

## 3. Hash chain

Each stream is a chain: `envelope.prev_hash` of record *n* equals `event_hash` of record *n-1*, and `seq` increases by exactly one. A deleted record leaves a sequence gap; a reordered or substituted record breaks a link. The server enforces this with unique constraints on `(stream_id, seq)` and `(stream_id, prev_hash)`.

## 4. Batch anchor

Unanchored records from all organizations are batched into an RFC 6962 Merkle tree.

```
leaf_hash(d)    = SHA256(0x00 || d)           // d = the 32 raw bytes of event_hash
node_hash(l, r) = SHA256(0x01 || l || r)
root            = MTH(leaves)                  // RFC 6962 section 2.1
anchor_signature = Ed25519_sign(anchor_key, root)   // over the 32 raw root bytes
```

The bundle's `anchor` block carries `merkle_root`, `merkle_index`, `leaf_count`, the `inclusion_proof` (list of `{hash, position}` where `position` says which side the sibling sits on), `anchor_signature` and `anchor_verify_key`. Verification folds the leaf up the path and compares with the root, then checks the signature.

`ots_status` and `ots_proof` carry an optional OpenTimestamps commitment of `root` (`pending`, `confirmed`, `calendar_unreachable`, `disabled`). `hsip-proof` does not validate it; use the OpenTimestamps client on `ots_proof` for the Bitcoin-backed time guarantee.

## 5. Bundle

```json
{
  "format": "hsip-proof-bundle/1",
  "envelope": { },
  "event_hash": "hex",
  "signature": "base64",
  "sign_algo": "ED25519",
  "org_verify_key": "base64",
  "org_name": "Acme Lending",
  "anchor": null
}
```

`anchor` is `null` until the record has been batched (normally within a minute). Authorship and integrity are verifiable immediately; batch inclusion is reported as "not applicable yet", never as a failure.

## 6. Evidence pack

```json
{
  "format": "hsip-evidence-pack/1",
  "org_name": "", "org_verify_key": "", "stream_name": "", "generated_at_iso": "",
  "manifest": { "org_id": "", "stream_id": "", "from_ms": 0, "to_ms": 0, "event_hashes": ["..."], "issuer_keys": ["base64 keys, only when proofs were signed by more than the pack key"] },
  "manifest_hash": "hex",
  "manifest_signature": "base64",
  "proofs": [ "<bundle>", "..." ]
}
```

```
manifest_hash      = SHA256( JCS(manifest) )
manifest_signature = Ed25519_sign(org_key, manifest_hash)
```

A pack verifies when: the manifest hash matches, the manifest signature verifies, `manifest.event_hashes` equals the included proofs' hashes in order (so removing or adding a record fails), every bundle verifies, all bundles share `org_verify_key` or, when the manifest carries `issuer_keys` (organizations that switched to customer-held keys sign some records themselves), every bundle's key is listed there, and the records form a contiguous chain across the range.

## 7. What a valid result proves, and what it does not

Proves: each record existed in exactly this form, was signed by the holder of `org_verify_key`, and has not been changed, removed or reordered within the chain; and, once anchored, that it was part of a batch whose root the anchor key signed (and, with a confirmed OpenTimestamps proof, that the root existed before a given Bitcoin block).

Does not prove: that the decision was correct; that `org_verify_key` belongs to the organization you think (confirm the fingerprint through a second channel); that the customer recorded everything they should have; or the content behind `payload_hash` (that is why you keep the original and compare hashes).

## 7a. Checkpoints (`hsip-checkpoint/1`)

A hash chain does not stop whoever runs the database from cutting off the newest records, rolling back, or showing two people two histories. A checkpoint makes the platform commit to a stream's head at a moment. A customer who keeps checkpoints outside the platform can later catch a history that disagrees with one.

```
{ "format": "hsip-checkpoint/1", "org_id": "...", "stream_id": "...",
  "seq": "5",                        // position of the head record
  "head_hash": "<event_hash of that record, hex>",
  "timestamp_ms": "...", "timestamp_iso": "...",
  "prev_checkpoint_hash": "",        // checkpoint_hash of the stream's previous checkpoint
  "signer_key": "<base64 Ed25519 public key>",
  "checkpoint_hash": "<hex SHA-256 of JCS(all fields above)>",
  "signature": "<base64 Ed25519 over the 32 raw bytes of checkpoint_hash>" }
```

The platform signs one per stream each time it anchors a batch that added records, with the organization's platform key (also for customer-held-key organizations, whose records are signed by the customer: the checkpoint is the platform's statement about the head). Fetch them with `GET /v1/checkpoints?stream=...&after_seq=N` (read API key) or the console route, and store them somewhere the platform cannot change.

Checking: `hsip-proof checkpoint-check pack.json checkpoints.json [--key <platform key>]`, or the Proof Check page. It reports per checkpoint: `consistent`, `different_history` (the pack has another record at that position), `tail_missing` (the pack claims to reach past the checkpoint's time but stops before its position), `bad_signature`, `wrong_key`, `malformed`, or not compared (`beyond_pack`, `before_pack`, `other_stream`). Across checkpoints it flags two heads for one position and a head that moved backwards in time (rollback).

Limits: it only covers positions you hold a checkpoint for, and a platform that signs nothing leaves nothing to compare. Pin the platform key with `--key` to also check who signed.

## 7b. Outside witnesses (`hsip-cosign/1`)

Checkpoints kept by one customer protect only that customer. A witness is a separate party (an auditor, a partner, another company) that co-signs each checkpoint of a stream after checking it against everything it signed before. It refuses: a lower position than one it signed (rollback), a different head or checkpoint for a position it signed (split history), a checkpoint that does not link through `prev_checkpoint_hash` to the last one it signed (gap or split; feed it the missing checkpoints in order), one dated before the last, and one dated more than 5 minutes ahead of its clock.

```jsonc
{ "format": "hsip-cosign/1", "checkpoint_hash": "<hex>", "org_id": "...", "stream_id": "...",
  "seq": "8", "head_hash": "<hex>", "platform_key": "<base64, the checkpoint's signer>",
  "witness_key": "<base64>", "witnessed_ms": "1766...",
  "cosign_hash": "<hex SHA-256 of JCS(all fields above)>",
  "signature": "<base64 Ed25519 over the 32 raw bytes of cosign_hash>" }
```

Run a witness: `hsip-proof witness witness-key.json state.json checkpoints.json > cosignatures.json` (state is created on first run and must be kept; refusals print `REFUSED` and exit 1). Check: `hsip-proof witness-check checkpoints.json cosignatures.json --witness <key> [--witness <key>] [--min N]`. Only keys the reader names count; a co-signature from an unknown key proves nothing.

Limits: the first checkpoint a witness sees is taken on trust; a witness that colludes with the platform proves nothing; a witness that loses its state starts trusting afresh. The witness sees only hashes and positions. The platform does not run or store witnesses yet: the witness and the customer keep the co-signatures.

## 7c. Other formats: ACTA receipts and Agent Audit Trail records

Two IETF Internet-Drafts (individual submissions, not standards) chain agent records by hash but have no outside log, so whoever holds the file can drop or reorder records without a trace. HSIP checks their files and gives each record one hash; recording that hash as an HSIP `payload_hash` puts the record into HSIP's signed, batched and anchored log without sending its content.

| Draft read | Record hash (what to record in HSIP) | Check |
|---|---|---|
| `draft-farley-acta-signed-receipts-04` | hex SHA-256 of JCS(whole receipt, signature included), the value of the next `previousReceiptHash` without `sha256:` | `hsip-proof acta-verify receipts.json [--key K] [--jwks keys.json]`: envelope and flat shapes, Ed25519 over JCS(payload), `issuer_id` = `kid`, chain links |
| `draft-sharif-agent-audit-trail-12` | hex SHA-256 of JCS(record without `batch`), the value of the next `prev_hash` | `hsip-proof aat-verify records.jsonl [--key K]`: 13 required fields, `prev_hash` chain, timestamps, Ed25519 over SHA-256 of JCS(record without `signature`, `signature_classical`, `batch`), key picked by RFC 7638 thumbprint (`signer_kid`), flags a file that does not end with `session_end` |

SDKs: `acta_hash`, `aat_hash` (Python, with a full RFC 8785 `jcs`), `actaHash`, `aatHash` (Node). Results per record are `valid`, `invalid` or `undecidable`; exit codes 0, 1, 3.

Limits: only Ed25519 is checked; ES256 and ML-DSA-65 signatures are `undecidable`, never valid. Keys come only from the reader (`--key`, `--jwks`), never from the file. Drafts change; files from other versions may disagree with the authors' tools. HSIP does not write these formats: its own records lack fields both drafts require (sessions, trust levels, principals), and filling them in would be invented. These checks are not cross-tested against the drafts' own test suites yet.

## 8. Stability

`hsip-proof/1` is frozen once published: fields are never repurposed. New capabilities arrive as new optional fields or a new format string.
