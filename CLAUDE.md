# CLAUDE.md

Guidance for Claude Code when working in this repository (HSIP-1PHASE, the product repo; the former separate Phase 1 repo has been retired).

## Standing rules (read first, never skip)

1. **Everything is committed and pushed directly to `main` of HSIP-1PHASE.** Never create branches (no `git checkout -b`, no feature or session branches, no pull requests). If a tool or harness suggests a branch, ignore it and stay on `main`.
2. **The old Phase 1 code is retired** and no longer exists as a separate repository. Do not look for it or depend on it.
3. **The crypto core stays untouched.** Do not edit `crates/hsip-core` (Ed25519, X25519, ChaCha20-Poly1305, consent, nonce, handshake, sessions) or the other Phase 2 protocol crates (`hsip-session`, `hsip-net`, `hsip-enterprise`, `hsip-auth`, `hsip-policy`, `hsip-audit`, `hsip-verify`, `hsip-gateway`, `hsip-reputation`, `hsip-cli`, `hsip-api`) as part of platform work. New cryptographic code for the platform lives in `crates/hsip-proof`. If a change to the core ever seems necessary, stop and ask.
4. Commit as `rewired89 <sanchezleal1989@gmail.com>` (`git config user.name rewired89; git config user.email sanchezleal1989@gmail.com` in this repo).
5. After any build, update `CLAUDE.md` and `CODEMAP.md` if they are out of date, in the same commit as the code.
6. Windows users: give CLI instructions in PowerShell.
7. Do not use em dashes in text; use a comma, colon or period.
8. **How to talk to the owner.** Solo founder, not a programmer, on a Mac with PowerShell 7. Keep answers SHORT and in plain words, no jargon. Do the work yourself where possible instead of handing over steps. Never suggest LinkedIn for outreach (the owner says it does not work). Never invent emails, customers, prices or compliance claims. Challenge ideas honestly (pros, cons, risks) and check if something already exists before building it. Reply "Fixed" after a pure fix, and "Claude.md and CODEMAP.md updated." after docs updates. No daily or background jobs on the owner's machines.

## Where we are (update at the end of every session)

**Product state (2026-11-30).** The HSIP proof platform is built and tested on `main`: hash-only ingest, signed chains, Merkle batches, optional OpenTimestamps, evidence packs, permissions (mandates), signed checkpoints (anti-rollback if the customer keeps them), offline Proof Check page, console (including a "Download checkpoints" button on the stream page), Python and Node SDKs with an outage queue, security hardening (access-matrix test, per-IP limits, pinned Actions). Docs: `docs/PROVE_PLATFORM.md`, `PROVE_CLAIMS.md`, `PROVE_PROOF_FORMAT.md`, `PILOT_KIT.md`, `CAPTURE_BOUNDARY_TEMPLATE.md`.

**Business state.** Pre-revenue, no customers, no hosted instance (Fly.io config exists, not deployed, costs money). No independent security audit. Public landing and Proof Check are on GitHub Pages. The owner applied to OpenAI OpenWorks. Pilot offer: 60 days, one system, at least 1,000 real decisions, one evidence pack verified offline, written yes or no; first 1-3 pilots free (recommended, owner has no payment setup).

**Owner's open to-dos (not Claude's):** disable the cloud routine `trig_01HGKmT6cjLguoniZ2dpfzcP` manually; decide pilot terms (free vs $500) and hosting; add contact details for the six approved prospects (Scienaptic AI, Gradient AI, Abridge, Everlaw, Exterro, Magnet Forensics, listed in the owner's `Contact_Data` file, 14 more are on hold).

**Tools the owner has.** The GTM Engineer AI employee lives in `~/ai-employees/gtm-engineer` on the Mac (open with `cd ~/ai-employees/gtm-engineer; claude`); its daily jobs were removed and archived. Use `/ai-employees:hire` to make a separate copy per project.

### LAST TASK (what to do when a new session opens)

Outreach research is done (2026-12-01) and saved in `docs/outreach/`: `evidence.md` (pain evidence, each item tagged verified, secondary or unverified), `kill-test.md` (3 beliefs and what would disprove them), `targets.md` (top 5 by trigger with public contact routes), `drafts.md` (five interview requests plus a 5-question script), `competitors.md` (2026-12-21: Asqav, halo-record, IETF drafts ACTA/SCITT/Agent Audit Trail, Red Hat quickstart, ledgers, governance platforms, and the gaps HSIP could own). Honest finding: no hard deadline and no enforcement case for missing decision logs were found; EU high-risk dates are proposed to move to Dec 2027; free tools such as halo-record already exist. The next job is the **owner's**, not code:
1. Owner reads `targets.md`, sends the drafts that look right (not via LinkedIn), and logs each reply with the exact quote.
2. Claude, after each batch of calls: update `kill-test.md` with the verdict for B1, B2, B3 and rank again. Stop outreach and rethink the buyer if the pass mark in `kill-test.md` is missed.
3. Before sending to Assort Health, read https://trust.assorthealth.com/ (not read yet). Search the Langfuse and OpenTelemetry GitHub repos directly for tamper-evident log requests.
4. Do not build new features until a pilot customer exists.
5. When this task is done, replace this section with the next one.

## Licensing

**Sale goal (2026-12-11, FINAL, do not re-ask).** The owner, Dayana Sanchez, wants to sell HSIP outright for money as a solo founder; she does not care what the buyer does after. She is the sole author and copyright holder; nobody else ever contributed. The LLC is dissolved and every mention of it is removed; never reintroduce a company name. Hosting a demo instance is allowed (needs her go on spend). Platform and Phase 2 crates: proprietary, all rights reserved (`LICENSE`). Open verifier, format and SDKs (`hsip-proof`, `hsip-verify-web`, `verifier/`, `sdk/prove-*`): Apache-2.0, already public, kept. No outside code is accepted. Summary in `LICENSE-NOTICE.md`. The repo is going private. Sale research: `myTEAM/sales-and-marketing-team/projects/hsip-prove/reports/partnerships-sale-plan.md`.

## Strategic direction

HSIP's Phase 2 protocol work (consent, identity, secure messaging) stays as is. The commercial product is now **HSIP: a platform sold to companies that gives them tamper-evident, independently verifiable proof of what their automated systems decided and when.** Customers send SHA-256 fingerprints, the platform signs, chains, batches and anchors them, and anyone can verify the result offline with open code. We sell proof, not a protocol.

The product is branded simply **HSIP** (never "HSIP Prove") in all user-facing text; crate, file and doc names (`hsip-proof`, `PROVE_*.md`) keep their names.

Read `docs/PROVE_PLATFORM.md` (product, config, security model, honest limits) and `docs/PROVE_PROOF_FORMAT.md` (wire format) before changing the platform.

## Repository map

| Path | Role | Touch? |
|---|---|---|
| `crates/hsip-proof` | Open proof format + pure verifier (`hsip-proof verify`). RFC 6962 Merkle, RFC 8785 JCS, Ed25519. No I/O. | Platform work |
| `crates/hsip-proof/src/mandate.rs` | Permissions: signed `hsip-mandate/1` plus the pure `evaluate` check of proofs against it. Platform side: `routes/mandates.rs`, table `mandates`, console page `Permissions.jsx`. | Platform work |
| `site/` | Static public landing page, published with the verifier by `.github/workflows/pages.yml` (landing at `/`, Proof Check at `/check/`, samples at `/samples/`). It uses the console's own design: the workflow copies `console/src/styles.css` to `console.css`, so change the look there, not in `site/`. Keep it honest: no compliance claims, no invented customers or prices, no signup or pricing buttons while the platform is not hosted. Do not redesign it without the owner's approval. | Platform work |
| `crates/hsip-verify-web`, `verifier/` | The open verifier compiled to WebAssembly plus a static, offline "Proof Check" page (no network after load, hostable anywhere). Rebuild steps in `verifier/README.md`; the wasm-bindgen CLI version must match `Cargo.lock`. | Platform work |
| `crates/hsip-platform` | Multi-tenant platform server (Axum + sqlx Any: SQLite/PostgreSQL). Accounts, orgs, streams, API keys, anchoring, evidence, plans, operator API, serves the console. | Platform work |
| `console/` | React + Vite business console and public pages (landing, verify, shared proof, operator). | Platform work |
| `sdk/prove-python`, `sdk/prove-node` | Dependency-free client SDKs for the platform. | Platform work |
| `docs/PROVE_*.md`, `docs/examples/prove/` | Platform docs, audit guide (`PROVE_AUDIT.md`) and pinned format fixtures. | Platform work |
| `Dockerfile.platform`, `docker-compose.platform.yml`, `railway.toml` (Railway, owner already pays for it, preferred for the demo), `fly.toml` (Fly.io, sets `HSP_CLIENT_IP_HEADER=fly-client-ip`, mounts the `/data` volume; not deployed yet), `.env.platform.example`, `.github/workflows/prove.yml` | Deployment and CI for the platform. Every GitHub Action is pinned to a commit SHA (the tag is in a trailing comment); when updating one, look up the new SHA and keep `toolchain: stable` on `dtolnay/rust-toolchain`. | Platform work |
| `crates/hsip-core` and the other Phase 2 crates | Protocol and crypto core. | **Do not modify** |

## Build and test

```powershell
# Platform + verifier
cargo test -p hsip-proof -p hsip-platform
node --test crates/hsip-verify-web/smoke.test.mjs sdk/prove-node/integrations.test.mjs sdk/prove-node/queue.test.mjs   # verifier + Node SDK
cargo clippy -p hsip-proof -p hsip-platform --all-targets -- -D warnings
cargo fmt -p hsip-proof -p hsip-platform

# Real PostgreSQL compatibility (ignored by default)
$env:HSP_TEST_POSTGRES_URL = "postgres://postgres:pw@127.0.0.1:5432/postgres"
cargo test -p hsip-platform --test postgres_compat -- --ignored

# Console
cd console; npm install; npm run build      # dist/ is served by the platform (HSP_CONSOLE_DIR) or embedded
# Run
cargo run -p hsip-platform                  # http://127.0.0.1:8080
# Release with embedded console
cargo build --release -p hsip-platform --features embed-console
```

Scope Cargo commands with `-p`; building the whole workspace pulls in unrelated crates (including `hsip-verify`, which compiles Z3).

## Platform invariants (do not break)

- **Record content never reaches the platform.** `POST /v1/ingest` accepts only `payload_hash` (64-hex SHA-256). Never add a field carrying decision content. `subject` and `metadata` are stored in clear unless the customer uses SDK private labels (`label_key`/`labelKey`, keyed `k1:` hashes, format unchanged); never claim labels are hidden by default. The pinned label vector in `test_hsip_labels.py` and `queue.test.mjs` must match across SDKs.
- **`hsip-proof` is the single source of truth** for envelope hashing, signing, Merkle and verification. The server calls it; it never reimplements those steps. `hsip-proof/1` is frozen: `crates/hsip-proof/tests/samples.rs` pins real fixtures in `docs/examples/prove/`. A failure there is a breaking format change that would invalidate issued proofs.
- **`POST /v1/verify` and `verify/match` stay DB-free and auth-free** (pure functions of the body).
- **Chain integrity** relies on `UNIQUE(stream_id, seq)` and `UNIQUE(stream_id, prev_hash)` plus the retry loop in `engine::record`. Never insert into `proofs` anywhere else.
- **Audit via proofs.** Sensitive actions call `audit::log(...)`, which records into the org's `system` stream. It is best-effort (logged, never fails the user action). Anchoring itself must not write audit proofs (it would anchor forever).
- **Tokens and secrets**: sessions (`hss_`), API keys (`hsp_`), invites (`hsi_`), share links (`hsv_`) are random 256-bit and stored only as SHA-256. Org and anchor signing keys are encrypted with the master key (`crypto::encrypt_secret`). Master key file is written 0600.
- **Tenant isolation**: every org-scoped handler starts with `auth::member(...)` (non-members get 404) and every query filters by `org_id`. API-key handlers use `auth::api_key` and the key's own `org_id`/`stream_id`.
- **Roles**: `owner` > `admin` > `developer` > `auditor` (read-only, may export evidence; may not create share links). Keep the last-owner guards in `routes/team.rs`.
- **Verifier claims stay honest**: `hsip-proof` verifies against the key written in the file, so a pass proves consistency and integrity, not identity or anchor time. Never write "signed by the organization" or "without trusting us" without the caveat to compare the key fingerprint through a second channel and that the Bitcoin timestamp is checked separately. See `docs/PROVE_PROOF_FORMAT.md`.
- **Time evidence is reported, never claimed**: `hsip_proof::time_evidence` names the state of a record's external time evidence (`not_anchored`, `batch_only`, `unavailable`, `pending`, `bitcoin_proof_attached`, `missing_proof`, `unknown`) and the verifier, CLI and Proof Check page show it. A reported Bitcoin timestamp with no proof data is `missing_proof`. Never describe a pending or attached timestamp as proven time. What a proof does and does not cover is in `docs/PROVE_CLAIMS.md`; keep the site and README consistent with it.
- **Checkpoints are the anti-rollback story**: `anchor::run_cycle` writes a signed checkpoint per stream that gained records (best effort, never blocks anchoring). Do not claim rollback or split-history protection unless the customer keeps the checkpoints; say so wherever it is described. The wording lives in `docs/PROVE_CLAIMS.md` and `docs/PROVE_PROOF_FORMAT.md` section 7a. `hsip-checkpoint/1` is a new format string: fields are never repurposed. Outside witnesses (`witness.rs`, `hsip-cosign/1`, CLI `witness`/`witness-check`) co-sign checkpoints and refuse rollback and splits they are shown; never claim more than what a witness was shown, and only reader-named witness keys count. Other formats (`interop.rs`): HSIP reads and checks ACTA receipts and Agent Audit Trail records and anchors their hashes; it does not write those formats (no invented required fields), checks Ed25519 only, and never takes keys from the file. Pinned interop hashes in `test_hsip_interop.py` and `queue.test.mjs` must match.
- **Strict signatures**: `hsip-proof` verifies with `verify_strict` and rejects small-order public keys (`vk_from_b64`, `verify_mandate`). Never switch back to lenient `verify`; `a_weak_public_key_cannot_sign_anything` pins it.
- **Permission rules fail closed on typos**: `Rules`, `RateRule` and `AmountRule` use `deny_unknown_fields`. Do not add `#[serde(flatten)]` to anything that contains them.
- **Auth failures are visible**: failed sign-in, unknown or revoked API key, rejected operator key and a bad Stripe signature each log a `warn` (client IP, never the secret). The login path hashes a dummy password for unknown emails so timing does not reveal registered addresses; keep both when editing auth.
- **Errors**: never return library or database error text to callers (`errors.rs` converts and logs). Plan-limit failures are `402`.
- **SQL portability (SQLite + PostgreSQL via `sqlx::Any`)**: `$1, $2, ...` placeholders only, never `?`; timestamps and counts are `BIGINT`; binary is `BYTEA`; never `SUM()` (Postgres returns NUMERIC, which `Any` cannot decode); never `$n IS NULL OR col = $n` (untyped NULL binds fail on Postgres), build the WHERE with `qb::Where`; `ADD COLUMN` style migrations are not used, the schema is `CREATE TABLE IF NOT EXISTS` in `db.rs`, so a schema change to an existing deployment needs an explicit new migration step in `db::run_migrations`.
- **New table**: add it to `db::SCHEMA`; tests in `tests/` build a fresh database each run.
- **Metric/label hygiene, rate limits**: in-memory per node (`AppState::allow`, bounded at 200,000 keys); do not claim distributed limits.
- **Costly or outward-facing actions are throttled**: invitations (they send email), stream integrity walks and the like call `AppState::allow` before doing work. A new endpoint that sends email, walks many rows or verifies large inputs needs a limit and a test for it.
- **Client IP**: never read `X-Forwarded-For` or any caller-supplied header. `auth::client_ip` returns the value `resolve_client_ip` computed from `HSP_CLIENT_IP_HEADER` (set to `fly-client-ip` on Fly.io) or the socket address. A new per-IP limit must use `auth::client_ip`.
- **Console**: all server calls go through `console/src/api.js`; org-scoped calls through `useOrg()`. `Gate` children must be a single function; modals go outside it. Escape nothing by hand in JSX; the printable report (`report.rs`) escapes manually and must keep its CSP meta tag.

## Adding an API route

1. Handler in `crates/hsip-platform/src/routes/<area>.rs` (auth first: `auth::member` / `auth::api_key` / `auth::operator`).
2. Register in `routes/mod.rs` (`grep` for it afterwards; an unregistered handler compiles and silently 404s), then add it to `tests/access_matrix.rs`: that test fails until every route has a matrix row or an explicit exemption.
3. State-changing org actions call `audit::log`.
4. Integration test in `crates/hsip-platform/tests/integration.rs` (helpers in `tests/common/mod.rs`); if it touches SQL, run the Postgres test too.
5. Update `docs/PROVE_PLATFORM.md` API summary and `CODEMAP.md`.

## Known gaps (do not claim otherwise)

Labels (`subject`, `metadata`) are plain text unless the customer opts into private labels; `actor`, `action` and metadata keys are always readable. Signing keys are custodial by default (the platform holds each org key); customer-held keys exist but are opt-in per org and one-way (see `docs/PROVE_PLATFORM.md`); Stripe billing and outbound email (HTTP API) are implemented but unverified against live accounts and off until configured (`HSP_STRIPE_*`, `HSP_EMAIL_*`), otherwise plan changes are applied by the operator and invites are copy-paste links; no master-key rotation; rate limits are per node; Docker image and `embed-console` release flow are written and the embed build is verified, but the image has not been built in CI. See `docs/PROVE_PLATFORM.md` "Honest limits".

## Scope decisions on old feature ideas (evaluated 2026-11, do not reopen without new evidence)

The owner had two older side ideas next to the original HSIP "Gatekeeper" (consent protocol, `hsip-core`). Verdicts:

- **SDNS (DNS privacy, "invisibility cloak"): rejected.** Crowded and mostly free (DoH, DoT, Oblivious DoH, Apple Private Relay, NextDNS, Quad9, Nym/Tor). Different buyer (privacy, not compliance), needs resolver infrastructure, and would make us the party that sees everyone's queries, which contradicts "we never see your content". Do not build it or add it to the roadmap.
- **IAT (proof the Gatekeeper acted on every packet): not a new feature.** HSIP already is this at decision grain. Per-packet proof is impractical and nobody audits at that grain. The valid form is an integration recipe: log gateway or firewall allow/deny decisions as one hash per decision or flow into an HSIP stream, checked against signed permissions (`mandate.rs`). The Gatekeeper protocol becomes a customer of the proof platform. Never claim "every packet" or completeness: a proof shows a record existed unaltered, not that nothing went unlogged (checkpoints only catch sequence gaps).
- Prior art for tamper-evident logs: Certificate Transparency, Sigstore Rekor, immudb, Guardtime KSI. Do not present the log idea as novel; the differentiators are hash-only ingest, open offline verifier, customer-held keys, mandates and evidence packs.

### Outage resilience (status)

Checked 2026-11-29: the SDKs did not buffer; a failed `record` raised. Done, SDK side only: opt-in durable local queue in `sdk/prove-python` and `sdk/prove-node` (`docs/PROVE_OUTAGE.md`, including the honest caveats and the fail-open versus fail-closed choice), and the gateway-decision recipe (`docs/PROVE_GATEWAY_RECIPE.md`, tailer `hsip_gateway_tail.py`). Not done: with customer-held keys, signing and chaining locally while offline (queued records are signed at flush); cross-process queue locking; deduplication of at-least-once retries. The OTel, LangChain, OpenAI Agents and webhook-relay integrations use the queue through the `Prove` the caller builds with `queue_path`: they log queued records, flush on shutdown/close, and the relay answers 202 `{queued:true}` (CLI: `HSIP_QUEUE_PATH`).

Context for sales honesty: the market problem (autonomous AI agents acting, record-keeping duties for high-risk AI such as EU AI Act Art. 12, check current timing) is real but early; no third-party security audit exists yet, which limits sales more than missing features.

## CodeMap protocol

Read `CODEMAP.md` before touching code. Update the entry for anything you change; add entries for anything new; remove entries for anything deleted. Commit `CODEMAP.md` with the code.
