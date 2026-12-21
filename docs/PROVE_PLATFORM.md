# HSIP platform

A multi-tenant service businesses use to **prove what their automated systems decided, and when**. Customers send a SHA-256 fingerprint of each decision (never the content). The platform signs it, chains it to the previous record, batches it into a signed Merkle tree, optionally commits the root to Bitcoin, and hands back a self-contained bundle anyone can verify offline.

| Part | Where | Notes |
|---|---|---|
| Proof format + verifier | `crates/hsip-proof` | Open, pure, no I/O. `hsip-proof verify file.json` |
| Platform server | `crates/hsip-platform` | Axum, SQLite (zero-config) or PostgreSQL |
| Console | `console/` | React + Vite, embedded into the binary for releases |
| SDKs | `sdk/prove-python`, `sdk/prove-node` | Dependency-free single files; opt-in durable outage queue (`docs/PROVE_OUTAGE.md`) |
| Format spec | `docs/PROVE_PROOF_FORMAT.md` | Enough to reimplement the verifier |

The existing HSIP Phase 2 crates (`hsip-core` crypto, session, net, enterprise identity, etc.) are **not modified** by the platform; it depends only on `hsip-proof`.

## Run it

```bash
# Dev: API on :8080, console from console/dist
cd console && npm install && npm run build && cd ..
cargo run -p hsip-platform            # http://127.0.0.1:8080

# Console with hot reload (proxies /v1 to :8080)
cd console && npm run dev             # http://127.0.0.1:5173

# Release binary with the console embedded
cd console && npm ci && npm run build && cd ..
cargo build --release -p hsip-platform --features embed-console

# Docker + PostgreSQL
cp .env.platform.example .env         # set the secrets
docker compose -f docker-compose.platform.yml up -d --build
```

First run creates `./data/platform.db` and `./data/master.key` (mode 0600). **Back up the master key**: it encrypts every organization's signing key, and signing keys are unrecoverable without it.

## Configuration (environment)

| Variable | Default | Purpose |
|---|---|---|
| `HSP_BIND` / `PORT` | `127.0.0.1:8080` (`0.0.0.0:$PORT` if `PORT` set) | Listen address |
| `DATABASE_URL` | SQLite under `HSP_DATA_DIR` | `postgres://...` for production |
| `HSP_DATA_DIR` | `./data` | Master key file, SQLite file |
| `HSP_MASTER_KEY` | generated file | 64 hex chars; prefer this (from a secrets manager) in production |
| `HSP_OPERATOR_KEY` | unset | 24+ chars; enables `/v1/operator/*` and the `/operator` console. Unset = those routes 404 |
| `HSP_PUBLIC_URL` | derived from bind | Used in share and invite links |
| `HSP_SIGNUP` | `true` | `false` = invitation-only |
| `HSP_CLIENT_IP_HEADER` | unset | Header your proxy sets to the real client IP, used for per-IP rate limits. On Fly.io set `fly-client-ip`. Unset means the socket address is used. `X-Forwarded-For` is never trusted. Behind any other proxy, set this to the header it overwrites, or every caller shares the proxy's address. |
| `HSP_OTS` | `false` | Commit batch roots to Bitcoin through OpenTimestamps calendars |
| `HSP_ANCHOR_INTERVAL_SECS` / `HSP_ANCHOR_BATCH` | `60` / `500` | Anchor when the oldest unanchored record is this old, or this many are waiting |
| `HSP_CONSOLE_DIR` | `console/dist` | Console files when not embedded |

## Product model

- **Organization**: a customer. Owns one Ed25519 signing key (encrypted at rest), a plan, members, streams, keys.
- **Stream**: one independent hash chain, normally one system or workflow. A hidden `system` stream per organization records the platform's own audit trail (sign-ins, key and team changes, exports) as signed, chained proofs.
- **Roles**: `owner`, `admin` (manage streams, keys, people), `developer` (create streams, record, read), `auditor` (read-only, can export evidence). Non-members get 404, not 403.
- **API keys**: `hsp_...`, scope `ingest` or `read`, optionally bound to one stream. Stored as SHA-256 only; shown once.
- **Plans**: `free`, `team`, `business`, `enterprise` (`crates/hsip-platform/src/plans.rs`). Limits on proofs/month, streams, seats and evidence-pack size are enforced by the API (HTTP 402). Display prices: Team $79, Business $399 per month, Enterprise by quote (about $24k/year). Online billing and email are built but off until configured: set `HSP_STRIPE_*` (Checkout subscriptions for Team and Business, customer portal, signed webhook at `/v1/stripe/webhook` that is the only thing that changes a plan) and `HSP_EMAIL_*` (Resend-compatible API; used for invites and plan confirmations). Without Stripe config, customers request a plan and the operator applies it (`/operator`); Enterprise is always by quote. Neither has been exercised against live Stripe or a live email provider yet, only against mocks.

## Prospects and enterprise services

- **Every free sign-up is a prospect.** Signing up records a `signup` lead (email, company) and the admin console (`/operator`, shown as "Admin login" on the landing and login pages, needs `HSP_OPERATOR_KEY`) lists every organization with its owner's email, plan, proofs this month and in total, last proof time and member count. Filter to "Free plan only" and download a CSV to plan offers. Usage is the signal: a free org near its limit, or one that exported evidence, is the natural upgrade conversation.
- **Enterprise page** (`/enterprise`: public, no account needed to browse, linked from the landing nav and login page; requests need a signed-in admin or owner; also the landing page's Enterprise section) lists the service catalogue in `plans.rs::SERVICES`, each marked `available`, `on_request` or `roadmap` so nothing planned is sold as shipped. Admins and owners click **Request this** / **Register interest**; it becomes a `service_request` lead in the operator console. Nothing is provisioned automatically.
- Plan requests from the Plan & usage page arrive as `plan_request` leads. The operator applies the plan from the customer table.
- To preview the Enterprise experience on your own account, open `/operator`, enter the operator key, and switch your organization's plan to `enterprise`.

## API summary

Machine API (Bearer `hsp_...`):

```
POST /v1/ingest            {stream?, actor, action, subject?, payload_hash, metadata?}   ingest key
POST /v1/ingest/batch      {stream?, items:[...]}  up to 100, recorded in order            ingest key
POST /v1/ingest/prepare    same body as /v1/ingest; customer-held keys only: returns {envelope, event_hash}, stores nothing   ingest key
POST /v1/ingest/commit     {stream?, envelope, signature}  customer-held keys: verifies your Ed25519 signature, then chains and stores   ingest key
POST /v1/orgs/:org/key-custody  {verify_key, proof}  owner: register your own public key (proof from `hsip-proof register-proof`)   session
GET  /v1/proofs/:id        full bundle + verification                                      read key
GET  /v1/checkpoints       signed stream heads (?stream=&after_seq=&limit=), keep them      read key
```

Public (no auth): `POST /v1/verify` (bundle or evidence pack), `POST /v1/verify/match` (compare original content with a bundle), `GET /v1/public/shares/:token`, `GET /v1/public/orgs/:slug` (published key), `POST /v1/leads`, `GET /v1/meta` (plans and services), `GET /health`.

Console API (Bearer `hss_...` session, under `/v1/orgs/:org/...`): overview, usage, streams (+ integrity check), proofs (list with filters, detail, share), shares, api-keys, members, invites, evidence (create, list, pack, printable report), plan-request, service-request. Accounts: `/v1/auth/{signup,login,logout,me,invite/:token,accept-invite}`, `POST /v1/orgs`.

Operator (Bearer `HSP_OPERATOR_KEY`): `/v1/operator/{overview,leads,orgs/:id/plan,orgs/:id/status}`.

Errors are `{"error":{"code","message"}}`. Internal error text is logged, never returned.

## Security model

- Tokens (sessions, API keys, invites, share links) are 256-bit random and stored only as SHA-256. Passwords use Argon2id.
- Signing keys are ChaCha20-Poly1305 encrypted with an HKDF-derived key from the master key. The master key file is written 0600.
- Login (per email and per IP), sign-up, verification and share-view endpoints are rate limited. Invitations are limited to 20 an hour per organization and 3 a day per recipient (they send email from the platform's address). Stream integrity checks are limited to 6 a minute per organization and check at most 100,000 records per run, reporting `complete: false` beyond that (verify the rest offline from an evidence pack); API keys are limited to 1,200 calls/minute. **Limits are in-memory per node**, so run behind a gateway for multi-node abuse protection.
- Request bodies are capped (2 MB default, 32 MB for `/v1/verify`). Responses carry `nosniff`, frame-deny, no-referrer and a CSP. The printable evidence report is HTML-escaped and carries its own restrictive CSP.
- Record content never reaches the platform. `actor`, `action`, `subject` and `metadata` **are stored in clear** (they power search); do not put secrets there.
- **Private labels (SDK, opt-in).** Pass `label_key` (Python) or `labelKey` (Node), a secret of at least 16 bytes that you keep, and the SDK replaces `subject` and every `metadata` value with `k1:` plus HMAC-SHA256 over `hsip-label/1`, the field name and the value. The platform then stores and signs only those hashes. Fields named in `clear_labels` / `clearLabels` stay readable. Limits: `actor`, `action` and metadata keys always stay readable; search in the console works only on the exact hash (`blind_label` / `blindLabel` computes it); a permission rule on an amount or allowed values only works on a field kept clear; an auditor needs the label key to read the labels back; lose the key and the labels are unreadable, the proofs still verify. Without a key the SDK warns once that labels go in plain text. The proof format is unchanged: a hashed label is just a string.

### Permissions (mandates)

A person or organization signs a permission with their own Ed25519 key: which agent, which actions, a time window, a rate limit, a numeric limit on a metadata field (for example `amount`), and allowed values for other metadata fields. The platform stores it and can report which recorded proofs fall outside it. The check is the pure function `hsip_proof::evaluate_mandate`, so anyone can repeat it offline with the permission and an evidence pack: `hsip-proof mandate-sign`, `hsip-proof mandate-check`, or the Proof Check page.

```
POST /v1/orgs/:org/mandates                 signed mandate JSON (developer or above)
GET  /v1/orgs/:org/mandates                 list
POST /v1/orgs/:org/mandates/:id/revoke      admin; later records show as after_revocation on this platform
GET  /v1/orgs/:org/mandates/:id/report?stream_id=   violations for that agent's records in a stream
```

Permissions can be created without a command line on the Proof Check page (`verifier/`), where the key is generated and kept in the browser.

What this is and is not: it **proves after the fact** what was recorded against what was allowed. It does not stop an agent, it cannot see actions nobody recorded, and the numbers it checks (`amount`, `payee`, ...) are metadata the recording system declares, so a dishonest recorder can understate them. A record can be genuine and still outside the permission. The grantor key is identified by the signer out of band; the platform does not vouch for who that person is. Platform revocation is not a grantor-signed statement; use `valid_until_ms` inside the signed mandate for what an offline checker will see.

### Honest limits

1. **By default the platform holds each organization's signing key** (custodial). A compromised or malicious platform operator could sign new records for such an organization. **Customer-held keys** remove this: an owner registers their own public key (Settings > Key custody), records are then signed on the customer's side via `/v1/ingest/prepare` + `/v1/ingest/commit`, and the platform never sees the private key. Limits that remain: the switch is opt-in and one-way per organization; a lost customer key cannot be recovered by us; the platform key still signs the activity log and evidence-pack manifests (the platform attests completeness, not authorship); the platform still chooses timestamps within a 5 minute window and orders records (the anchor, not the timestamp, is the evidence of time). For organizations that have not switched, what bounds custody risk: customers receive the signed bundle at ingest and can keep it, so any later server-side alteration fails against their copy; and with `HSP_OTS=true` batch roots are committed to Bitcoin, so history cannot be rewritten past the confirmation.
2. **Without `HSP_OTS`, "time" is only as trustworthy as the operator**: the anchor key is the platform's own.
3. **Low-entropy records are guessable from their hash.** If a record is just `"approve"`, anyone can hash candidates. Include a random salt inside the hashed record (the SDKs and samples do) and keep the salt with the original.
4. A proof shows a record existed, unaltered, at a time. It does not show the decision was right, and only covers what the customer chooses to send.
5. No master-key rotation yet. Email is optional (without `HSP_EMAIL_*`, invites are links the inviter shares). Rate limits are per node.

## Operations

- Health: `GET /health` (checks the database). Anchoring runs in-process. Several nodes can share one `DATABASE_URL` safely: batches claim rows atomically and the anchor identity lives in the database.
- Back up: the database **and** `HSP_MASTER_KEY`. Restoring one without the other loses the ability to sign.
- Independent audit of integrity: console "Check integrity" on a stream recomputes the chain from the database; an evidence pack plus `hsip-proof verify` does it off-platform.
- Throughput: records in one stream serialize on that stream's chain (contention returns 409 after retries). Use one stream per independent system and batch calls.

## Tests

```bash
cargo test -p hsip-proof -p hsip-platform                    # 30 tests, SQLite in memory
HSP_TEST_POSTGRES_URL=postgres://postgres:pw@127.0.0.1:5432/postgres \
  cargo test -p hsip-platform --test postgres_compat -- --ignored   # real PostgreSQL
```

## Roadmap (not built)

Payment processor integration; outbound email and webhooks; SSO/SAML and SCIM; master-key rotation; per-key IP allow-lists; data export and account deletion tooling; a hosted verifier widget for embedding on customer sites.
