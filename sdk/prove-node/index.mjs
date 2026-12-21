// HSIP client for Node 18+. No dependencies.
//
//   import { Prove } from './index.mjs'
//   const prove = new Prove('https://prove.example.com', process.env.HSIP_PROVE_KEY)
//   const { proof_id } = await prove.record({ application: '48211' }, {
//     stream: 'loan-decisions', actor: 'underwriting-model-v3', action: 'loan.decision',
//   })
//
// The record's content never leaves your process: only its SHA-256 is sent.
//
// Outage buffering (opt-in): pass `queuePath` and a record that cannot reach the
// platform (network error, timeout, 429, 5xx) is appended to a local file and sent
// by `flush()` later, in order (also every `flushIntervalMs`, default 30 s, and by `close()`). Without `queuePath`, `record` throws.
// See docs/PROVE_OUTAGE.md for what a queued record does and does not prove.
//
//   const prove = new Prove(url, key, { queuePath: '/var/lib/myapp/hsip-queue.jsonl' })
//   await prove.record(...)   // { queued: true, ... } while the platform is down
//   await prove.flush()       // call on a timer; also runs on the next record()
//
// Private labels: `subject` and `metadata` values are signed in plain text and the
// platform can read them. Pass `labelKey` (a secret you keep, at least 16 bytes) and
// each is replaced here by a keyed hash (`k1:<64 hex>`). Fields in `clearLabels` stay
// readable (a permission rule on an amount needs that); `actor`, `action` and metadata
// keys always do. Check a value with `blindLabel`. See docs/PROVE_PLATFORM.md.
//
//   const prove = new Prove(url, key, { labelKey: process.env.HSIP_LABEL_KEY, clearLabels: ['region'] })

import { createHash, createHmac, createPrivateKey, randomUUID, sign as edSign } from 'node:crypto'
import { appendFileSync, closeSync, fsyncSync, openSync, readFileSync, renameSync, writeFileSync } from 'node:fs'

export class ProveError extends Error {
  constructor(status, code, message) {
    super(`${status} ${code}: ${message}`)
    this.status = status
    this.code = code
  }
}

function canonical(value) {
  if (value === null || typeof value !== 'object') return JSON.stringify(value)
  if (Array.isArray(value)) return `[${value.map(canonical).join(',')}]`
  return `{${Object.keys(value).sort().map((k) => `${JSON.stringify(k)}:${canonical(value[k])}`).join(',')}}`
}

/** SHA-256 hex. Buffers and strings are hashed as-is; objects as key-sorted compact JSON. */
export function hashPayload(record) {
  const data = Buffer.isBuffer(record) || typeof record === 'string' ? record : canonical(record)
  return createHash('sha256').update(data).digest('hex')
}

// Customer-held keys: pass `signingKey` (the private key from `hsip-proof keygen`,
// as the JSON text or the base64 seed) and records are signed here, so the
// platform never holds your key.
const PKCS8_ED25519_PREFIX = Buffer.from('302e020100300506032b657004220420', 'hex')

function loadSigner(material) {
  let m = String(material).trim()
  if (m.startsWith('{')) m = JSON.parse(m).private_key_b64
  return createPrivateKey({ key: Buffer.concat([PKCS8_ED25519_PREFIX, Buffer.from(m, 'base64')]), format: 'der', type: 'pkcs8' })
}

/** Keyed hash of one label, as `new Prove(..., { labelKey })` sends it. `field` is
 *  'subject' or the metadata key. Compare it with a value you expect to check or search. */
export function blindLabel(labelKey, field, value) {
  const mac = createHmac('sha256', Buffer.from(labelKey))
  mac.update(Buffer.concat([Buffer.from('hsip-label/1\0'), Buffer.from(String(field)), Buffer.from([0]), Buffer.from(String(value))]))
  return 'k1:' + mac.digest('hex')
}

/** Hex SHA-256 of a whole ACTA receipt (draft-farley-acta-signed-receipts-04), the value its
 *  successor's `previousReceiptHash` names. Record it in HSIP as `payloadHash`; check the
 *  file with `hsip-proof acta-verify`. */
export function actaHash(receipt) {
  return createHash('sha256').update(canonical(receipt)).digest('hex')
}

/** Hex SHA-256 of an Agent Audit Trail record without `batch` (draft-sharif-agent-audit-trail-12),
 *  the value the next `prev_hash` names. Check the file with `hsip-proof aat-verify`. */
export function aatHash(record) {
  const { batch, ...rest } = record
  return createHash('sha256').update(canonical(rest)).digest('hex')
}

/** RFC 8785 canonical JSON for the string-only envelope, then SHA-256 hex. */
export function eventHash(envelope) {
  return createHash('sha256').update(canonical(envelope)).digest('hex')
}

/** True when retrying later can succeed: no answer, 429 or 5xx. Other 4xx never will. */
function isOutage(e) {
  if (e instanceof ProveError) return e.status === 429 || e.status >= 500
  return e?.name !== 'SyntaxError' // fetch network failure, timeout or abort
}

function appendDurable(path, text) {
  const fd = openSync(path, 'a')
  try {
    appendFileSync(fd, text)
    fsyncSync(fd)
  } finally {
    closeSync(fd)
  }
}

export class Prove {
  #queuePath
  #queueMax
  #lines = []
  #retryAt = 0
  #backoffMs = 1000
  #chain = Promise.resolve()

  #timer
  #labelKey
  #clear
  #warned = false

  constructor(baseUrl, apiKey, { timeoutMs = 15000, signingKey, queuePath, queueMax = 10000, flushIntervalMs = 30000, labelKey, clearLabels = [] } = {}) {
    if (labelKey != null && Buffer.from(labelKey).length < 16) throw new Error('labelKey must be at least 16 bytes')
    this.#labelKey = labelKey ?? null
    this.#clear = new Set(clearLabels)
    this.baseUrl = baseUrl.replace(/\/+$/, '')
    this.apiKey = apiKey
    this.timeoutMs = timeoutMs
    this.signer = signingKey ? loadSigner(signingKey) : null
    this.#queuePath = queuePath
    this.#queueMax = queueMax
    if (queuePath) {
      this.#lines = this.#readQueue()
      if (flushIntervalMs > 0) {
        // so a quiet period still drains the queue; unref so it never keeps the process alive
        this.#timer = setInterval(() => {
          if (this.#lines.length && Date.now() >= this.#retryAt) this.flush().catch(() => {})
        }, flushIntervalMs)
        this.#timer.unref()
      }
    }
  }

  /** Stop the background flush and try once more to send what is queued. */
  async close() {
    clearInterval(this.#timer)
    if (this.#queuePath && this.#lines.length) await this.flush()
  }

  // ---- durable outage queue (one process per queue file) ----

  #readQueue() {
    try {
      return readFileSync(this.#queuePath, 'utf8').split('\n').filter((l) => l.trim())
    } catch (e) {
      if (e.code === 'ENOENT') return []
      throw e
    }
  }

  /** Number of records waiting in the local queue. */
  pending() {
    return this.#lines.length
  }

  #enqueue(item) {
    if (this.#lines.length >= this.#queueMax) throw new ProveError(0, 'queue_full', `local queue holds ${this.#lines.length} records; the platform is unreachable`)
    const entry = { id: randomUUID(), queued_at_ms: Date.now(), item }
    const line = JSON.stringify(entry)
    appendDurable(this.#queuePath, line + '\n')
    this.#lines.push(line)
    return { queued: true, queue_id: entry.id, pending: this.#lines.length }
  }

  #noteOutage() {
    this.#retryAt = Date.now() + this.#backoffMs
    this.#backoffMs = Math.min(this.#backoffMs * 2, 60000)
  }

  #serial(fn) {
    const run = this.#chain.then(fn, fn)
    this.#chain = run.catch(() => {})
    return run
  }

  /**
   * Send queued records in order. Stops at the first outage (the rest stay queued).
   * A record the platform rejects for good is moved to `<queuePath>.rejected` so it
   * cannot block the ones behind it. Returns { sent, rejected, pending }.
   */
  flush({ maxItems } = {}) {
    if (!this.#queuePath) return Promise.resolve({ sent: 0, rejected: 0, pending: 0 })
    return this.#serial(() => this.#flush(maxItems))
  }

  async #flush(maxItems) {
    let sent = 0
    let rejected = 0
    let done = 0
    for (const line of this.#lines) {
      if (maxItems !== undefined && sent >= maxItems) break
      let item
      try {
        item = JSON.parse(line).item
        if (!item) throw new Error('no item')
      } catch {
        appendDurable(this.#queuePath + '.rejected', JSON.stringify({ reason: 'unreadable queue line', line }) + '\n')
        rejected++
        done++
        continue
      }
      try {
        await this.#send(item)
      } catch (e) {
        if (isOutage(e)) {
          this.#noteOutage()
          break
        }
        appendDurable(this.#queuePath + '.rejected', JSON.stringify({ reason: e.message, line }) + '\n')
        rejected++
        done++
        continue
      }
      sent++
      done++
      this.#backoffMs = 1000
      this.#retryAt = 0
    }
    if (done) {
      this.#lines = this.#lines.slice(done)
      const tmp = this.#queuePath + '.tmp'
      writeFileSync(tmp, this.#lines.map((l) => l + '\n').join(''))
      const fd = openSync(tmp, 'r+')
      fsyncSync(fd)
      closeSync(fd)
      renameSync(tmp, this.#queuePath)
    }
    return { sent, rejected, pending: this.#lines.length }
  }

  async #request(method, path, body, auth = true) {
    const headers = { 'Content-Type': 'application/json' }
    if (auth && this.apiKey) headers.Authorization = `Bearer ${this.apiKey}`
    const res = await fetch(this.baseUrl + path, {
      method,
      headers,
      body: body === undefined ? undefined : JSON.stringify(body),
      signal: AbortSignal.timeout(this.timeoutMs),
    })
    const data = await res.json().catch(() => null)
    if (!res.ok) throw new ProveError(res.status, data?.error?.code ?? 'error', data?.error?.message ?? res.statusText)
    return data
  }

  #item(record, { actor, action, subject = '', metadata = {}, payloadHash, stream }) {
    const payload_hash = payloadHash ?? hashPayload(record)
    metadata = metadata ?? {}
    if (this.#labelKey === null) {
      if ((subject || Object.keys(metadata).length) && !this.#warned) {
        this.#warned = true
        process.emitWarning('HSIP: subject and metadata are sent in plain text; pass labelKey to hash them')
      }
    } else {
      if (subject && !this.#clear.has('subject')) subject = blindLabel(this.#labelKey, 'subject', subject)
      metadata = Object.fromEntries(Object.entries(metadata).map(([k, v]) => [k, this.#clear.has(k) ? v : blindLabel(this.#labelKey, k, v)]))
    }
    return { ...(stream ? { stream } : {}), actor, action, subject, payload_hash, metadata }
  }

  /** Record one proof. With `queuePath`, an outage queues it and resolves `{ queued: true }`. */
  async record(record, opts) {
    const item = this.#item(record, opts)
    if (!this.#queuePath) return this.#send(item)
    return this.#serial(async () => {
      if (this.#lines.length && Date.now() >= this.#retryAt) await this.#flush() // older queued records go first
      if (this.#lines.length) return this.#enqueue(item)
      try {
        return await this.#send(item)
      } catch (e) {
        if (!isOutage(e)) throw e
        this.#noteOutage()
        return this.#enqueue(item)
      }
    })
  }

  async #send(item) {
    const opts = { stream: item.stream }
    if (!this.signer) return this.#request('POST', '/v1/ingest', item)
    for (let attempt = 0; ; attempt++) {
      const prep = await this.#request('POST', '/v1/ingest/prepare', item)
      const env = prep.envelope
      if (eventHash(env) !== String(prep.event_hash).toLowerCase()) throw new ProveError(0, 'tampered', "the platform's event_hash does not match its envelope")
      for (const k of ['actor', 'action', 'subject', 'payload_hash']) {
        if (env[k] !== item[k]) throw new ProveError(0, 'tampered', `the platform changed \`${k}\``)
      }
      if (canonical(env.metadata) !== canonical(item.metadata)) throw new ProveError(0, 'tampered', 'the platform changed `metadata`')
      const signature = edSign(null, Buffer.from(prep.event_hash, 'hex'), this.signer).toString('base64')
      try {
        return await this.#request('POST', '/v1/ingest/commit', { ...(opts.stream ? { stream: opts.stream } : {}), envelope: env, signature })
      } catch (e) {
        if (e.status !== 409 || attempt >= 2) throw e // another writer moved the chain: prepare again
      }
    }
  }

  /** Record up to 100 items in order: [{ record, actor, action, ... }]. With `queuePath`, a batch that hits an outage is queued item by item. */
  async recordBatch(items, { stream } = {}) {
    if (this.signer) {
      const results = []
      for (const i of items) {
        try {
          const r = await this.record(i.record, { ...i, stream })
          results.push({ ok: true, proof_id: r.proof_id, seq: r.seq, event_hash: r.event_hash })
        } catch (e) {
          results.push({ ok: false, error: e.message })
          break
        }
      }
      return results
    }
    const payload = items.map((i) => this.#item(i.record, { ...i, stream: undefined }))
    const post = () => this.#request('POST', '/v1/ingest/batch', { ...(stream ? { stream } : {}), items: payload })
    if (!this.#queuePath) return (await post()).results
    return this.#serial(async () => {
      if (!this.#lines.length || Date.now() >= this.#retryAt) await this.#flush()
      if (!this.#lines.length) {
        try {
          return (await post()).results
        } catch (e) {
          if (!isOutage(e)) throw e
          this.#noteOutage()
        }
      }
      return payload.map((p) => ({ ok: true, ...this.#enqueue(stream ? { ...p, stream } : p) }))
    })
  }

  /** Fetch a bundle with a `read` key. */
  getProof(proofId) {
    return this.#request('GET', `/v1/proofs/${proofId}`)
  }

  /** Server-side verification. For independent assurance run `hsip-proof verify` offline. */
  verify(bundleOrPack) {
    return this.#request('POST', '/v1/verify', bundleOrPack, false)
  }
}
