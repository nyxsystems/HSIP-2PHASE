import test from 'node:test'
import assert from 'node:assert/strict'
import http from 'node:http'
import { mkdtempSync, readFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { Prove, ProveError } from './index.mjs'

async function platform() {
  const p = { mode: 'up', seen: [] }
  p.srv = http.createServer((req, res) => {
    let b = ''
    req.on('data', (c) => (b += c))
    req.on('end', () => {
      const body = JSON.parse(b)
      let code = 200
      let out = { proof_id: `p${p.seen.length}` }
      if (p.mode === 'down') [code, out] = [503, { error: { code: 'unavailable', message: 'down' } }]
      else if (p.mode === 'reject' || body.action === 'bad') [code, out] = [400, { error: { code: 'bad', message: 'no' } }]
      else p.seen.push(body)
      res.writeHead(code, { 'content-type': 'application/json' }).end(JSON.stringify(out))
    })
  })
  await new Promise((r) => p.srv.listen(0, '127.0.0.1', r))
  p.url = `http://127.0.0.1:${p.srv.address().port}`
  return p
}
const q = () => join(mkdtempSync(join(tmpdir(), 'hsipq-')), 'q.jsonl')
const rec = (prove, n) => prove.record({ n, salt: 's' }, { actor: 'a', action: 'x', stream: 's' })

test('queue: outage queues, flush sends in order, file drains', async () => {
  const p = await platform()
  const path = q()
  const prove = new Prove(p.url, 'k', { queuePath: path })
  p.mode = 'down'
  assert.equal((await rec(prove, 1)).queued, true)
  assert.equal((await rec(prove, 2)).queued, true) // inside backoff: no network try
  assert.equal(prove.pending(), 2)
  assert.equal(p.seen.length, 0)
  p.mode = 'up'
  assert.deepEqual(await prove.flush(), { sent: 2, rejected: 0, pending: 0 })
  assert.equal(p.seen.length, 2)
  assert.equal(readFileSync(path, 'utf8'), '')
  p.srv.close()
})

test('queue: survives restart and never stores content', async () => {
  const p = await platform()
  const path = q()
  p.mode = 'down'
  await rec(new Prove(p.url, 'k', { queuePath: path }), 7)
  assert.ok(!readFileSync(path, 'utf8').includes('salt'))
  p.mode = 'up'
  const again = new Prove(p.url, 'k', { queuePath: path })
  assert.equal(again.pending(), 1)
  assert.equal((await again.flush()).sent, 1)
  p.srv.close()
})

test('queue: permanent rejection is raised, not queued; queued bad item does not block', async () => {
  const p = await platform()
  const path = q()
  const prove = new Prove(p.url, 'k', { queuePath: path })
  p.mode = 'reject'
  await assert.rejects(rec(prove, 1), ProveError)
  assert.equal(prove.pending(), 0)
  p.mode = 'down'
  await prove.record({ n: 1 }, { actor: 'a', action: 'bad', stream: 's' })
  await rec(prove, 2)
  p.mode = 'up'
  assert.deepEqual(await prove.flush(), { sent: 1, rejected: 1, pending: 0 })
  assert.ok(readFileSync(path + '.rejected', 'utf8').includes('bad'))
  p.srv.close()
})

test('queue: unreachable platform, limit, no queuePath, batch', async () => {
  const prove = new Prove('http://127.0.0.1:9', 'k', { timeoutMs: 1000, queuePath: q(), queueMax: 2 })
  assert.equal((await rec(prove, 1)).queued, true)
  assert.equal((await rec(prove, 2)).queued, true)
  await assert.rejects(rec(prove, 3), (e) => e.code === 'queue_full')
  await assert.rejects(rec(new Prove('http://127.0.0.1:9', 'k', { timeoutMs: 1000 }), 1))
  const p = await platform()
  p.mode = 'down'
  const b = new Prove(p.url, 'k', { queuePath: q() })
  const out = await b.recordBatch([0, 1, 2].map((n) => ({ record: { n }, actor: 'a', action: 'x' })), { stream: 's' })
  assert.ok(out.every((r) => r.queued) && b.pending() === 3)
  p.srv.close()
})

test('queue: relay answers 202 during an outage, otel shutdown drains', async () => {
  const { makeHandler } = await import('./webhook-relay.mjs')
  const { HsipSpanProcessor } = await import('./otel.mjs')
  const p = await platform()
  const prove = new Prove(p.url, 'k', { queuePath: q(), flushIntervalMs: 0 })
  const srv = http.createServer(makeHandler(prove, { token: 't', stream: 's' }))
  await new Promise((r) => srv.listen(0, r))
  p.mode = 'down'
  const r = await fetch(`http://127.0.0.1:${srv.address().port}/record?action=a.b`, { method: 'POST', headers: { authorization: 'Bearer t' }, body: '{"k":1}' })
  assert.equal(r.status, 202)
  assert.equal((await r.json()).queued, true)
  const errs = []
  const sp = new HsipSpanProcessor(prove, { stream: 's', onError: (e) => errs.push(e.message) })
  sp.onEnd({ name: 'n', attributes: { 'hsip.record': true }, spanContext: () => ({ traceId: 'a', spanId: 'b' }) })
  await sp.forceFlush()
  assert.equal(prove.pending(), 2)
  assert.ok(errs[0].includes('queued locally'))
  p.mode = 'up'
  await sp.shutdown()
  assert.equal(prove.pending(), 0)
  assert.equal(p.seen.length, 2)
  srv.close(); p.srv.close()
})

test('labelKey hashes subject and metadata, keeps clearLabels readable', async () => {
  const { blindLabel } = await import('./index.mjs')
  const key = '0123456789abcdef'
  // Same pinned value as sdk/prove-python/test_hsip_labels.py.
  assert.equal(blindLabel(key, 'amount', '5000'), 'k1:819b05f1c3e43933e366a391bd2b80a2cf4bddb051bb1eb001e1eed46b02d9d8')
  assert.throws(() => new Prove('http://x', 'k', { labelKey: 'short' }))
  const p = await platform()
  try {
    const prove = new Prove(p.url, 'k', { labelKey: key, clearLabels: ['region'] })
    await prove.record({ n: 1 }, { actor: 'a', action: 'x', subject: 'app-48211', metadata: { amount: '5000', region: 'eu' } })
    const sent = p.seen[0]
    assert.equal(sent.subject, blindLabel(key, 'subject', 'app-48211'))
    assert.deepEqual(sent.metadata, { amount: blindLabel(key, 'amount', '5000'), region: 'eu' })
    assert.equal(sent.actor, 'a')
  } finally {
    p.srv.close()
  }
})

test('actaHash and aatHash match the pinned Python values', async () => {
  const { actaHash, aatHash } = await import('./index.mjs')
  const receipt = { payload: { type: 't', n: 1.5, s: [0.00001, true, null], b: '\u00e9' }, signature: { alg: 'EdDSA', kid: 'k', sig: '00' } }
  assert.equal(actaHash(receipt), '875723d08a49a361d2f50fddf2ccab6f964516bbf8e33f4011e7c8f48d399290')
  assert.equal(aatHash({ a: 1e21, batch: { x: 1 } }), 'a18fbc0bcef4f91fedea4a6ff70089101462846a93a65795324a14b10cb5c4d9')
})
