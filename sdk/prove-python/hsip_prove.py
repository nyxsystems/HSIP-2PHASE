"""HSIP client. Standard library only.

    from hsip_prove import Prove
    prove = Prove("https://prove.example.com", api_key)          # an `ingest` key
    proof = prove.record(
        {"application": "48211", "decision": "approve"},          # hashed locally,
        stream="loan-decisions", actor="underwriting-model-v3",   # never sent
        action="loan.decision", subject="application-48211",
    )
    print(proof["proof_id"])

The record's content never leaves your process: only its SHA-256 is sent.

Outage buffering (opt-in, drained every `flush_interval` seconds, default 30,
and by `close()`): pass `queue_path` and a record that cannot reach the
platform (network error, timeout, 429, 5xx) is appended to a local file and sent
by `flush()` later, in order. Without `queue_path`, `record` raises. See
docs/PROVE_OUTAGE.md for what a queued record does and does not prove.

    prove = Prove(url, api_key, queue_path="/var/lib/myapp/hsip-queue.jsonl")
    prove.record(...)   # {"queued": True, ...} while the platform is down
    prove.flush()       # call on a timer; also runs on the next record()

Customer-held keys: if your organization registered its own signing key
(Settings > Key custody), pass its private key and records are signed here,
so the platform never holds it. Needs `pip install cryptography`.

    prove = Prove(url, api_key, signing_key_b64=open("hsip-key.json").read())

Private labels: `subject` and `metadata` values are signed in plain text and
the platform can read them. Pass `label_key` (a secret you keep, at least 16
bytes) and each one is replaced here by a keyed hash, so the platform sees
`k1:<64 hex>` instead of "48211" or "5000". Fields named in `clear_labels` stay
readable (a permission rule on an amount needs that). `actor`, `action` and
metadata keys always stay readable. Whoever holds the key can check a value
with `blind_label`. Lose the key and the labels can no longer be read back;
the proofs themselves still verify. See docs/PROVE_PLATFORM.md.

    prove = Prove(url, api_key, label_key=os.environ["HSIP_LABEL_KEY"], clear_labels=["region"])
"""

import base64
import hashlib
import hmac
import json
import os
import threading
import time
import urllib.error
import urllib.request
import uuid
import warnings
from typing import Any, Dict, Iterable, List, Optional

__all__ = ["Prove", "ProveError", "hash_payload", "blind_label", "jcs", "acta_hash", "aat_hash"]


class ProveError(Exception):
    def __init__(self, status: int, code: str, message: str):
        super().__init__(f"{status} {code}: {message}")
        self.status, self.code, self.message = status, code, message


def hash_payload(record: Any) -> str:
    """SHA-256 hex of a record. Bytes/str are hashed as-is; anything else is
    serialized as canonical JSON (sorted keys, no whitespace) first, so the
    same dict always yields the same hash. Keep the original so you can prove
    it later: hashing it again must reproduce this value exactly."""
    if isinstance(record, bytes):
        data = record
    elif isinstance(record, str):
        data = record.encode()
    else:
        data = json.dumps(record, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode()
    return hashlib.sha256(data).hexdigest()


LABEL_PREFIX = "k1:"


def blind_label(label_key, field: str, value: str) -> str:
    """Keyed hash of one label, as `Prove(label_key=...)` sends it. `field` is
    "subject" or the metadata key. Run it on a value you expect and compare,
    to check or search records without the platform learning the value."""
    key = label_key.encode() if isinstance(label_key, str) else bytes(label_key)
    msg = b"hsip-label/1\x00" + field.encode() + b"\x00" + value.encode()
    return LABEL_PREFIX + hmac.new(key, msg, hashlib.sha256).hexdigest()


def _jcs(value: Any) -> str:
    """RFC 8785 canonical JSON for the string-only envelope."""
    if isinstance(value, dict):
        keys = sorted(value, key=lambda k: k.encode("utf-16-be"))
        return "{" + ",".join(json.dumps(k, ensure_ascii=False) + ":" + _jcs(value[k]) for k in keys) + "}"
    return json.dumps(value, ensure_ascii=False)


def _es_number(x: float) -> str:
    """ECMAScript Number-to-String, which RFC 8785 uses for numbers."""
    if x != x or x in (float("inf"), float("-inf")):
        raise ValueError("JCS has no NaN or Infinity")
    if x == 0:
        return "0"
    from decimal import Decimal
    sign = "-" if x < 0 else ""
    _, digits, exp = Decimal(repr(abs(x))).normalize().as_tuple()
    d = "".join(map(str, digits))
    k, n = len(d), exp + len(d)
    if k <= n <= 21:
        out = d + "0" * (n - k)
    elif 0 < n <= 21:
        out = d[:n] + "." + d[n:]
    elif -6 < n <= 0:
        out = "0." + "0" * (-n) + d
    else:
        e = n - 1
        out = d[0] + ("." + d[1:] if k > 1 else "") + "e" + ("+" if e >= 0 else "-") + str(abs(e))
    return sign + out


def jcs(value: Any) -> str:
    """RFC 8785 canonical JSON for any JSON value (objects, arrays, numbers)."""
    if isinstance(value, dict):
        keys = sorted(value, key=lambda k: k.encode("utf-16-be"))
        return "{" + ",".join(json.dumps(k, ensure_ascii=False) + ":" + jcs(value[k]) for k in keys) + "}"
    if isinstance(value, (list, tuple)):
        return "[" + ",".join(jcs(v) for v in value) + "]"
    if isinstance(value, bool) or value is None:
        return json.dumps(value)
    if isinstance(value, int):
        return _es_number(float(value)) if abs(value) >= 2**53 else str(value)
    if isinstance(value, float):
        return _es_number(value)
    return json.dumps(value, ensure_ascii=False)


def acta_hash(receipt: Dict[str, Any]) -> str:
    """Hex SHA-256 of a whole ACTA receipt (draft-farley-acta-signed-receipts-04),
    the value its successor's `previousReceiptHash` names. Record it in HSIP as
    `payload_hash` to put the receipt into an anchored log; check the file with
    `hsip-proof acta-verify`."""
    return hashlib.sha256(jcs(receipt).encode()).hexdigest()


def aat_hash(record: Dict[str, Any]) -> str:
    """Hex SHA-256 of an Agent Audit Trail record without its `batch` object
    (draft-sharif-agent-audit-trail-12), the value the next `prev_hash` names.
    Record it in HSIP as `payload_hash`; check the file with `hsip-proof aat-verify`."""
    return hashlib.sha256(jcs({k: v for k, v in record.items() if k != "batch"}).encode()).hexdigest()


def event_hash(envelope: Dict[str, Any]) -> str:
    return hashlib.sha256(_jcs(envelope).encode()).hexdigest()


def _load_signing_key(material: str):
    try:
        from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
    except ImportError as e:  # pragma: no cover
        raise ImportError("customer-held keys need `pip install cryptography`") from e
    material = material.strip()
    if material.startswith("{"):  # the JSON written by `hsip-proof keygen`
        material = json.loads(material)["private_key_b64"]
    return Ed25519PrivateKey.from_private_bytes(base64.b64decode(material))


def _is_outage(e: BaseException) -> bool:
    """True when retrying the same request later can succeed: no answer from
    the platform, 429 or 5xx. Other 4xx (bad key, bad input, plan limit) never will."""
    if isinstance(e, ProveError):
        return e.status == 429 or e.status >= 500
    return isinstance(e, (urllib.error.URLError, OSError, TimeoutError))


class Prove:
    def __init__(self, base_url: str, api_key: Optional[str] = None, timeout: float = 15.0,
                 signing_key_b64: Optional[str] = None, queue_path: Optional[str] = None,
                 queue_max: int = 10000, flush_interval: float = 30.0,
                 label_key: Optional[Any] = None, clear_labels: Iterable[str] = ()):
        if label_key is not None and len(label_key) < 16:
            raise ValueError("label_key must be at least 16 bytes")
        self._label_key = label_key
        self._clear = set(clear_labels)
        self._warned = False
        self.base_url = base_url.rstrip("/")
        self.api_key = api_key
        self.timeout = timeout
        self._signer = _load_signing_key(signing_key_b64) if signing_key_b64 else None
        self._queue_path = queue_path
        self._queue_max = queue_max
        self._qlock = threading.RLock()
        self._retry_at = 0.0
        self._backoff = 1.0
        self._count = 0
        self._closed = threading.Event()
        if queue_path:
            self._count = len(self._read_queue())
            if flush_interval > 0:  # so a quiet period still drains the queue
                threading.Thread(target=self._auto_flush, args=(flush_interval,),
                                 name="hsip-flush", daemon=True).start()

    def _auto_flush(self, interval: float) -> None:
        while not self._closed.wait(interval):
            try:
                if self._count and time.monotonic() >= self._retry_at:
                    self.flush()
            except Exception:  # noqa: BLE001
                pass  # the queue stays on disk; the next tick tries again

    def close(self) -> None:
        """Stop the background flush and try once more to send what is queued."""
        self._closed.set()
        if self._queue_path and self._count:
            self.flush()

    # ---- durable outage queue (one process per queue file) ----

    def _read_queue(self) -> List[str]:
        try:
            with open(self._queue_path, encoding="utf-8") as f:
                return [ln for ln in f.read().split("\n") if ln.strip()]
        except FileNotFoundError:
            return []

    def pending(self) -> int:
        """Number of records waiting in the local queue."""
        return self._count

    def _enqueue(self, item: Dict[str, Any]) -> Dict[str, Any]:
        with self._qlock:
            if self._count >= self._queue_max:
                raise ProveError(0, "queue_full", f"local queue holds {self._count} records; the platform is unreachable")
            entry = {"id": uuid.uuid4().hex, "queued_at_ms": int(time.time() * 1000), "item": item}
            with open(self._queue_path, "a", encoding="utf-8") as f:
                f.write(json.dumps(entry, separators=(",", ":")) + "\n")
                f.flush()
                os.fsync(f.fileno())
            self._count += 1
            return {"queued": True, "queue_id": entry["id"], "pending": self._count}

    def _note_outage(self) -> None:
        self._retry_at = time.monotonic() + self._backoff
        self._backoff = min(self._backoff * 2, 60.0)

    def flush(self, max_items: Optional[int] = None) -> Dict[str, int]:
        """Send queued records in order. Stops at the first outage (the rest stay
        queued). A record the platform rejects for good (bad input, revoked key) is
        moved to `<queue_path>.rejected` so it cannot block the ones behind it.
        Returns {"sent", "rejected", "pending"}. Safe to call on a timer."""
        if not self._queue_path:
            return {"sent": 0, "rejected": 0, "pending": 0}
        with self._qlock:
            lines = self._read_queue()
            sent = rejected = 0
            done = 0
            for ln in lines:
                if max_items is not None and sent >= max_items:
                    break
                try:
                    entry = json.loads(ln)
                    item = entry["item"]
                except (ValueError, KeyError, TypeError):
                    self._reject(ln, "unreadable queue line")
                    rejected += 1
                    done += 1
                    continue
                try:
                    self._send(item)
                except Exception as e:  # noqa: BLE001
                    if _is_outage(e):
                        self._note_outage()
                        break
                    self._reject(ln, str(e))
                    rejected += 1
                    done += 1
                    continue
                sent += 1
                done += 1
                self._backoff, self._retry_at = 1.0, 0.0
            if done:
                self._rewrite(lines[done:])
            return {"sent": sent, "rejected": rejected, "pending": self._count}

    def _reject(self, line: str, reason: str) -> None:
        with open(self._queue_path + ".rejected", "a", encoding="utf-8") as f:
            f.write(json.dumps({"reason": reason, "line": line}) + "\n")
            f.flush()
            os.fsync(f.fileno())

    def _rewrite(self, keep: List[str]) -> None:
        tmp = self._queue_path + ".tmp"
        with open(tmp, "w", encoding="utf-8") as f:
            f.write("".join(k + "\n" for k in keep))
            f.flush()
            os.fsync(f.fileno())
        os.replace(tmp, self._queue_path)
        self._count = len(keep)

    def _request(self, method: str, path: str, body: Any = None, auth: bool = True) -> Any:
        headers = {"Content-Type": "application/json", "User-Agent": "hsip-prove-python/0.1"}
        if auth and self.api_key:
            headers["Authorization"] = f"Bearer {self.api_key}"
        data = json.dumps(body).encode() if body is not None else None
        req = urllib.request.Request(self.base_url + path, data=data, method=method, headers=headers)
        try:
            with urllib.request.urlopen(req, timeout=self.timeout) as resp:
                return json.loads(resp.read() or b"null")
        except urllib.error.HTTPError as e:
            try:
                err = json.loads(e.read()).get("error", {})
            except Exception:
                err = {}
            raise ProveError(e.code, err.get("code", "error"), err.get("message", e.reason)) from None

    def record(
        self,
        record: Any = None,
        *,
        actor: str,
        action: str,
        stream: Optional[str] = None,
        subject: str = "",
        metadata: Optional[Dict[str, str]] = None,
        payload_hash: Optional[str] = None,
    ) -> Dict[str, Any]:
        """Record one proof. Pass `record` (hashed here) or a precomputed `payload_hash`."""
        item = self._make(record, actor, action, stream, subject, metadata, payload_hash)
        if not self._queue_path:
            return self._send(item)
        with self._qlock:
            if self._count and time.monotonic() >= self._retry_at:
                self.flush()  # keep order: older queued records go first
            if self._count:
                return self._enqueue(item)
            try:
                return self._send(item)
            except Exception as e:  # noqa: BLE001
                if not _is_outage(e):
                    raise
                self._note_outage()
                return self._enqueue(item)

    def _send(self, item: Dict[str, Any]) -> Dict[str, Any]:
        if self._signer is None:
            return self._request("POST", "/v1/ingest", item)
        # Customer-held key: ask for the envelope, check it, sign it here, commit.
        prep = self._request("POST", "/v1/ingest/prepare", item)
        env = prep["envelope"]
        if event_hash(env) != prep["event_hash"].lower():
            raise ProveError(0, "tampered", "the platform's event_hash does not match its envelope")
        for k in ("actor", "action", "subject", "payload_hash"):
            if env[k] != item[k]:
                raise ProveError(0, "tampered", f"the platform changed `{k}`")
        if env["metadata"] != item["metadata"]:
            raise ProveError(0, "tampered", "the platform changed `metadata`")
        sig = base64.b64encode(self._signer.sign(bytes.fromhex(prep["event_hash"]))).decode()
        body: Dict[str, Any] = {"envelope": env, "signature": sig}
        if stream:
            body["stream"] = stream
        for attempt in range(3):  # another writer may have moved the chain
            try:
                return self._request("POST", "/v1/ingest/commit", body)
            except ProveError as e:
                if e.status != 409 or attempt == 2:
                    raise
                return self._send(item)

    def record_batch(self, items: Iterable[Dict[str, Any]], stream: Optional[str] = None) -> List[Dict[str, Any]]:
        """Record up to 100 items in order. Each item takes the same keyword
        fields as `record` (`record`/`payload_hash`, `actor`, `action`, ...).
        With a customer-held key each item is signed and committed in turn.
        With `queue_path`, a batch that hits an outage is queued item by item."""
        if self._signer is not None:
            out = []
            for i in items:
                try:
                    r = self.record(i.get("record"), actor=i["actor"], action=i["action"], stream=stream,
                                    subject=i.get("subject", ""), metadata=i.get("metadata"),
                                    payload_hash=i.get("payload_hash"))
                    out.append({"ok": True, "proof_id": r["proof_id"], "seq": r["seq"], "event_hash": r["event_hash"]})
                except ProveError as e:
                    out.append({"ok": False, "error": e.message})
                    break
            return out
        payload = [
            {k: v for k, v in self._make(i.get("record"), i["actor"], i["action"], None, i.get("subject", ""), i.get("metadata"), i.get("payload_hash")).items() if k != "stream"}
            for i in items
        ]
        body: Dict[str, Any] = {"items": payload}
        if stream:
            body["stream"] = stream
        if not self._queue_path:
            return self._request("POST", "/v1/ingest/batch", body)["results"]
        with self._qlock:
            if not self._count or time.monotonic() >= self._retry_at:
                self.flush()
            if not self._count:
                try:
                    return self._request("POST", "/v1/ingest/batch", body)["results"]
                except Exception as e:  # noqa: BLE001
                    if not _is_outage(e):
                        raise
                    self._note_outage()
            return [{"ok": True, **self._enqueue({**p, **({"stream": stream} if stream else {})})} for p in payload]

    def _make(self, *args) -> Dict[str, Any]:
        item = Prove._item(*args)
        if self._label_key is None:
            if (item["subject"] or item["metadata"]) and not self._warned:
                self._warned = True
                warnings.warn("HSIP: subject and metadata are sent in plain text; pass label_key to hash them",
                              stacklevel=3)
            return item
        if item["subject"] and "subject" not in self._clear:
            item["subject"] = blind_label(self._label_key, "subject", item["subject"])
        item["metadata"] = {k: v if k in self._clear else blind_label(self._label_key, k, v)
                            for k, v in item["metadata"].items()}
        return item

    @staticmethod
    def _item(record, actor, action, stream, subject, metadata, payload_hash) -> Dict[str, Any]:
        if payload_hash is None:
            if record is None:
                raise ValueError("pass `record` or `payload_hash`")
            payload_hash = hash_payload(record)
        item: Dict[str, Any] = {"actor": actor, "action": action, "subject": subject, "payload_hash": payload_hash, "metadata": metadata or {}}
        if stream:
            item["stream"] = stream
        return item

    def get_proof(self, proof_id: str) -> Dict[str, Any]:
        """Fetch a proof bundle with a `read` key. Returns {"bundle", "verification"}."""
        return self._request("GET", f"/v1/proofs/{proof_id}")

    def verify(self, bundle_or_pack: Dict[str, Any]) -> Dict[str, Any]:
        """Server-side verification. For independent assurance run the open
        `hsip-proof verify` tool offline instead; this endpoint is a pure
        function of the body but you still reach it through the vendor."""
        return self._request("POST", "/v1/verify", bundle_or_pack, auth=False)
