//! Reading other formats: ACTA signed receipts and Agent Audit Trail records.
//!
//! Both are IETF Internet-Drafts (individual submissions, not standards) that
//! chain records by hash but have no outside log: whoever holds the file can
//! drop or reorder the tail. HSIP checks their files here and gives each record
//! one hash, `record_hash`. Recording that hash as an HSIP `payload_hash` puts
//! the record into HSIP's signed, batched and anchored log without sending its
//! content. Anyone can recompute the hash from the original file.
//!
//! Versions read: draft-farley-acta-signed-receipts-04 and
//! draft-sharif-agent-audit-trail-12. Drafts change; a file from another
//! version may report `undecidable` or `invalid` where the authors' own tools
//! say otherwise. Only Ed25519 signatures are checked; ES256 and ML-DSA-65 are
//! reported `undecidable`, never valid. Keys come only from the reader, never
//! from the file. Everything here is pure: no I/O.

use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
use base64::Engine as _;
use ed25519_dalek::{Signature, VerifyingKey};
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};
use sha2::{Digest, Sha256};

pub const ACTA_DRAFT: &str = "draft-farley-acta-signed-receipts-04";
pub const AAT_DRAFT: &str = "draft-sharif-agent-audit-trail-12";

/// One record's result. `outcome` is `valid`, `invalid` or `undecidable`
/// (a check could not run: unknown algorithm, no key). `notes` explain each.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct RecordResult {
    pub index: usize,
    pub outcome: String,
    /// Hex SHA-256 of the record as defined by its draft; the value to record in HSIP.
    pub record_hash: String,
    pub notes: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct InteropReport {
    pub draft: String,
    /// `invalid` if any record is, else `undecidable` if any is, else `valid`.
    pub outcome: String,
    pub results: Vec<RecordResult>,
    /// Statements about the whole file, such as an unclosed session.
    pub notes: Vec<String>,
}

#[derive(Default)]
struct Verdict {
    invalid: bool,
    undecidable: bool,
    notes: Vec<String>,
}

impl Verdict {
    fn bad(&mut self, n: impl Into<String>) {
        self.invalid = true;
        self.notes.push(n.into());
    }
    fn unsure(&mut self, n: impl Into<String>) {
        self.undecidable = true;
        self.notes.push(n.into());
    }
    fn ok(&mut self, n: impl Into<String>) {
        self.notes.push(n.into());
    }
    fn outcome(&self) -> &'static str {
        if self.invalid {
            "invalid"
        } else if self.undecidable {
            "undecidable"
        } else {
            "valid"
        }
    }
}

fn combine(results: &[RecordResult]) -> String {
    if results.iter().any(|r| r.outcome == "invalid") {
        "invalid"
    } else if results.is_empty() || results.iter().any(|r| r.outcome == "undecidable") {
        "undecidable"
    } else {
        "valid"
    }
    .into()
}

fn jcs(v: &Value) -> Result<Vec<u8>, String> {
    serde_jcs::to_vec(v).map_err(|e| format!("cannot canonicalize: {e}"))
}

fn sha_hex(bytes: &[u8]) -> String {
    hex::encode(Sha256::digest(bytes))
}

fn without(obj: &Map<String, Value>, drop: &[&str]) -> Value {
    let mut m = obj.clone();
    for k in drop {
        m.remove(*k);
    }
    Value::Object(m)
}

/// A public key the reader trusts: 64 hex characters, standard base64 or
/// unpadded base64url (a JWK `x`), 32 bytes. Weak keys are refused.
#[must_use]
pub fn parse_ed25519_key(s: &str) -> Option<VerifyingKey> {
    let s = s.trim();
    let bytes = if s.len() == 64 && s.bytes().all(|c| c.is_ascii_hexdigit()) {
        hex::decode(s).ok()?
    } else {
        URL_SAFE_NO_PAD
            .decode(s.trim_end_matches('='))
            .or_else(|_| STANDARD.decode(s))
            .ok()?
    };
    let b: [u8; 32] = bytes.try_into().ok()?;
    VerifyingKey::from_bytes(&b).ok().filter(|k| !k.is_weak())
}

/// RFC 7638 JWK thumbprint of an Ed25519 key, unpadded base64url (AAT `signer_kid`).
#[must_use]
pub fn jwk_thumbprint(vk: &VerifyingKey) -> String {
    let x = URL_SAFE_NO_PAD.encode(vk.to_bytes());
    let canon = format!(r#"{{"crv":"Ed25519","kty":"OKP","x":"{x}"}}"#);
    URL_SAFE_NO_PAD.encode(Sha256::digest(canon.as_bytes()))
}

fn sig_bytes(s: &str, hex_form: bool) -> Option<Signature> {
    let b = if hex_form {
        hex::decode(s).ok()?
    } else {
        URL_SAFE_NO_PAD.decode(s.trim_end_matches('=')).ok()?
    };
    let b: [u8; 64] = b.try_into().ok()?;
    Some(Signature::from_bytes(&b))
}

// ---------------------------------------------------------------- ACTA

/// `sha256:` + hex SHA-256 of the whole receipt (signature included), as
/// `previousReceiptHash` links to it.
pub fn acta_receipt_hash(receipt: &Value) -> Result<String, String> {
    Ok(format!("sha256:{}", sha_hex(&jcs(receipt)?)))
}

/// Checks ACTA receipts in file order. `keys` are reader-trusted keys, as
/// `(kid, key)`; a key with an empty kid applies to any issuer.
#[must_use]
pub fn verify_acta(receipts: &[Value], keys: &[(String, VerifyingKey)]) -> InteropReport {
    let mut results = Vec::new();
    for (i, r) in receipts.iter().enumerate() {
        let mut v = Verdict::default();
        let record_hash = acta_receipt_hash(r).unwrap_or_default();
        acta_one(r, i.checked_sub(1).map(|p| &receipts[p]), keys, &mut v);
        results.push(RecordResult {
            index: i,
            outcome: v.outcome().into(),
            record_hash: record_hash.trim_start_matches("sha256:").into(),
            notes: v.notes,
        });
    }
    InteropReport {
        draft: ACTA_DRAFT.into(),
        outcome: combine(&results),
        results,
        notes: vec![
            "A receipt chain shows order, not that no receipt is missing: record the hashes in HSIP for that.".into(),
        ],
    }
}

fn acta_one(r: &Value, prev: Option<&Value>, keys: &[(String, VerifyingKey)], v: &mut Verdict) {
    let Some(obj) = r.as_object() else {
        return v.bad("not a JSON object");
    };
    // Shape: envelope {payload, signature:{alg,kid,sig}} or flat with a hex signature.
    let envelope = obj.len() == 2
        && obj.get("payload").is_some_and(Value::is_object)
        && obj.get("signature").is_some_and(Value::is_object);
    let (payload, signing_input, alg, kid, sig) = if envelope {
        let p = obj["payload"].as_object().cloned().unwrap_or_default();
        let s = &obj["signature"];
        let field = |k: &str| s.get(k).and_then(Value::as_str).map(str::to_owned);
        let (Some(alg), Some(kid), Some(sig)) = (field("alg"), field("kid"), field("sig")) else {
            return v.bad("signature needs alg, kid and sig");
        };
        if p.get("issuer_id").and_then(Value::as_str) != Some(kid.as_str()) {
            v.bad("payload.issuer_id differs from signature.kid");
        }
        let input = jcs(&Value::Object(p.clone()));
        (p, input, alg, kid, sig)
    } else {
        let Some(sig) = obj.get("signature").and_then(Value::as_str) else {
            return v.bad("no signature: neither the envelope nor the flat shape");
        };
        let kid = obj
            .get("issuer_id")
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_owned();
        v.ok("flat (legacy) shape: algorithm taken as EdDSA");
        (
            obj.clone(),
            jcs(&without(obj, &["signature"])),
            "EdDSA".into(),
            kid,
            sig.to_owned(),
        )
    };
    for f in ["type", "issued_at", "issuer_id"] {
        if !payload.get(f).is_some_and(Value::is_string) {
            v.bad(format!("required `{f}` is missing"));
        }
    }

    // Signature.
    match alg.as_str() {
        "EdDSA" | "Ed25519" => {
            let key = keys
                .iter()
                .find(|(k, _)| k == &kid)
                .or_else(|| keys.iter().find(|(k, _)| k.is_empty()));
            match (key, signing_input, sig_bytes(&sig, true)) {
                (None, ..) => v.unsure(format!("no trusted key for issuer `{kid}`")),
                (_, Err(e), _) => v.bad(e),
                (_, _, None) => v.bad("signature is not 64 bytes of hex"),
                (Some((_, vk)), Ok(input), Some(s)) => {
                    if vk.verify_strict(&input, &s).is_ok() {
                        v.ok("signature verifies under the key you gave");
                    } else {
                        v.bad("signature does not verify under the key you gave");
                    }
                }
            }
        }
        other => v.unsure(format!("algorithm `{other}` is not checked here")),
    }

    // Chain link.
    match payload.get("previousReceiptHash") {
        None => {
            if prev.is_some() {
                v.ok("not linked to the receipt before it");
            }
        }
        Some(Value::String(link)) => {
            let hexpart = link.strip_prefix("sha256:").unwrap_or(link);
            let well_formed = hexpart.len() == 64
                && hexpart
                    .bytes()
                    .all(|c| c.is_ascii_digit() || (b'a'..=b'f').contains(&c));
            if !well_formed {
                if link.contains(':') && !link.starts_with("sha256:") {
                    v.unsure("previousReceiptHash uses another hash algorithm");
                } else {
                    v.bad("previousReceiptHash is malformed");
                }
            } else if let Some(p) = prev {
                match acta_receipt_hash(p) {
                    Ok(h) if h == format!("sha256:{hexpart}") => {
                        v.ok("links to the receipt before it");
                    }
                    Ok(_) => v.bad("previousReceiptHash does not match the receipt before it"),
                    Err(e) => v.bad(e),
                }
            } else {
                v.ok("links to a receipt not in this file (not checked)");
            }
        }
        Some(_) => v.bad("previousReceiptHash is not a string"),
    }
}

// ---------------------------------------------------------------- AAT

const AAT_REQUIRED: [&str; 13] = [
    "record_id",
    "timestamp",
    "agent_id",
    "principal",
    "agent_version",
    "session_id",
    "action_type",
    "action_detail",
    "outcome",
    "trust_level",
    "parent_record_id",
    "prev_hash",
    "record_phase",
];

/// Hex SHA-256 of JCS(record without `batch`): the AAT record hash.
pub fn aat_record_hash(record: &Value) -> Result<String, String> {
    let obj = record.as_object().ok_or("not a JSON object")?;
    Ok(sha_hex(&jcs(&without(obj, &["batch"]))?))
}

/// Checks AAT records in chain order. `keys` are reader-trusted Ed25519 keys;
/// a record's `signer_kid` picks the one whose JWK thumbprint matches.
#[must_use]
pub fn verify_aat(records: &[Value], keys: &[VerifyingKey]) -> InteropReport {
    let mut results = Vec::new();
    for (i, r) in records.iter().enumerate() {
        let mut v = Verdict::default();
        let record_hash = aat_record_hash(r).unwrap_or_default();
        aat_one(r, i.checked_sub(1).map(|p| &records[p]), keys, &mut v);
        results.push(RecordResult {
            index: i,
            outcome: v.outcome().into(),
            record_hash,
            notes: v.notes,
        });
    }
    let mut notes = Vec::new();
    let last_event = records
        .last()
        .and_then(|r| r.pointer("/action_detail/event"))
        .and_then(Value::as_str);
    if last_event != Some("session_end") {
        notes.push(
            "The file does not end with a session_end record: it may be cut short (inconclusive)."
                .into(),
        );
    }
    InteropReport {
        draft: AAT_DRAFT.into(),
        outcome: combine(&results),
        results,
        notes,
    }
}

fn aat_one(r: &Value, prev: Option<&Value>, keys: &[VerifyingKey], v: &mut Verdict) {
    let Some(obj) = r.as_object() else {
        return v.bad("not a JSON object");
    };
    for f in AAT_REQUIRED {
        if !obj.contains_key(f) {
            v.bad(format!("required `{f}` is missing"));
        }
    }
    // Chain.
    match (obj.get("prev_hash"), prev) {
        (Some(Value::Null), None) => v.ok("genesis record"),
        (Some(Value::Null), Some(_)) => v.bad("prev_hash is null but this is not the first record"),
        (Some(Value::String(h)), Some(p)) => match aat_record_hash(p) {
            Ok(want) if &want == h => v.ok("links to the record before it"),
            Ok(_) => v.bad("prev_hash does not match the record before it"),
            Err(e) => v.bad(e),
        },
        (Some(Value::String(_)), None) => v.ok("links to a record not in this file (not checked)"),
        (Some(_), _) => v.bad("prev_hash is not a string or null"),
        (None, _) => {}
    }
    if let (Some(a), Some(b)) = (
        prev.and_then(|p| p.get("timestamp"))
            .and_then(Value::as_str),
        obj.get("timestamp").and_then(Value::as_str),
    ) {
        if a.ends_with('Z') && b.ends_with('Z') && a.len() == b.len() && b < a {
            v.bad("timestamp goes backwards");
        }
    }
    // Signature.
    let Some(sig) = obj.get("signature").and_then(Value::as_str) else {
        return v.ok("unsigned record");
    };
    let alg = obj
        .get("sig_alg")
        .and_then(Value::as_str)
        .unwrap_or("ES256");
    if alg != "Ed25519" {
        return v.unsure(format!("algorithm `{alg}` is not checked here"));
    }
    let kid = obj.get("signer_kid").and_then(Value::as_str).unwrap_or("");
    let Some(vk) = keys.iter().find(|k| jwk_thumbprint(k) == kid) else {
        return v.unsure(format!("no trusted key with thumbprint `{kid}`"));
    };
    let unsigned = without(obj, &["signature", "signature_classical", "batch"]);
    let digest = match jcs(&unsigned) {
        Ok(b) => Sha256::digest(b),
        Err(e) => return v.bad(e),
    };
    match sig_bytes(sig, false) {
        None => v.bad("signature is not 64 bytes of base64url"),
        Some(s) if vk.verify_strict(&digest, &s).is_ok() => {
            v.ok("signature verifies under the key you gave");
        }
        Some(_) => v.bad("signature does not verify under the key you gave"),
    }
}

/// Reads AAT records from JSONL or a JSON array.
pub fn aat_records_from_text(text: &str) -> Result<Vec<Value>, String> {
    let t = text.trim_start_matches('\u{feff}').trim();
    if t.starts_with('[') {
        return serde_json::from_str(t).map_err(|e| format!("not a JSON array: {e}"));
    }
    t.lines()
        .filter(|l| !l.trim().is_empty())
        .enumerate()
        .map(|(i, l)| serde_json::from_str(l).map_err(|e| format!("line {}: {e}", i + 1)))
        .collect()
}

/// Reads ACTA receipts from one receipt, a JSON array or JSONL.
pub fn acta_receipts_from_text(text: &str) -> Result<Vec<Value>, String> {
    let t = text.trim_start_matches('\u{feff}').trim();
    match serde_json::from_str::<Value>(t) {
        Ok(Value::Array(a)) => Ok(a),
        Ok(v) => Ok(vec![v]),
        Err(_) => aat_records_from_text(t),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use ed25519_dalek::{Signer, SigningKey};
    use serde_json::json;

    fn key(n: u8) -> SigningKey {
        SigningKey::from_bytes(&[n; 32])
    }

    fn acta(sk: &SigningKey, kid: &str, mut payload: Value, prev: Option<&Value>) -> Value {
        if let Some(p) = prev {
            payload["previousReceiptHash"] = json!(acta_receipt_hash(p).unwrap());
        }
        let sig = sk.sign(&jcs(&payload).unwrap());
        json!({"payload": payload, "signature": {"alg": "EdDSA", "kid": kid, "sig": hex::encode(sig.to_bytes())}})
    }

    fn decision(kid: &str, tool: &str) -> Value {
        json!({"type": "protectmcp:decision", "tool_name": tool, "decision": "deny",
               "issued_at": "2026-03-22T14:32:04.102Z", "issuer_id": kid, "hook_latency_ms": 3})
    }

    #[test]
    fn acta_chain_verifies_and_tampering_fails() {
        let sk = key(4);
        let kid = "example:issuer:1";
        let r1 = acta(&sk, kid, decision(kid, "a"), None);
        let r2 = acta(&sk, kid, decision(kid, "b"), Some(&r1));
        let keys = vec![(kid.to_string(), sk.verifying_key())];
        let rep = verify_acta(&[r1.clone(), r2.clone()], &keys);
        assert_eq!(rep.outcome, "valid", "{rep:?}");
        assert_eq!(rep.results[0].record_hash.len(), 64);

        let mut bad = r2.clone();
        bad["payload"]["decision"] = json!("allow");
        assert_eq!(verify_acta(&[r1.clone(), bad], &keys).outcome, "invalid");
        // Dropping the first receipt breaks nothing visible: the link is unchecked.
        assert_eq!(
            verify_acta(std::slice::from_ref(&r2), &keys).outcome,
            "valid"
        );
        // Reordering a linked chain breaks a link.
        let r3 = acta(&sk, kid, decision(kid, "c"), Some(&r2));
        assert_eq!(verify_acta(&[r1, r3, r2], &keys).outcome, "invalid");
    }

    #[test]
    fn acta_without_key_or_with_other_alg_is_undecidable() {
        let sk = key(4);
        let r = acta(&sk, "k", decision("k", "a"), None);
        assert_eq!(
            verify_acta(std::slice::from_ref(&r), &[]).outcome,
            "undecidable"
        );
        let mut es = r.clone();
        es["signature"]["alg"] = json!("ES256");
        assert_eq!(
            verify_acta(&[es], &[(String::new(), sk.verifying_key())]).outcome,
            "undecidable"
        );
        let mut mismatch = r;
        mismatch["payload"]["issuer_id"] = json!("other");
        assert_eq!(
            verify_acta(&[mismatch], &[(String::new(), sk.verifying_key())]).outcome,
            "invalid"
        );
    }

    fn aat(sk: Option<&SigningKey>, i: u32, prev: Option<&Value>, event: &str) -> Value {
        let mut r = json!({
            "record_id": format!("a1000000-0000-4000-8000-00000000000{i}"),
            "timestamp": format!("2026-03-29T14:00:0{i}.000Z"),
            "agent_id": "urn:agent:pay", "agent_version": "1.0.0",
            "principal": {"principal_type": "human", "principal_id": "urn:u:1", "authority_ref": null},
            "session_id": "f47ac10b-58cc-4372-a567-0e02b2c3d479",
            "action_type": "lifecycle", "action_detail": {"event": event},
            "outcome": "success", "trust_level": "L1", "record_phase": "post_execution",
            "parent_record_id": null, "prev_hash": null, "risk_score": 0.25
        });
        if let Some(p) = prev {
            r["prev_hash"] = json!(aat_record_hash(p).unwrap());
        }
        if let Some(sk) = sk {
            r["sig_alg"] = json!("Ed25519");
            r["signer_kid"] = json!(jwk_thumbprint(&sk.verifying_key()));
            let d = Sha256::digest(jcs(&r).unwrap());
            r["signature"] = json!(URL_SAFE_NO_PAD.encode(sk.sign(&d).to_bytes()));
        }
        r
    }

    #[test]
    fn aat_chain_signatures_and_close_record() {
        let sk = key(9);
        let a = aat(Some(&sk), 1, None, "session_start");
        let b = aat(Some(&sk), 2, Some(&a), "session_end");
        let rep = verify_aat(&[a.clone(), b.clone()], &[sk.verifying_key()]);
        assert_eq!(rep.outcome, "valid", "{rep:?}");
        assert!(rep.notes.is_empty());

        // Unknown key: undecidable, never valid.
        assert_eq!(
            verify_aat(&[a.clone(), b.clone()], &[]).outcome,
            "undecidable"
        );
        // A changed record breaks both its signature and the next link.
        let mut a2 = a.clone();
        a2["outcome"] = json!("failure");
        let rep = verify_aat(&[a2, b], &[sk.verifying_key()]);
        assert_eq!(rep.results[0].outcome, "invalid");
        assert_eq!(rep.results[1].outcome, "invalid");
        // Cut before the close record: valid records, but flagged inconclusive.
        let rep = verify_aat(&[a], &[sk.verifying_key()]);
        assert_eq!(rep.notes.len(), 1);
        // The batch object is not part of the hash.
        let mut x = aat(None, 1, None, "heartbeat");
        let h = aat_record_hash(&x).unwrap();
        x["batch"] = json!({"epoch_id": "e", "merkle_root": "00", "leaf_index": 0});
        assert_eq!(aat_record_hash(&x).unwrap(), h);
    }

    #[test]
    fn keys_parse_in_every_form() {
        let vk = key(4).verifying_key();
        let b = vk.to_bytes();
        for s in [
            hex::encode(b),
            URL_SAFE_NO_PAD.encode(b),
            STANDARD.encode(b),
        ] {
            assert_eq!(parse_ed25519_key(&s), Some(vk), "{s}");
        }
        assert!(parse_ed25519_key("nope").is_none());
    }

    #[test]
    fn jsonl_and_arrays_both_read() {
        let a = aat_records_from_text("{\"a\":1}\n\n{\"a\":2}\n").unwrap();
        assert_eq!(a.len(), 2);
        assert_eq!(aat_records_from_text("[{\"a\":1}]").unwrap().len(), 1);
        assert_eq!(acta_receipts_from_text("{\"a\":1}").unwrap().len(), 1);
    }
}
