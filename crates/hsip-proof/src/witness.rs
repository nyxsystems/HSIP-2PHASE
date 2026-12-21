//! Outside witnesses: a separate party co-signs the platform's checkpoints.
//!
//! A checkpoint the customer keeps catches a rollback only for that customer.
//! A witness is someone else (an auditor, a partner, another company) who runs
//! `hsip-proof witness` on every checkpoint of a stream and co-signs it only if
//! it agrees with everything that witness has seen before:
//! - the stream never moves back to a lower position (rollback);
//! - one position never gets two different heads (split history);
//! - each new checkpoint links to the last one the witness signed
//!   (`prev_checkpoint_hash`), so the platform cannot show the witness one
//!   chain of checkpoints and someone else another.
//!
//! A reader who trusts the witness key then knows the platform committed to
//! this head in front of that witness. Everything here is pure: the caller
//! stores the state and the clock.
//!
//! What it does not do: the first checkpoint a witness sees is taken on trust;
//! a witness that colludes with the platform proves nothing; a witness that
//! misses checkpoints must be fed them in order or it refuses the next one.
//! The witness sees only hashes and positions, never record content.

use base64::Engine as _;
use ed25519_dalek::{Signer, SigningKey};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;

use crate::{verify_checkpoint, verify_hash_signature, verify_key_b64, Checkpoint};

pub const COSIGN_FORMAT: &str = "hsip-cosign/1";

/// How far ahead of the witness clock a checkpoint may be dated.
pub const MAX_CLOCK_SKEW_MS: i64 = 5 * 60 * 1000;

/// The signed part of a co-signature. Numbers are strings, as elsewhere.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct CosignBody {
    pub format: String,
    pub checkpoint_hash: String,
    pub org_id: String,
    pub stream_id: String,
    pub seq: String,
    pub head_hash: String,
    /// Key that signed the checkpoint (the platform or the customer).
    pub platform_key: String,
    pub witness_key: String,
    pub witnessed_ms: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct Cosignature {
    #[serde(flatten)]
    pub body: CosignBody,
    /// SHA-256 over the RFC 8785 canonical form of the body, hex.
    pub cosign_hash: String,
    /// Ed25519 over the 32 raw bytes of `cosign_hash`, base64.
    pub signature: String,
}

/// What a witness remembers per stream: the last checkpoint it co-signed.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct Seen {
    pub seq: String,
    pub head_hash: String,
    pub checkpoint_hash: String,
    pub timestamp_ms: String,
}

/// The witness's memory, keyed by `org_id/stream_id/platform_key`. The caller
/// saves it between runs; losing it means trusting the next checkpoint afresh.
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct WitnessState {
    #[serde(default)]
    pub streams: BTreeMap<String, Seen>,
}

fn state_key(cp: &Checkpoint) -> String {
    format!(
        "{}/{}/{}",
        cp.body.org_id, cp.body.stream_id, cp.body.signer_key
    )
}

fn num(s: &str) -> Result<i64, String> {
    s.trim()
        .parse()
        .map_err(|_| format!("`{s}` is not a number"))
}

pub fn cosign_hash(body: &CosignBody) -> Result<[u8; 32], serde_json::Error> {
    Ok(Sha256::digest(serde_jcs::to_vec(body)?).into())
}

/// Checks one checkpoint against what the witness has seen and, if it agrees,
/// co-signs it and moves the state forward. A refusal leaves the state unchanged
/// and says why; a refusal for rollback or split history is evidence to keep.
pub fn witness_checkpoint(
    cp: &Checkpoint,
    state: &mut WitnessState,
    key: &SigningKey,
    now_ms: i64,
) -> Result<Cosignature, String> {
    verify_checkpoint(cp)?;
    let seq = num(&cp.body.seq)?;
    let ts = num(&cp.body.timestamp_ms)?;
    if ts > now_ms + MAX_CLOCK_SKEW_MS {
        return Err("the checkpoint is dated in the future".into());
    }
    let k = state_key(cp);
    if let Some(seen) = state.streams.get(&k) {
        let seen_seq = num(&seen.seq)?;
        if seq < seen_seq {
            return Err(format!(
                "rollback: this checkpoint is at position {seq}, but this witness already signed position {seen_seq}"
            ));
        }
        if seq == seen_seq {
            if !cp.body.head_hash.eq_ignore_ascii_case(&seen.head_hash) {
                return Err(format!(
                    "split history: position {seq} already has a different head signed by this witness"
                ));
            }
            if !cp
                .checkpoint_hash
                .eq_ignore_ascii_case(&seen.checkpoint_hash)
            {
                return Err(format!(
                    "split history: a different checkpoint for position {seq} was already signed"
                ));
            }
        } else if !cp
            .body
            .prev_checkpoint_hash
            .eq_ignore_ascii_case(&seen.checkpoint_hash)
        {
            return Err(
                "gap or split: this checkpoint does not link to the last one this witness signed; feed the missing checkpoints in order"
                    .into(),
            );
        }
        if ts < num(&seen.timestamp_ms)? {
            return Err("the checkpoint is dated before the last one this witness signed".into());
        }
    }
    let body = CosignBody {
        format: COSIGN_FORMAT.into(),
        checkpoint_hash: cp.checkpoint_hash.to_ascii_lowercase(),
        org_id: cp.body.org_id.clone(),
        stream_id: cp.body.stream_id.clone(),
        seq: cp.body.seq.clone(),
        head_hash: cp.body.head_hash.clone(),
        platform_key: cp.body.signer_key.clone(),
        witness_key: verify_key_b64(key),
        witnessed_ms: now_ms.to_string(),
    };
    let h = cosign_hash(&body).map_err(|e| e.to_string())?;
    let signature = crate::B64.encode(key.sign(&h).to_bytes());
    state.streams.insert(
        k,
        Seen {
            seq: cp.body.seq.clone(),
            head_hash: cp.body.head_hash.clone(),
            checkpoint_hash: cp.checkpoint_hash.to_ascii_lowercase(),
            timestamp_ms: cp.body.timestamp_ms.clone(),
        },
    );
    Ok(Cosignature {
        body,
        cosign_hash: hex::encode(h),
        signature,
    })
}

/// Checks a co-signature's own hash and signature, and that it is for `cp`.
pub fn verify_cosignature(cp: &Checkpoint, cs: &Cosignature) -> Result<(), String> {
    if cs.body.format != COSIGN_FORMAT {
        return Err("unknown co-signature format".into());
    }
    let h = cosign_hash(&cs.body).map_err(|e| e.to_string())?;
    if !hex::encode(h).eq_ignore_ascii_case(&cs.cosign_hash) {
        return Err("the co-signature was altered: its hash does not match its contents".into());
    }
    if !verify_hash_signature(&cs.body.witness_key, &cs.cosign_hash, &cs.signature) {
        return Err("the co-signature does not verify under its witness key".into());
    }
    let b = &cs.body;
    if !b.checkpoint_hash.eq_ignore_ascii_case(&cp.checkpoint_hash)
        || b.org_id != cp.body.org_id
        || b.stream_id != cp.body.stream_id
        || b.seq != cp.body.seq
        || !b.head_hash.eq_ignore_ascii_case(&cp.body.head_hash)
        || b.platform_key != cp.body.signer_key
    {
        return Err("the co-signature is for a different checkpoint".into());
    }
    Ok(())
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct WitnessResult {
    pub seq: String,
    pub checkpoint_hash: String,
    /// Trusted witnesses whose valid co-signature covers this checkpoint.
    pub witnesses: Vec<String>,
    /// `witnessed` (enough trusted witnesses), `too_few` or `bad_checkpoint`.
    pub state: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct WitnessReport {
    /// Every checkpoint has at least `required` trusted co-signatures.
    pub ok: bool,
    pub required: usize,
    pub results: Vec<WitnessResult>,
    /// Co-signatures that failed, came from untrusted keys or matched no checkpoint.
    pub ignored: Vec<String>,
}

/// For each checkpoint, counts valid co-signatures from `trusted` witness keys.
/// `trusted` comes from the reader, never from the files: a co-signature from an
/// unknown key proves nothing.
#[must_use]
pub fn check_witnessed(
    cps: &[Checkpoint],
    cosigs: &[Cosignature],
    trusted: &[String],
    required: usize,
) -> WitnessReport {
    let required = required.max(1);
    let mut used = vec![false; cosigs.len()];
    let mut ignored = Vec::new();
    let mut results = Vec::new();
    for cp in cps {
        let mut witnesses: Vec<String> = Vec::new();
        let state = if verify_checkpoint(cp).is_err() {
            "bad_checkpoint"
        } else {
            for (i, cs) in cosigs.iter().enumerate() {
                if !cs
                    .body
                    .checkpoint_hash
                    .eq_ignore_ascii_case(&cp.checkpoint_hash)
                {
                    continue;
                }
                used[i] = true;
                match verify_cosignature(cp, cs) {
                    Err(e) => ignored.push(format!("position {}: {e}", cp.body.seq)),
                    Ok(()) if !trusted.contains(&cs.body.witness_key) => ignored.push(format!(
                        "position {}: witness key {} is not one you trust",
                        cp.body.seq, cs.body.witness_key
                    )),
                    Ok(()) if !witnesses.contains(&cs.body.witness_key) => {
                        witnesses.push(cs.body.witness_key.clone());
                    }
                    Ok(()) => {}
                }
            }
            if witnesses.len() >= required {
                "witnessed"
            } else {
                "too_few"
            }
        };
        results.push(WitnessResult {
            seq: cp.body.seq.clone(),
            checkpoint_hash: cp.checkpoint_hash.clone(),
            witnesses,
            state: state.into(),
        });
    }
    for (i, cs) in cosigs.iter().enumerate() {
        if !used[i] {
            ignored.push(format!(
                "co-signature for position {} matches none of the checkpoints given",
                cs.body.seq
            ));
        }
    }
    WitnessReport {
        ok: !results.is_empty() && results.iter().all(|r| r.state == "witnessed"),
        required,
        results,
        ignored,
    }
}

/// Reads co-signatures from one object or a list.
pub fn cosignatures_from_value(v: serde_json::Value) -> Result<Vec<Cosignature>, String> {
    let list = if v.is_array() {
        v
    } else if let Some(inner) = v.get("cosignatures") {
        inner.clone()
    } else {
        serde_json::Value::Array(vec![v])
    };
    serde_json::from_value(list)
        .map_err(|e| format!("not a co-signature or a list of co-signatures: {e}"))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{sign_checkpoint, CheckpointBody, CHECKPOINT_FORMAT};

    const NOW: i64 = 1_800_000_000_000;

    fn key(n: u8) -> SigningKey {
        SigningKey::from_bytes(&[n; 32])
    }

    fn cp(seq: u64, head: &str, prev: &str, platform: &SigningKey) -> Checkpoint {
        sign_checkpoint(
            CheckpointBody {
                format: CHECKPOINT_FORMAT.into(),
                org_id: "org1".into(),
                stream_id: "s1".into(),
                seq: seq.to_string(),
                head_hash: head.repeat(64),
                timestamp_ms: (NOW + seq as i64).to_string(),
                timestamp_iso: String::new(),
                prev_checkpoint_hash: prev.into(),
                signer_key: verify_key_b64(platform),
            },
            platform,
        )
        .unwrap()
    }

    #[test]
    fn a_linked_chain_is_cosigned_and_checks_out() {
        let (p, w) = (key(1), key(2));
        let mut st = WitnessState::default();
        let c1 = cp(5, "a", "", &p);
        let c2 = cp(9, "b", &c1.checkpoint_hash, &p);
        let s1 = witness_checkpoint(&c1, &mut st, &w, NOW + 100).unwrap();
        let s2 = witness_checkpoint(&c2, &mut st, &w, NOW + 100).unwrap();
        // Signing the same checkpoint again is fine.
        witness_checkpoint(&c2, &mut st, &w, NOW + 100).unwrap();
        let r = check_witnessed(&[c1, c2], &[s1, s2], &[verify_key_b64(&w)], 1);
        assert!(r.ok, "{r:?}");
        assert!(r.ignored.is_empty());
    }

    #[test]
    fn rollback_split_and_unlinked_checkpoints_are_refused() {
        let (p, w) = (key(1), key(2));
        let mut st = WitnessState::default();
        let c1 = cp(5, "a", "", &p);
        let c2 = cp(9, "b", &c1.checkpoint_hash, &p);
        witness_checkpoint(&c1, &mut st, &w, NOW).unwrap();
        witness_checkpoint(&c2, &mut st, &w, NOW).unwrap();
        let before = st.clone();

        let back = cp(7, "c", &c1.checkpoint_hash, &p);
        assert!(witness_checkpoint(&back, &mut st, &w, NOW)
            .unwrap_err()
            .starts_with("rollback"));
        let fork = cp(9, "d", &c1.checkpoint_hash, &p);
        assert!(witness_checkpoint(&fork, &mut st, &w, NOW)
            .unwrap_err()
            .starts_with("split history"));
        // A later checkpoint from another chain, not linked to what was signed.
        let other = cp(12, "e", &fork.checkpoint_hash, &p);
        assert!(witness_checkpoint(&other, &mut st, &w, NOW)
            .unwrap_err()
            .starts_with("gap or split"));
        assert_eq!(st, before, "a refusal must not move the state");
    }

    #[test]
    fn altered_or_future_checkpoints_are_refused() {
        let (p, w) = (key(1), key(2));
        let mut st = WitnessState::default();
        let mut c = cp(5, "a", "", &p);
        c.body.head_hash = "f".repeat(64);
        assert!(witness_checkpoint(&c, &mut st, &w, NOW).is_err());
        let c = cp(5, "a", "", &p);
        assert!(witness_checkpoint(&c, &mut st, &w, NOW - MAX_CLOCK_SKEW_MS - 10).is_err());
    }

    #[test]
    fn untrusted_altered_or_misplaced_cosignatures_do_not_count() {
        let (p, w, stranger) = (key(1), key(2), key(3));
        let c1 = cp(5, "a", "", &p);
        let c2 = cp(9, "b", &c1.checkpoint_hash, &p);
        let mut st = WitnessState::default();
        let good = witness_checkpoint(&c1, &mut st, &w, NOW).unwrap();
        let mut st2 = WitnessState::default();
        let theirs = witness_checkpoint(&c1, &mut st2, &stranger, NOW).unwrap();
        let mut forged = good.clone();
        forged.body.seq = "9".into();
        forged.body.checkpoint_hash = c2.checkpoint_hash.clone();

        let trusted = [verify_key_b64(&w)];
        let r = check_witnessed(
            &[c1.clone(), c2.clone()],
            &[good.clone(), theirs, forged],
            &trusted,
            1,
        );
        assert!(!r.ok);
        assert_eq!(r.results[0].state, "witnessed");
        assert_eq!(r.results[1].state, "too_few");
        assert_eq!(r.ignored.len(), 2, "{:?}", r.ignored);

        // Two witnesses required, one given.
        let r = check_witnessed(&[c1], &[good.clone(), good], &trusted, 2);
        assert_eq!(r.results[0].state, "too_few");
        assert_eq!(r.results[0].witnesses.len(), 1, "one witness counts once");
    }

    #[test]
    fn state_survives_a_round_trip() {
        let (p, w) = (key(1), key(2));
        let mut st = WitnessState::default();
        let c1 = cp(5, "a", "", &p);
        witness_checkpoint(&c1, &mut st, &w, NOW).unwrap();
        let back: WitnessState =
            serde_json::from_str(&serde_json::to_string(&st).unwrap()).unwrap();
        assert_eq!(back, st);
    }
}
