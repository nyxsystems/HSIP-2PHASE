//! `hsip-proof verify <file.json>`: verify a proof bundle or evidence pack
//! offline, with no account, no network and no HSIP server.
//!
//! Customer-held keys:
//!   `hsip-proof keygen > my-key.json`            create your signing key (keep it private)
//!   `hsip-proof register-proof <org-id> my-key.json`   prove you hold it, for the console
//!
//! Permissions:
//!   `hsip-proof mandate-sign my-key.json mandate-body.json > mandate.json`
//!   `hsip-proof mandate-check mandate.json proofs-or-pack.json`   which records fall outside it
//!
//! Checkpoints you kept (signed stream heads the platform gave you earlier):
//!   `hsip-proof checkpoint-check pack.json checkpoints.json [--key <platform-key>]`   does this history match them
//!
//! Outside witness (a separate party co-signs checkpoints it has checked):
//!   `hsip-proof witness witness-key.json state.json checkpoints.json > cosignatures.json`
//!   `hsip-proof witness-check checkpoints.json cosignatures.json --witness <key> [--witness <key>] [--min N]`
//!
//! Other formats (IETF drafts; prints each record's hash to record in HSIP):
//!   `hsip-proof acta-verify receipts.json [--key <ed25519-key>] [--jwks keys.json]`
//!   `hsip-proof aat-verify records.jsonl [--key <ed25519-key>]`

use hsip_proof::{verify_bundle, verify_pack, Check, EvidencePack, ProofBundle};
use std::process::ExitCode;

fn print_checks(checks: &[Check]) {
    for c in checks {
        let mark = match c.ok {
            Some(true) => "PASS",
            Some(false) => "FAIL",
            None => "N/A ",
        };
        println!("  [{mark}] {:<24} {}", c.name, c.detail);
    }
}

fn read_json(path: &str) -> Result<serde_json::Value, String> {
    let raw = std::fs::read_to_string(path).map_err(|e| format!("cannot read {path}: {e}"))?;
    serde_json::from_str(&raw).map_err(|e| format!("{path} is not valid JSON: {e}"))
}

fn mandate_sign(key_path: &str, body_path: &str) -> ExitCode {
    let run = || -> Result<String, String> {
        let k = read_json(key_path)?;
        let key = k
            .get("private_key_b64")
            .and_then(|s| s.as_str())
            .and_then(hsip_proof::signing_key_from_b64)
            .ok_or("key file must be the JSON printed by `hsip-proof keygen`")?;
        let mut body: hsip_proof::MandateBody = serde_json::from_value(read_json(body_path)?)
            .map_err(|e| format!("bad mandate body: {e}"))?;
        body.format = hsip_proof::MANDATE_FORMAT.into();
        body.grantor_key = hsip_proof::verify_key_b64(&key);
        let m = hsip_proof::sign_mandate(body, &key)?;
        serde_json::to_string_pretty(&m).map_err(|e| e.to_string())
    };
    match run() {
        Ok(s) => {
            println!("{s}");
            ExitCode::SUCCESS
        }
        Err(e) => {
            eprintln!("{e}");
            ExitCode::from(2)
        }
    }
}

fn mandate_check(mandate_path: &str, proofs_path: &str) -> ExitCode {
    let run = || -> Result<hsip_proof::MandateReport, String> {
        let m: hsip_proof::Mandate = serde_json::from_value(read_json(mandate_path)?)
            .map_err(|e| format!("not a mandate: {e}"))?;
        let proofs = hsip_proof::proofs_from_value(read_json(proofs_path)?)?;
        Ok(hsip_proof::evaluate_mandate(&m, &proofs))
    };
    let r = match run() {
        Ok(r) => r,
        Err(e) => {
            eprintln!("{e}");
            return ExitCode::from(2);
        }
    };
    if !r.mandate_genuine {
        println!("RESULT: the permission itself is not genuine (bad signature or format)");
        return ExitCode::from(1);
    }
    println!(
        "Checked {} records for this agent ({} for others ignored)",
        r.checked, r.ignored
    );
    for x in &r.violations {
        println!("  [OUTSIDE] seq {} {:<20} {}", x.seq, x.rule, x.detail);
    }
    if r.checked == 0 {
        println!("RESULT: no records for this agent were found, so nothing was checked");
        ExitCode::from(3)
    } else if r.within_permission {
        println!("RESULT: every checked record is inside the permission");
        ExitCode::SUCCESS
    } else {
        println!(
            "RESULT: {} record(s) fall outside the permission",
            r.violations.len()
        );
        ExitCode::from(1)
    }
}

fn checkpoint_check(pack_path: &str, cps_path: &str, key: &str) -> ExitCode {
    let read = |p: &str| std::fs::read_to_string(p).map_err(|e| format!("cannot read {p}: {e}"));
    let report = match read(pack_path)
        .and_then(|pack| read(cps_path).map(|c| (pack, c)))
        .and_then(|(pack, c)| hsip_proof::check_checkpoints_text(&pack, &c, key))
    {
        Ok(r) => r,
        Err(e) => {
            eprintln!("{e}");
            return ExitCode::from(2);
        }
    };
    for r in &report.results {
        println!("  [{:<17}] position {:<6} {}", r.state, r.seq, r.detail);
    }
    for p in &report.problems {
        println!("  [PROBLEM] {p}");
    }
    if !report.consistent {
        println!("RESULT: the history does not match the checkpoints you kept");
        ExitCode::from(1)
    } else if report.checked == 0 {
        println!("RESULT: no problem found, but none of the checkpoints fall inside this pack, so nothing was compared");
        ExitCode::from(3)
    } else {
        println!(
            "RESULT: consistent with {} checkpoint(s) you kept",
            report.checked
        );
        ExitCode::SUCCESS
    }
}

fn now_ms() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| i64::try_from(d.as_millis()).unwrap_or(i64::MAX))
        .unwrap_or(0)
}

/// Co-signs checkpoints in position order, keeping memory in `state_path`.
/// Prints the co-signatures; refusals go to stderr and exit 1.
fn witness(key_path: &str, state_path: &str, cps_path: &str) -> ExitCode {
    let run = || -> Result<(Vec<hsip_proof::Cosignature>, Vec<String>), String> {
        let key = read_json(key_path)?
            .get("private_key_b64")
            .and_then(|s| s.as_str())
            .and_then(hsip_proof::signing_key_from_b64)
            .ok_or("key file must be the JSON printed by `hsip-proof keygen`")?;
        let mut state: hsip_proof::WitnessState = match std::fs::read_to_string(state_path) {
            Ok(raw) => serde_json::from_str(&raw)
                .map_err(|e| format!("{state_path} is not a witness state: {e}"))?,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Default::default(),
            Err(e) => return Err(format!("cannot read {state_path}: {e}")),
        };
        let mut cps = hsip_proof::checkpoints_from_value(read_json(cps_path)?)?;
        cps.sort_by_key(|c| c.body.seq.trim().parse::<i64>().unwrap_or(i64::MAX));
        let (mut out, mut refused) = (Vec::new(), Vec::new());
        let now = now_ms();
        for cp in &cps {
            match hsip_proof::witness_checkpoint(cp, &mut state, &key, now) {
                Ok(c) => out.push(c),
                Err(e) => refused.push(format!(
                    "{}/{} position {}: {e}",
                    cp.body.org_id, cp.body.stream_id, cp.body.seq
                )),
            }
        }
        let text = serde_json::to_string_pretty(&state).map_err(|e| e.to_string())?;
        let tmp = format!("{state_path}.tmp");
        std::fs::write(&tmp, text).map_err(|e| format!("cannot write {tmp}: {e}"))?;
        std::fs::rename(&tmp, state_path).map_err(|e| format!("cannot write {state_path}: {e}"))?;
        Ok((out, refused))
    };
    match run() {
        Ok((out, refused)) => {
            println!(
                "{}",
                serde_json::to_string_pretty(&out).unwrap_or_else(|_| "[]".into())
            );
            for r in &refused {
                eprintln!("REFUSED {r}");
            }
            if refused.is_empty() {
                ExitCode::SUCCESS
            } else {
                ExitCode::from(1)
            }
        }
        Err(e) => {
            eprintln!("{e}");
            ExitCode::from(2)
        }
    }
}

fn witness_check(args: &[String]) -> ExitCode {
    let usage = "usage: hsip-proof witness-check <checkpoints.json> <cosignatures.json> --witness <key-base64> [--witness <key>] [--min N]";
    let (mut trusted, mut min) = (Vec::new(), 1usize);
    let mut i = 4;
    while i < args.len() {
        match (args[i].as_str(), args.get(i + 1)) {
            ("--witness", Some(k)) => trusted.push(k.clone()),
            ("--min", Some(n)) => match n.parse() {
                Ok(n) => min = n,
                Err(_) => {
                    eprintln!("{usage}");
                    return ExitCode::from(2);
                }
            },
            _ => {
                eprintln!("{usage}");
                return ExitCode::from(2);
            }
        }
        i += 2;
    }
    if trusted.is_empty() {
        eprintln!("{usage}\nName at least one witness key you trust, got through a channel other than these files.");
        return ExitCode::from(2);
    }
    let run = || -> Result<hsip_proof::WitnessReport, String> {
        let cps = hsip_proof::checkpoints_from_value(read_json(&args[2])?)?;
        let cosigs = hsip_proof::cosignatures_from_value(read_json(&args[3])?)?;
        Ok(hsip_proof::check_witnessed(&cps, &cosigs, &trusted, min))
    };
    let r = match run() {
        Ok(r) => r,
        Err(e) => {
            eprintln!("{e}");
            return ExitCode::from(2);
        }
    };
    for res in &r.results {
        println!(
            "  [{}] position {:<8} {} trusted witness(es)",
            if res.state == "witnessed" {
                "PASS"
            } else {
                "FAIL"
            },
            res.seq,
            res.witnesses.len()
        );
    }
    for note in &r.ignored {
        println!("  note: {note}");
    }
    if r.ok {
        println!(
            "RESULT: every checkpoint has at least {} trusted witness(es)",
            r.required
        );
        ExitCode::SUCCESS
    } else {
        println!("RESULT: not enough trusted witnesses for every checkpoint");
        ExitCode::from(1)
    }
}

/// `acta-verify` and `aat-verify`: check a file of another format and print
/// the hash of each record, which is what to record in HSIP as `payload_hash`.
fn interop_verify(args: &[String], acta: bool) -> ExitCode {
    use hsip_proof::interop;
    let usage = "usage: hsip-proof acta-verify <receipts.json> [--key <key>] [--jwks <keys.json>]\n       hsip-proof aat-verify <records.jsonl> [--key <key>]\nKeys: Ed25519 public key as 64 hex, base64 or base64url. Give keys you got outside the file.";
    let mut keys: Vec<(String, ed25519_dalek::VerifyingKey)> = Vec::new();
    let mut i = 3;
    while i < args.len() {
        match (args[i].as_str(), args.get(i + 1)) {
            ("--key", Some(k)) => match interop::parse_ed25519_key(k) {
                Some(vk) => keys.push((String::new(), vk)),
                None => {
                    eprintln!("not an Ed25519 public key: {k}");
                    return ExitCode::from(2);
                }
            },
            ("--jwks", Some(path)) if acta => {
                let v = match read_json(path) {
                    Ok(v) => v,
                    Err(e) => {
                        eprintln!("{e}");
                        return ExitCode::from(2);
                    }
                };
                for k in v
                    .get("keys")
                    .and_then(|k| k.as_array())
                    .into_iter()
                    .flatten()
                {
                    let kid = k.get("kid").and_then(|s| s.as_str()).unwrap_or("");
                    let x = k.get("x").and_then(|s| s.as_str()).unwrap_or("");
                    if k.get("crv").and_then(|s| s.as_str()) == Some("Ed25519") && !kid.is_empty() {
                        if let Some(vk) = interop::parse_ed25519_key(x) {
                            keys.push((kid.to_string(), vk));
                        }
                    }
                }
            }
            _ => {
                eprintln!("{usage}");
                return ExitCode::from(2);
            }
        }
        i += 2;
    }
    let text = match std::fs::read_to_string(&args[2]) {
        Ok(t) => t,
        Err(e) => {
            eprintln!("cannot read {}: {e}", args[2]);
            return ExitCode::from(2);
        }
    };
    let report = if acta {
        interop::acta_receipts_from_text(&text).map(|r| interop::verify_acta(&r, &keys))
    } else {
        let vks: Vec<_> = keys.into_iter().map(|(_, k)| k).collect();
        interop::aat_records_from_text(&text).map(|r| interop::verify_aat(&r, &vks))
    };
    let r = match report {
        Ok(r) => r,
        Err(e) => {
            eprintln!("{e}");
            return ExitCode::from(2);
        }
    };
    println!("Read as {}", r.draft);
    for res in &r.results {
        println!(
            "  [{}] #{:<4} hash {}",
            match res.outcome.as_str() {
                "valid" => "PASS",
                "invalid" => "FAIL",
                _ => "????",
            },
            res.index + 1,
            res.record_hash
        );
        for n in &res.notes {
            println!("         {n}");
        }
    }
    for n in &r.notes {
        println!("  note: {n}");
    }
    println!("RESULT: {}", r.outcome);
    match r.outcome.as_str() {
        "valid" => ExitCode::SUCCESS,
        "invalid" => ExitCode::from(1),
        _ => ExitCode::from(3),
    }
}

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().collect();
    if args.len() == 2 && args[1] == "keygen" {
        let k = hsip_proof::generate_signing_key();
        println!(
            "{}",
            serde_json::json!({
                "private_key_b64": hsip_proof::seed_b64(&k),
                "public_key_b64": hsip_proof::verify_key_b64(&k),
                "note": "Keep private_key_b64 secret. Register only public_key_b64 with HSIP."
            })
        );
        return ExitCode::SUCCESS;
    }
    if args.len() == 4 && args[1] == "register-proof" {
        let raw = match std::fs::read_to_string(&args[3]) {
            Ok(s) => s,
            Err(e) => {
                eprintln!("cannot read {}: {e}", args[3]);
                return ExitCode::from(2);
            }
        };
        let seed = serde_json::from_str::<serde_json::Value>(&raw)
            .ok()
            .and_then(|v| {
                v.get("private_key_b64")
                    .and_then(|s| s.as_str().map(String::from))
            });
        let Some(key) = seed.and_then(|s| hsip_proof::signing_key_from_b64(&s)) else {
            eprintln!("key file must be the JSON printed by `hsip-proof keygen`");
            return ExitCode::from(2);
        };
        println!(
            "{}",
            serde_json::json!({
                "verify_key": hsip_proof::verify_key_b64(&key),
                "proof": hsip_proof::sign_registration(&args[2], &key)
            })
        );
        return ExitCode::SUCCESS;
    }
    if args.len() == 4 && args[1] == "mandate-sign" {
        return mandate_sign(&args[2], &args[3]);
    }
    if (args.len() == 4 || args.len() == 6) && args[1] == "checkpoint-check" {
        let key = if args.len() == 6 && args[4] == "--key" {
            args[5].as_str()
        } else {
            ""
        };
        if args.len() == 6 && key.is_empty() {
            eprintln!("usage: hsip-proof checkpoint-check <pack.json> <checkpoints.json> [--key <platform-key-base64>]");
            return ExitCode::from(2);
        }
        return checkpoint_check(&args[2], &args[3], key);
    }
    if args.len() >= 3 && (args[1] == "acta-verify" || args[1] == "aat-verify") {
        return interop_verify(&args, args[1] == "acta-verify");
    }
    if args.len() == 5 && args[1] == "witness" {
        return witness(&args[2], &args[3], &args[4]);
    }
    if args.len() >= 4 && args[1] == "witness-check" {
        return witness_check(&args);
    }
    if args.len() == 4 && args[1] == "mandate-check" {
        return mandate_check(&args[2], &args[3]);
    }
    if args.len() != 3 || args[1] != "verify" {
        eprintln!("usage: hsip-proof verify <bundle-or-pack.json>\n       hsip-proof keygen\n       hsip-proof register-proof <org-id> <key.json>\n       hsip-proof mandate-sign <key.json> <mandate-body.json>\n       hsip-proof mandate-check <mandate.json> <proofs-or-pack.json>\n       hsip-proof checkpoint-check <pack.json> <checkpoints.json> [--key <platform-key-base64>]\n       hsip-proof witness <witness-key.json> <state.json> <checkpoints.json>\n       hsip-proof witness-check <checkpoints.json> <cosignatures.json> --witness <key> [--min N]\n       hsip-proof acta-verify <receipts.json> [--key <key>] [--jwks <keys.json>]\n       hsip-proof aat-verify <records.jsonl> [--key <key>]");
        return ExitCode::from(2);
    }
    let raw = match std::fs::read_to_string(&args[2]) {
        Ok(s) => s,
        Err(e) => {
            eprintln!("cannot read {}: {e}", args[2]);
            return ExitCode::from(2);
        }
    };
    let value: serde_json::Value = match serde_json::from_str(&raw) {
        Ok(v) => v,
        Err(e) => {
            eprintln!("not valid JSON: {e}");
            return ExitCode::from(2);
        }
    };
    let format = value.get("format").and_then(|f| f.as_str()).unwrap_or("");
    let ok = if format == hsip_proof::PACK_FORMAT {
        match serde_json::from_value::<EvidencePack>(value) {
            Ok(p) => {
                let v = verify_pack(&p);
                println!(
                    "Evidence pack: {} proofs, {} anchored",
                    v.proof_count, v.anchored_count
                );
                print_checks(&v.checks);
                let summary: Vec<String> = v
                    .time_summary
                    .iter()
                    .map(|(state, n)| format!("{n} {state}"))
                    .collect();
                println!("  [TIME] {}", summary.join(", "));
                v.valid
            }
            Err(e) => {
                eprintln!("malformed evidence pack: {e}");
                return ExitCode::from(2);
            }
        }
    } else {
        match serde_json::from_value::<ProofBundle>(value) {
            Ok(b) => {
                let v = verify_bundle(&b);
                println!(
                    "Proof {} ({})",
                    b.envelope.proof_id,
                    if v.anchored {
                        "anchored"
                    } else {
                        "not anchored yet"
                    }
                );
                print_checks(&v.checks);
                if let Some(t) = &v.time_evidence {
                    println!("  [TIME] {:<22} {}", t.state, t.detail);
                }
                v.valid
            }
            Err(e) => {
                eprintln!("malformed proof bundle: {e}");
                return ExitCode::from(2);
            }
        }
    };
    println!(
        "{}",
        if ok {
            "RESULT: VALID"
        } else {
            "RESULT: INVALID"
        }
    );
    if ok {
        ExitCode::SUCCESS
    } else {
        ExitCode::from(1)
    }
}
