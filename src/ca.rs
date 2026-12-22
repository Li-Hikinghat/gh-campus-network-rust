use std::fs;
use std::path::Path;
use crate::util::*;

pub fn run(args: &[String]) -> i32 {
    let bundle = env_or("BUNDLE", "/etc/ssl/certs/ca-certificates.crt");
    let certs_dir = env_or("CERTS_DIR", "/etc/ssl/certs");
    let pattern = args.first().cloned().unwrap_or_default();
    let apply = args.get(1).map(|s| s == "--apply").unwrap_or(false);
    if pattern.is_empty() { println!("usage: sh distrust-ca.sh <subject-pattern> [--apply]"); return 2; }
    let content = match fs::read_to_string(&bundle) { Ok(c) => c, Err(_) => { println!("no bundle at {}", bundle); return 1; } };
    println!("bundle : {} ({} certs)", bundle, content.matches("BEGIN CERTIFICATE").count());
    println!("filter : subject matching '{}'", pattern);
    let mut blocks: Vec<String> = Vec::new();
    let mut cur: Vec<String> = Vec::new();
    let mut inb = false;
    let lines: Vec<&str> = content.split('\n').collect();
    for (i, line) in lines.iter().enumerate() {
        if line.contains("-----BEGIN CERTIFICATE-----") { cur.clear(); inb = true; }
        if inb { cur.push(line.to_string()); }
        if line.contains("-----END CERTIFICATE-----") && inb {
            let mut block = cur.join("\n");
            if i + 1 < lines.len() { block.push('\n'); }
            blocks.push(block); inb = false;
        }
    }
    let work = format!("/tmp/distrust-ca.{}", std::process::id());
    let _ = fs::create_dir_all(&work);
    for (i, b) in blocks.iter().enumerate() { let _ = fs::write(format!("{}/{:04}.pem", work, i + 1), b); }
    let lower_pat = pattern.to_lowercase();
    let mut kept = 0; let mut dropped = 0; let mut new_bundle = String::new(); let mut dropped_cns: Vec<String> = Vec::new();
    for b in &blocks {
        let cert_file = format!("{}/cur.pem", work);
        let _ = fs::write(&cert_file, b);
        let (out, ok) = run_stdout("openssl", &["x509", "-in", &cert_file, "-noout", "-subject"]);
        let subj = if ok { out.trim_end_matches(['\r','\n']).to_string() } else { String::new() };
        if subj.to_lowercase().contains(&lower_pat) {
            println!("  DROP  {}", subj);
            dropped += 1;
            if let Some(pos) = find_cn_eq(&subj) {
                let rest = &subj[pos..];
                if let Some(eq) = rest.find('=') {
                    let cn = rest[eq+1..].trim().trim_end_matches(['/', ',']).trim();
                    if !cn.is_empty() { dropped_cns.push(cn.to_string()); }
                }
            }
        } else { new_bundle.push_str(b); kept += 1; }
    }
    println!("kept={} dropped={}", kept, dropped);
    if dropped == 0 { println!("nothing matched, nothing changed"); let _ = fs::remove_dir_all(&work); return 0; }
    if !apply {
        println!();
        println!("dry-run only. re-run with --apply to write:");
        println!("  sh distrust-ca.sh '{}' --apply", pattern);
        let _ = fs::remove_dir_all(&work);
        return 0;
    }
    let ts = now_unix();
    let backup = format!("{}.bak.{}", bundle, ts);
    let mode = fs::metadata(&bundle).map(|m| m.permissions()).ok();
    if let Err(e) = fs::write(&backup, content.as_bytes()) {
        println!("!! backup failed: {}", e);
        let _ = fs::remove_dir_all(&work);
        return 1;
    }
    if let Some(p) = mode.clone() { let _ = fs::set_permissions(&backup, p); }
    println!("backup: {}", backup);
    if let Err(e) = fs::write(&bundle, new_bundle.as_bytes()) {
        println!("!! write bundle failed: {}", e);
        let _ = fs::remove_dir_all(&work);
        return 1;
    }
    if let Some(p) = mode { let _ = fs::set_permissions(&bundle, p); }
    for cn in dropped_cns {
        let f = format!("{}/{}.crt", certs_dir, cn.replace(' ', "_"));
        if Path::new(&f).is_file() && fs::remove_file(&f).is_ok() { println!("  removed {}", f); }
        if let Ok(rd) = fs::read_dir(&certs_dir) {
            for e in rd.flatten() {
                let p = e.path();
                if p.extension().map(|x| x == "0").unwrap_or(false) {
                    if let Ok(target) = fs::read_link(&p) {
                        let target_name = target.file_name().map(|x| x.to_string_lossy().into_owned()).unwrap_or_default();
                        if target_name == format!("{}.crt", cn.replace(' ', "_")) || target.to_string_lossy().ends_with(&format!("{}.crt", cn.replace(' ', "_"))) {
                            if fs::remove_file(&p).is_ok() { println!("  removed link {}", p.display()); }
                        }
                    }
                }
            }
        }
    }
    println!();
    if let Ok(now) = fs::read_to_string(&bundle) { println!("now: {} certs", now.matches("BEGIN CERTIFICATE").count()); }
    println!("verify with: curl -sS https://<a host issued by that CA>/");
    let _ = fs::remove_dir_all(&work);
    0
}

fn find_cn_eq(subj: &str) -> Option<usize> {
    let b = subj.as_bytes();
    let mut i = 0;
    while i + 2 < b.len() {
        if (b[i] == b'C' || b[i] == b'c') && (b[i + 1] == b'N' || b[i + 1] == b'n') {
            let prev_ok = i == 0 || !b[i - 1].is_ascii_alphanumeric();
            if prev_ok {
                let mut j = i + 2;
                while j < b.len() && (b[j] == b' ' || b[j] == b'\t') { j += 1; }
                if j < b.len() && b[j] == b'=' { return Some(i); }
            }
        }
        i += 1;
    }
    None
}
