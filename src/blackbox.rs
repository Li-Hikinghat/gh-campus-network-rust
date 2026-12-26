use std::collections::HashMap;
use std::fs;
use std::path::Path;
use std::thread;
use std::time::Duration;
use crate::util::*;
use crate::netstate;

const DIR: &str = "/overlay/guardian-box";
const LAST: &str = "/overlay/guardian-box/last";
const AUTH_DIR: &str = "/overlay/guardian-box/auth";
const AUTH_TMP: &str = "/tmp/guardian-box-auth";
const HB: &str = "/tmp/guardian-box.hb";
const CONF: &str = "/etc/guardian-box.conf";
const GUARD_STATE: &str = "/tmp/guardian-guard.state";
const ARCHIVE_DIR_NAME: &str = "guardian-box";

#[derive(Clone)]
struct Cfg {
    archive_base: String,
    interval: u64,
    tail_lines: usize,
    warmup: i64,
    snap_cooldown: i64,
    min_disk_kb: i64,
    quota_pct: i64,
    heal_flag: String,
}
impl Cfg {
    fn load() -> Self {
        let mut c = Cfg {
            archive_base: String::new(), interval: 60, tail_lines: 3000, warmup: 180,
            snap_cooldown: 600, min_disk_kb: 100 * 1024 * 1024, quota_pct: 2,
            heal_flag: "/etc/guardian-box.heal".into(),
        };
        let Ok(data) = fs::read_to_string(CONF) else { return c; };
        let mut kv: HashMap<String, String> = HashMap::new();
        for line in data.lines() {
            let l = line.trim();
            if l.is_empty() || l.starts_with('#') { continue; }
            if let Some(idx) = l.find('=') {
                let k = l[..idx].trim().to_string();
                let v = l[idx + 1..].trim().trim_matches(|ch| ch == '"' || ch == '\'').to_string();
                kv.insert(k, v);
            }
        }
        let legacy = ["ARCHIVE_BASE", "INTERVAL", "TAIL_LINES", "WARMUP", "SNAP_COOLDOWN", "MIN_DISK_KB", "QUOTA_PCT", "HEAL_FLAG"];
        if legacy.iter().any(|k| kv.get(*k).map(|v| !v.is_empty()).unwrap_or(false)) {
            logf("warn", "box.config_legacy", "配置里还有旧键名（wb-blackbox 时代），本次按旧值生效；请改成 BOX_* 或重跑安装脚本");
        }
        let get = |key: &str, old: &str| -> Option<String> {
            kv.get(key).filter(|v| !v.is_empty()).cloned().or_else(|| kv.get(old).filter(|v| !v.is_empty()).cloned())
        };
        let mut bad: Vec<String> = Vec::new();
        {
            let mut parse_num = |key: &str, raw: &str, def: i64| -> i64 {
                match raw.trim().parse::<i64>() {
                    Ok(v) if v >= 0 => v,
                    _ => { bad.push(format!("{}=\"{}\"", key, raw)); def }
                }
            };
            if let Some(v) = get("BOX_ARCHIVE_BASE", "ARCHIVE_BASE") { c.archive_base = v; }
            if let Some(v) = get("BOX_INTERVAL", "INTERVAL") { c.interval = parse_num("BOX_INTERVAL", &v, 60) as u64; }
            if let Some(v) = get("BOX_TAIL_LINES", "TAIL_LINES") { c.tail_lines = parse_num("BOX_TAIL_LINES", &v, 3000) as usize; }
            if let Some(v) = get("BOX_WARMUP", "WARMUP") { c.warmup = parse_num("BOX_WARMUP", &v, 180); }
            if let Some(v) = get("BOX_SNAP_COOLDOWN", "SNAP_COOLDOWN") { c.snap_cooldown = parse_num("BOX_SNAP_COOLDOWN", &v, 600); }
            if let Some(v) = get("BOX_MIN_DISK_KB", "MIN_DISK_KB") { c.min_disk_kb = parse_num("BOX_MIN_DISK_KB", &v, 100 * 1024 * 1024); }
            if let Some(v) = get("BOX_QUOTA_PCT", "QUOTA_PCT") { c.quota_pct = parse_num("BOX_QUOTA_PCT", &v, 2).clamp(1, 100); }
            if let Some(v) = get("BOX_HEAL_FLAG", "HEAL_FLAG") { c.heal_flag = v; }
        }
        if !bad.is_empty() {
            logf("warn", "box.config_invalid", &format!("配置项无效，已使用默认值: {}", bad.join(", ")));
        }
        c
    }
}

fn df_fields(path: &str) -> Vec<String> {
    let out = run_stdout("df", &["-P", "-k", path]).0;
    out.lines().nth(1).map(|l| l.split_whitespace().map(|s| s.to_string()).collect()).unwrap_or_default()
}
fn archive_target(cfg: &Cfg) -> String {
    let base = cfg.archive_base.clone();
    if !base.is_empty() {
        let _ = fs::create_dir_all(&base);
        if is_dir(&base) {
            let bmp = df_fields(&base).get(5).cloned().unwrap_or_default();
            let rmp = df_fields("/").get(5).cloned().unwrap_or_default();
            if bmp.is_empty() || bmp == rmp { return String::new(); }
            let f = df_fields(&base);
            if f.len() >= 4 { return format!("{} {} {}", base, f[1], f[3]); }
        }
    }
    let out = run_stdout("df", &["-P", "-k"]).0;
    let skip = ["/", "/rom", "/overlay", "/tmp", "/boot"];
    let mut best: Option<(String, i64, i64, i64)> = None;
    for (i, line) in out.lines().enumerate() {
        if i == 0 || line.trim().is_empty() { continue; }
        let f: Vec<&str> = line.split_whitespace().collect();
        if f.len() < 6 || !f[0].starts_with("/dev/") { continue; }
        let total: i64 = match f[1].parse() { Ok(v) => v, Err(_) => continue };
        if total < cfg.min_disk_kb { continue; }
        let mp = f[5];
        if skip.contains(&mp) || mp.starts_with("/proc") || mp.starts_with("/sys") || mp.starts_with("/dev") { continue; }
        let avail: i64 = f[3].parse().unwrap_or(0);
        if best.as_ref().map(|b| avail > b.2).unwrap_or(true) { best = Some((mp.to_string(), total, avail, total)); }
    }
    best.map(|(mp, total, avail, _)| format!("{} {} {}", mp, total, avail)).unwrap_or_default()
}
fn logf(level: &str, event: &str, msg: &str) { log_msg("guardian-box", level, event, msg); }
fn run_combined(name: &str, args: &[&str]) -> String {
    let mut cmd = std::process::Command::new(name);
    cmd.args(args); cmd.stderr(std::process::Stdio::null());
    match cmd.output() { Ok(o) => String::from_utf8_lossy(&o.stdout).into_owned(), Err(_) => String::new() }
}
fn write_section(path: &str, body: &str) { let _ = fs::write(path, body.as_bytes()); }
fn head_lines(s: &str, n: usize) -> String { s.lines().take(n).collect::<Vec<_>>().join("\n") + if s.is_empty() { "" } else { "\n" } }
fn tail_lines(s: &str, n: usize) -> String { let v: Vec<&str> = s.lines().collect(); let start = v.len().saturating_sub(n); v[start..].join("\n") + if s.is_empty() { "" } else { "\n" } }
fn scrub_text(s: &str) -> String {
    let mut out = redact_secrets(s, true);
    // 去掉 MAC / 公网 IPv4 的敏感部分由 redact_secrets 处理后缀；这里额外折叠长十六进制串
    let mut r = String::with_capacity(out.len()); let b = out.as_bytes(); let mut i = 0;
    while i < b.len() {
        if b[i].is_ascii_hexdigit() && (i == 0 || !b[i-1].is_ascii_alphanumeric()) {
            let st = i; while i < b.len() && b[i].is_ascii_hexdigit() { i += 1; }
            if i - st >= 32 && (i == b.len() || !b[i].is_ascii_alphanumeric()) { r.push_str("<hash>"); } else { r.push_str(&out[st..i]); }
        } else { let ch = out[i..].chars().next().unwrap(); r.push(ch); i += ch.len_utf8(); }
    }
    out = r; out
}
fn scrub_dir(dir: &Path) -> bool {
    fn walk(dir: &Path) -> bool {
        let Ok(rd) = fs::read_dir(dir) else { return false; };
        for e in rd.flatten() {
            let p = e.path();
            if p.is_dir() { if !walk(&p) { return false; } }
            else if let Ok(data) = fs::read(&p) {
                if data.contains(&0) { continue; }
                let text = String::from_utf8_lossy(&data).into_owned();
                let red = scrub_text(&text);
                if red != text { let _ = fs::write(&p, red.as_bytes()); }
            }
        }
        true
    }
    walk(dir)
}
fn auth_count() -> usize {
    let mut n = 0;
    for ad in [AUTH_DIR, AUTH_TMP] {
        if let Ok(rd) = fs::read_dir(ad) {
            n += rd.flatten().filter(|e| { let name = e.file_name().to_string_lossy().into_owned(); name.starts_with("auth-") && name.ends_with(".meta") }).count();
        }
    }
    n
}
fn enforce_quota(cfg: &Cfg, adir: &str, total_kb: i64, keep: &str) {
    let quota_kb = total_kb * cfg.quota_pct / 100;
    let prefix = format!("{}-", ARCHIVE_DIR_NAME);
    let mut files: Vec<(String, std::time::SystemTime, i64)> = Vec::new();
    if let Ok(rd) = fs::read_dir(adir) {
        for e in rd.flatten() {
            let name = e.file_name().to_string_lossy().into_owned();
            if !name.starts_with(&prefix) { continue; }
            if let Ok(m) = e.metadata() && let Ok(t) = m.modified() { files.push((e.path().to_string_lossy().into_owned(), t, ((m.len() as i64) + 1023) / 1024)); }
        }
    }
    files.sort_by_key(|a| a.1);
    let mut total: i64 = files.iter().map(|f| f.2).sum();
    for (p, _, sz) in files {
        if total <= quota_kb { break; }
        if Path::new(&p).file_name().map(|x| x.to_string_lossy() == keep).unwrap_or(false) { continue; }
        if fs::remove_file(&p).is_ok() { total -= sz; }
    }
}
fn archive(cfg: &Cfg, reason: &str) -> i32 {
    let target = archive_target(cfg);
    if target.is_empty() { logf("warn", "box.archive_skipped", "ARCHIVE SKIPPED: 没有可用的归档盘（本地那份在 /overlay/guardian-box/last，仍然可查）"); return 1; }
    let tf: Vec<&str> = target.split_whitespace().collect();
    if tf.len() < 2 { return 1; }
    let adir = format!("{}/{}", tf[0], ARCHIVE_DIR_NAME); let total_kb: i64 = tf[1].parse().unwrap_or(0);
    let _ = fs::create_dir_all(&adir);
    let ext = if look_path("xz") { "tar.xz" } else if look_path("zstd") { "tar.zst" } else { "tar.gz" };
    let ts = run_stdout("date", &["+%Y%m%d-%H%M%S"]).0.trim().to_string();
    let out = format!("{}/{}-{}-{}.{}", adir, ARCHIVE_DIR_NAME, ts, reason, ext);
    if exists(&out) { logf("warn", "box.archive_failed", "ARCHIVE FAILED (已有同名归档)"); return 1; }
    if !scrub_dir(Path::new(LAST)) || !non_empty_file(&format!("{}/meta.txt", LAST)) { logf("warn", "box.archive_failed", "ARCHIVE FAILED (快照脱敏/meta)"); return 1; }
    let tmp = format!("{}/.archive.{}", adir, std::process::id());
    let raw = format!("/tmp/guardian-box.{}.tar", std::process::id());
    if !run_stdout("tar", &["-C", LAST, "-cf", &raw, "."]).1 { logf("warn", "box.archive_failed", "ARCHIVE FAILED (tar)"); return 1; }
    let digest = {
        let o = run_stdout("sha256sum", &[&raw]).0; o.split_whitespace().next().unwrap_or("").to_string()
    };
    let ok = if ext == "tar.xz" {
        let f = fs::File::create(&tmp).ok(); f.map(|f| { use std::process::{Command, Stdio}; Command::new("xz").args(["-9e", "-c", &raw]).stdout(Stdio::from(f)).stderr(Stdio::null()).status().map(|s| s.success()).unwrap_or(false) }).unwrap_or(false)
    } else if ext == "tar.zst" {
        let f = fs::File::create(&tmp).ok(); f.map(|f| { use std::process::{Command, Stdio}; Command::new("zstd").args(["-19", "-q", "-c", &raw]).stdout(Stdio::from(f)).stderr(Stdio::null()).status().map(|s| s.success()).unwrap_or(false) }).unwrap_or(false)
    } else {
        let f = fs::File::create(&tmp).ok(); f.map(|f| { use std::process::{Command, Stdio}; Command::new("gzip").args(["-9", "-c", &raw]).stdout(Stdio::from(f)).stderr(Stdio::null()).status().map(|s| s.success()).unwrap_or(false) }).unwrap_or(false)
    };
    let _ = fs::remove_file(&raw);
    if !ok || !non_empty_file(&tmp) { let _ = fs::remove_file(&tmp); logf("warn", "box.archive_failed", "ARCHIVE FAILED (压缩)"); return 1; }
    // 校验解压后 sha256
    let dec = format!("{}.dec", tmp);
    let unpack_ok = if ext == "tar.xz" { let f = fs::File::create(&dec).ok(); f.map(|f| { use std::process::{Command, Stdio}; Command::new("xz").args(["-dc", &tmp]).stdout(Stdio::from(f)).stderr(Stdio::null()).status().map(|s| s.success()).unwrap_or(false) }).unwrap_or(false) }
        else if ext == "tar.zst" { let f = fs::File::create(&dec).ok(); f.map(|f| { use std::process::{Command, Stdio}; Command::new("zstd").args(["-q", "-dc", &tmp]).stdout(Stdio::from(f)).stderr(Stdio::null()).status().map(|s| s.success()).unwrap_or(false) }).unwrap_or(false) }
        else { let f = fs::File::create(&dec).ok(); f.map(|f| { use std::process::{Command, Stdio}; Command::new("gunzip").args(["-c", &tmp]).stdout(Stdio::from(f)).stderr(Stdio::null()).status().map(|s| s.success()).unwrap_or(false) }).unwrap_or(false) };
    let actual = run_stdout("sha256sum", &[&dec]).0.split_whitespace().next().unwrap_or("").to_string();
    let _ = fs::remove_file(&dec);
    if !unpack_ok || actual != digest { let _ = fs::remove_file(&tmp); logf("warn", "box.archive_failed", "ARCHIVE FAILED (校验和不一致)"); return 1; }
    let bytes = fs::metadata(&tmp).map(|m| m.len()).unwrap_or(0);
    let name = Path::new(&out).file_name().map(|s| s.to_string_lossy().into_owned()).unwrap_or_default();
    let meta = fs::read_to_string(format!("{}/meta.txt", LAST)).unwrap_or_default();
    let unpack_cmd = if ext == "tar.xz" { "xz -dc" } else if ext == "tar.zst" { "zstd -q -dc" } else { "gunzip -c" };
    let summary = format!("archive  : {}\nbytes    : {}\nwritten  : {}\n\n{}\n\n解包全部: {} < '{}' | tar -xf -\n只看日志: {} < '{}' | tar -xOf - ./syslog.tail | less\n",
        name, bytes, run_stdout("date", &["+%Y-%m-%d %H:%M:%S %Z"]).0.trim(), meta, unpack_cmd, name, unpack_cmd, name);
    let summary_path = format!("{}/.latest.{}", adir, std::process::id());
    let _ = fs::write(&summary_path, summary.as_bytes());
    if fs::rename(&tmp, &out).is_err() { let _ = fs::remove_file(&tmp); let _ = fs::remove_file(&summary_path); logf("warn", "box.archive_failed", "ARCHIVE FAILED (发布归档)"); return 1; }
    let latest = format!("{}/latest.txt", adir);
    let _ = fs::rename(&summary_path, &latest);
    logf("info", "box.archived", &format!("ARCHIVED {} -> {} ({} bytes)", reason, out, bytes));
    enforce_quota(cfg, &adir, total_kb, &name);
    0
}
fn snapshot(cfg: &Cfg, reason: &str) -> i32 {
    let tmp = format!("{}/.tmp.{}", DIR, std::process::id());
    let _ = fs::remove_dir_all(&tmp);
    if fs::create_dir_all(&tmp).is_err() { return 1; }
    let l3 = uci_l3_device("campus");
    let (defdev, defgw) = default_route();
    let pids = pidof("ua3f");
    let guard = fs::read_to_string(GUARD_STATE).map(|s| s.trim_end_matches(['\r', '\n']).to_string()).unwrap_or_else(|_| "normal".into());
    let up_raw = read_trim("/proc/uptime").unwrap_or_default();
    let uptime: i64 = up_raw.split_whitespace().next().and_then(|s| s.split('.').next()).and_then(|s| s.parse().ok()).unwrap_or(0);
    let now = now_unix();
    let boot = run_stdout("date", &["-d", &format!("@{}", now - uptime), "+%Y-%m-%d %H:%M:%S"]).0.trim().to_string();
    let loadavg: String = read_trim("/proc/loadavg").unwrap_or_default().split_whitespace().take(3).collect::<Vec<_>>().join(" ");
    let ct = fs::read_to_string("/proc/net/nf_conntrack").map(|s| if s.trim().is_empty() { 0 } else { s.trim_end_matches('\n').lines().count() }).unwrap_or(0);
    let meta = format!("reason={}\ncaptured={}\nuptime={}s\nboot={}\nloadavg={}\ndefdev={} defgw={}\nl3dev={} ifip={}\nguard_state={}\nua3f_pid={}\nconntrack={}\nauth_evidence={}\n",
        reason, run_stdout("date", &["+%Y-%m-%d %H:%M:%S %Z"]).0.trim(), uptime, boot, loadavg, defdev, defgw, l3, iface_ipv4(&l3), guard, pids.join(" "), ct, auth_count());
    write_section(&format!("{}/meta.txt", tmp), &meta);
    let logread = run_combined("logread", &[]);
    write_section(&format!("{}/syslog.tail", tmp), &tail_lines(&logread, cfg.tail_lines));
    write_section(&format!("{}/net.txt", tmp), &format!("### ip route\n{}\n### ip -4 addr\n{}\n### ip neigh\n{}\n", run_combined("ip", &["route", "show"]), run_combined("ip", &["-4", "addr", "show"]), run_combined("ip", &["neigh", "show"])));
    write_section(&format!("{}/fw.txt", tmp), &format!("### mangle PREROUTING\n{}\n### mangle UA3F (counters)\n{}\n### filter FORWARD\n{}\n### nat POSTROUTING\n{}\n",
        run_combined("iptables", &["-t", "mangle", "-S", "PREROUTING"]), head_lines(&run_combined("iptables", &["-t", "mangle", "-L", "UA3F", "-v", "-n"]), 40),
        head_lines(&run_combined("iptables", &["-S", "FORWARD"]), 40), head_lines(&run_combined("iptables", &["-t", "nat", "-S", "POSTROUTING"]), 20)));
    write_section(&format!("{}/ubus.txt", tmp), &format!("### campus\n{}\n### wan\n{}\n", run_combined("ubus", &["call", "network.interface.campus", "status"]), run_combined("ubus", &["call", "network.interface.wan", "status"])));
    let mut fds = String::new();
    if let Some(pid) = pids.first() && let Ok(rd) = fs::read_dir(format!("/proc/{}/fd", pid)) { fds = format!("{}\n", rd.count()); }
    write_section(&format!("{}/proc.txt", tmp), &format!("### ps\n{}\n### free\n{}\n### df\n{}\n### ua3f fds\n{}", run_combined("ps", &["w"]), run_combined("free", &[]), run_combined("df", &["-h"]), fds));
    write_section(&format!("{}/dmesg.txt", tmp), &tail_lines(&run_combined("dmesg", &[]), 200));
    let auth_lines: Vec<&str> = logread.lines().filter(|l| l.contains("ua3f") || l.contains("campus-drcom") || l.contains("guardian-guard")).collect();
    let start = auth_lines.len().saturating_sub(200);
    write_section(&format!("{}/auth.tail", tmp), &(auth_lines[start..].join("\n") + if auth_lines.is_empty() { "" } else { "\n" }));
    for ad in [AUTH_DIR, AUTH_TMP] {
        if is_dir(ad) { let at = format!("{}/auth", tmp); let _ = fs::create_dir_all(&at);
            if let Ok(rd) = fs::read_dir(ad) { for e in rd.flatten() { let name = e.file_name().to_string_lossy().into_owned(); if name.starts_with("auth-") && (name.ends_with(".meta") || name.ends_with(".hdr") || name.ends_with(".body")) { let _ = fs::copy(e.path(), format!("{}/{}", at, name)); } } }
        }
    }
    if fs::read_dir(format!("{}/auth", tmp)).map(|rd| rd.count() == 0).unwrap_or(false) { let _ = fs::remove_dir_all(format!("{}/auth", tmp)); }
    if !non_empty_file(&format!("{}/meta.txt", tmp)) || !scrub_dir(Path::new(&tmp)) { let _ = fs::remove_dir_all(&tmp); logf("warn", "box.snapshot_failed", "SNAPSHOT FAILED: 无法生成或脱敏快照"); return 1; }
    let prev = format!("{}/.prev.{}", DIR, std::process::id());
    if is_dir(LAST) && fs::rename(LAST, &prev).is_err() { let _ = fs::remove_dir_all(&tmp); return 1; }
    if fs::rename(&tmp, LAST).is_err() { if is_dir(&prev) { let _ = fs::rename(&prev, LAST); } return 1; }
    let _ = fs::remove_dir_all(&prev);
    logf("info", "box.snapshot", &format!("SNAPSHOT {} -> {}", reason, LAST));
    archive(cfg, reason)
}
fn report(cfg: &Cfg) -> i32 {
    println!("=== 上一次错误（本地 /overlay）===");
    if is_dir(LAST) {
        print!("{}", fs::read_to_string(format!("{}/meta.txt", LAST)).unwrap_or_default());
        println!("\n{}", run_combined("ls", &["-la", LAST]));
    } else { println!("没有留存错误（一切正常）"); }
    println!("\n=== 归档盘 ===");
    let d = archive_target(cfg);
    if d.is_empty() { println!("未发现 ≥100G 分区（也没配 BOX_ARCHIVE_BASE），仅本地覆盖，无归档"); return 0; }
    let f: Vec<&str> = d.split_whitespace().collect(); if f.len() < 3 { return 0; }
    let base = f[0]; let total: i64 = f[1].parse().unwrap_or(0); let avail: i64 = f[2].parse().unwrap_or(0);
    let adir = format!("{}/{}", base, ARCHIVE_DIR_NAME);
    if !cfg.archive_base.is_empty() { println!("来源: BOX_ARCHIVE_BASE（/etc/guardian-box.conf）"); }
    println!("盘: {}  容量: {}G  可用: {}G", base, total / 1024 / 1024, avail / 1024 / 1024);
    println!("配额({}%): {}MB", cfg.quota_pct, total * cfg.quota_pct / 100 / 1024);
    if is_dir(&adir) {
        let prefix = format!("{}-", ARCHIVE_DIR_NAME);
        let count = fs::read_dir(&adir).map(|rd| rd.flatten().filter(|e| e.file_name().to_string_lossy().starts_with(&prefix)).count()).unwrap_or(0);
        let du = run_combined("du", &["-sh", &adir]); let du_s = du.split_whitespace().next().unwrap_or("").to_string();
        println!("归档数: {}  占用: {}", count, du_s);
        print!("{}", head_lines(&run_combined("ls", &["-lht", &adir]), 8));
    } else { println!("归档目录尚未创建"); }
    0
}
pub(crate) fn main_entry(args: &[String]) -> i32 {
    let cfg = Cfg::load();
    if args.iter().any(|a| a == "-h" || a == "--help") {
        println!("usage: net-guardian.sh box [run|snap [reason]|report|disk|clear]");
        return 0;
    }
    match args.first().map(|s| s.as_str()) {
        Some("snap") => snapshot(&cfg, args.get(1).map(|s| s.as_str()).unwrap_or("manual")),
        Some("report") => report(&cfg),
        Some("disk") => { println!("{}", archive_target(&cfg)); 0 }
        Some("clear") => { let _ = fs::remove_dir_all(LAST); if let Ok(rd) = fs::read_dir(DIR) { for e in rd.flatten() { if e.file_name().to_string_lossy().starts_with(".tmp.") { let _ = fs::remove_dir_all(e.path()); } } } let _ = fs::remove_dir_all(AUTH_DIR); let _ = fs::remove_dir_all(AUTH_TMP); println!("cleared (archives kept)"); 0 }
        Some("run") | None => run_loop(&cfg),
        Some(other) => { eprintln!("unknown box command: {}", other); eprintln!("usage: net-guardian.sh box [run|snap [reason]|report|disk|clear]"); 64 }
    }
}
fn run_loop(cfg: &Cfg) -> i32 {
    let mut warmed = false; let mut warm_wait = 0i64; let mut fail = 0; let mut prev_guard = false; let mut prev_ua3f = true; let mut prev_dev = String::new(); let mut last_snap = 0i64;
    if let Some(t) = Some(archive_target(cfg)) { if !t.is_empty() { let f: Vec<&str> = t.split_whitespace().collect(); if f.len() >= 3 { logf("notice", "box.started", &format!("started; archive base={} ({}G total, {}G free)", f[0], f[1].parse::<i64>().unwrap_or(0)/1024/1024, f[2].parse::<i64>().unwrap_or(0)/1024/1024)); } } else { logf("notice", "box.started", "started; no archive target, local overwrite only"); } }
    loop {
        let now = now_unix(); let _ = write_file(HB, &format!("{}\n", now));
        if !warmed {
            let sysup = uptime_seconds().unwrap_or(warm_wait);
            if sysup >= cfg.warmup { warmed = true; } else if uptime_seconds().is_err() { warm_wait += cfg.interval as i64; }
        }
        let mut dev = uci_l3_device("campus"); if dev.is_empty() { dev = "br-campus".into(); }
        let (dd, _) = default_route();
        let ua3f_up = !pidof("ua3f").is_empty();
        let st = fs::read_to_string(GUARD_STATE).map(|s| s.replace(['\r', '\n'], "")).ok().filter(|s| !s.is_empty()).unwrap_or_else(|| "normal".into());
        let mut code = netstate::shared(&netstate::cache_path(), &netstate::urls(), 6, 35); if code.is_empty() { code = "000".into(); }
        if warmed {
            let mut snap = String::new();
            match code.as_str() { "204" | "302" | "200" => fail = 0, _ => { fail += 1; if fail >= 2 { snap = format!("probe-{}", code); } } }
            if st == "degraded" && !prev_guard { snap = "degraded-enter".into(); }
            if !ua3f_up && prev_ua3f { snap = "ua3f-down".into(); }
            if !dd.is_empty() && !prev_dev.is_empty() && dd != prev_dev { snap = format!("route-shift-{}-to-{}", prev_dev, dd); }
            if !snap.is_empty() && !(last_snap > 0 && now - last_snap < cfg.snap_cooldown) { snapshot(cfg, &snap); last_snap = now; }
            if !ua3f_up && exists(&cfg.heal_flag) { if log_gate("/tmp/guardian-box.heal-gate", "heal", 600) { logf("info", "box.heal", "HEAL: ua3f down, restarting"); } let _ = run_stdout("/etc/init.d/ua3f", &["restart"]); }
            prev_guard = st == "degraded"; prev_ua3f = ua3f_up; prev_dev = dd;
        }
        thread::sleep(Duration::from_secs(cfg.interval));
    }
}