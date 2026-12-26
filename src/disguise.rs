use std::env;
use std::fs;
use std::thread;
use std::time::Duration;
use crate::util::*;
use crate::langate::{self, Gate};

pub(crate) const HB_PATH: &str = "/tmp/guardian-gate.hb";
pub(crate) const STATE_PATH: &str = "/tmp/guardian-gate.state";
pub(crate) const LOCK_DIR: &str = "/tmp/guardian-gate.lock";
pub(crate) const RESTORE_STAMP: &str = "/tmp/guardian-gate.restored";
pub(crate) const FUNC_OUT: &str = "/tmp/guardian-gate.func";
fn hb_path() -> String { env_or("GATE_HB", HB_PATH) }
fn state_path() -> String { env_or("GATE_STATE", STATE_PATH) }
fn lock_dir() -> String { env_or("GATE_LOCK", LOCK_DIR) }
fn restore_stamp() -> String { env_or("GATE_RESTORE_STAMP", RESTORE_STAMP) }
fn func_out() -> String { env_or("GATE_FUNC_OUT", FUNC_OUT) }

#[derive(Clone)]
pub(crate) struct Config { pub port: i32, pub interval: i32, pub func_every: i32, pub func_url: String, pub snap: String, pub func_enabled: bool }
impl Config {
    pub(crate) fn load() -> Self {
        let envint = |name: &str, def: i32| env::var(name).ok().filter(|v| !v.is_empty()).map(|v| num(&v, def as i64) as i32).unwrap_or(def);
        let mut c = Config {
            port: envint("GUARDIAN_GATE_PORT", 1080), interval: envint("GUARDIAN_GATE_INTERVAL", 15),
            func_every: envint("GUARDIAN_GATE_FUNC_EVERY", 300),
            func_url: env::var("GUARDIAN_GATE_FUNC_URL").unwrap_or_default(),
            snap: env::var("GUARDIAN_GATE_SNAP").unwrap_or_default(),
            func_enabled: env::var("GUARDIAN_GATE_FUNC").map(|v| v == "1").unwrap_or(false),
        };
        if c.func_url.is_empty() { c.func_url = "http://ua-check.stagoh.com/".into(); }
        if c.snap.is_empty() { c.snap = "/etc/ua3f.mangle.snapshot".into(); }
        c
    }
}

pub(crate) struct Disguise { pub cfg: Config, pub lg: Gate, pub v_proc: i32, pub v_pre: i32, pub v_out: i32, pub v_tp: i32, pub v_port: i32 }
fn logf(level: &str, event: &str, msg: &str) { log_msg("guardian-gate", level, event, msg); }
fn beat() { let _ = write_file(&hb_path(), &format!("{}\n", now_unix())); }

pub(crate) fn listen_on_port(port: i32) -> bool {
    let hex_port = format!("{:04X}", port);
    for path in ["/proc/net/tcp", "/proc/net/tcp6"] {
        let Ok(data) = fs::read_to_string(path) else { continue; };
        for (i, line) in data.lines().enumerate() {
            if i == 0 || line.trim().is_empty() { continue; }
            let f: Vec<&str> = line.split_whitespace().collect();
            if f.len() < 4 { continue; }
            if let Some(idx) = f[1].rfind(':')
                && f[1][idx+1..].eq_ignore_ascii_case(&hex_port) && f[3] == "0A" { return true; }
        }
    }
    let (out, ok) = run_stdout("netstat", &["-lnt"]);
    if ok {
        let needle = format!(":{}", port);
        for line in out.lines() {
            let l = line.replace('.', ":");
            if l.contains(&needle) { return true; }
        }
    }
    false
}

impl Disguise {
    pub(crate) fn new(cfg: Config) -> Self { Disguise { cfg, lg: Gate::default(), v_proc: 0, v_pre: 0, v_out: 0, v_tp: 0, v_port: 0 } }
    pub(crate) fn verify(&mut self) -> bool {
        self.v_proc = if !pidof("ua3f").is_empty() { 1 } else { 0 };
        let m = langate::iptables(&["-t", "mangle", "-S"]).0;
        self.v_pre = 0; self.v_out = 0;
        for line in m.lines() {
            if line.starts_with("-A PREROUTING ") && line.ends_with("-j UA3F") { self.v_pre = 1; }
            if line.starts_with("-A OUTPUT ") && line.ends_with("-j UA3F_OUTPUT") { self.v_out = 1; }
        }
        self.v_tp = if m.contains(&format!("--on-port {}", self.cfg.port)) { 1 } else { 0 };
        self.v_port = if listen_on_port(self.cfg.port) { 1 } else { 0 };
        self.v_proc == 1 && self.v_pre == 1 && self.v_out == 1 && self.v_tp == 1 && self.v_port == 1
    }
    pub(crate) fn why(&self) -> String {
        let mut r = String::new();
        if self.v_proc != 1 { r.push_str(" ua3f进程不在"); }
        if self.v_pre != 1 { r.push_str(" PREROUTING无UA3F跳转"); }
        if self.v_out != 1 { r.push_str(" OUTPUT无UA3F_OUTPUT跳转"); }
        if self.v_tp != 1 { r.push_str(&format!(" 无--on-port {}的TPROXY规则", self.cfg.port)); }
        if self.v_port != 1 { r.push_str(&format!(" {}端口未监听", self.cfg.port)); }
        if r.is_empty() { "全部通过（五条均成立）".into() } else { r.trim().to_string() }
    }
    pub(crate) fn snapshot_take(&self) {
        let mut parts: Vec<String> = Vec::new();
        let (o1, _) = langate::iptables(&["-t", "mangle", "-S", "UA3F"]);
        if !o1.is_empty() { parts.push(o1.trim_end_matches('\n').to_string()); }
        let (o2, _) = langate::iptables(&["-t", "mangle", "-S", "UA3F_OUTPUT"]);
        if !o2.is_empty() { parts.push(o2.trim_end_matches('\n').to_string()); }
        let (o3, _) = langate::iptables(&["-t", "mangle", "-S", "PREROUTING"]);
        let pre: Vec<&str> = o3.lines().filter(|l| l.ends_with("-j UA3F")).collect();
        if !pre.is_empty() { parts.push(pre.join("\n")); }
        let (o4, _) = langate::iptables(&["-t", "mangle", "-S", "OUTPUT"]);
        let out: Vec<&str> = o4.lines().filter(|l| l.ends_with("-j UA3F_OUTPUT")).collect();
        if out.is_empty() { return; }
        parts.push(out.join("\n"));
        let content = parts.join("\n") + "\n";
        let tmp = format!("{}.tmp", self.cfg.snap);
        if fs::write(&tmp, content.as_bytes()).is_ok() { let _ = fs::rename(&tmp, &self.cfg.snap); }
    }
    fn restore_guard_ok() -> bool {
        let now = now_unix();
        let mut last = 0i64;
        if let Ok(d) = read_trim(&restore_stamp()) { last = d.trim().parse::<i64>().unwrap_or(0); }
        if now - last < 60 { return false; }
        let _ = write_file(&restore_stamp(), &format!("{}\n", now));
        true
    }
    fn proc_age(pid: &str) -> Option<i64> {
        let pidn: i32 = pid.parse().ok()?;
        let start = proc_start_ticks(pidn).ok()?;
        let up = uptime_seconds().ok()?;
        Some(up - start / 100)
    }
    fn snapshot_restore(&self) -> bool {
        if !non_empty_file(&self.cfg.snap) { return false; }
        let out = run_stdout("ipset", &["list", "-n"]);
        if !out.1 { return false; }
        let mut has_lan = false; let mut has_skip = false;
        for line in out.0.lines() {
            if line.trim() == "UA3F_LAN" { has_lan = true; }
            if line.trim() == "UA3F_SKIP_IPSET" { has_skip = true; }
        }
        if !has_lan || !has_skip { return false; }
        let Ok(data) = fs::read_to_string(&self.cfg.snap) else { return false; };
        // 回放前先清空两条链与 PREROUTING / OUTPUT 上的旧跳转，避免重复规则越堆越多
        let _ = langate::iptables(&["-t", "mangle", "-F", "UA3F"]);
        let _ = langate::iptables(&["-t", "mangle", "-F", "UA3F_OUTPUT"]);
        let (pre, _) = langate::iptables(&["-t", "mangle", "-S", "PREROUTING"]);
        for line in pre.lines() {
            if let Some(rest) = line.strip_prefix("-A PREROUTING ")
                && rest.ends_with("-j UA3F") {
                    let mut args: Vec<&str> = vec!["-t", "mangle", "-D", "PREROUTING"];
                    args.extend(rest.split_whitespace());
                    if args.len() > 4 { let _ = langate::iptables(&args); }
                }
        }
        let (out, _) = langate::iptables(&["-t", "mangle", "-S", "OUTPUT"]);
        for line in out.lines() {
            if let Some(rest) = line.strip_prefix("-A OUTPUT ")
                && rest.ends_with("-j UA3F_OUTPUT") {
                    let mut args: Vec<&str> = vec!["-t", "mangle", "-D", "OUTPUT"];
                    args.extend(rest.split_whitespace());
                    if args.len() > 4 { let _ = langate::iptables(&args); }
                }
        }
        for line in data.lines() {
            if let Some(name) = line.strip_prefix("-N ") {
                let _ = langate::iptables(&["-t", "mangle", "-N", name.trim()]);
            } else if line.starts_with("-A ") {
                let toks = shell_split(line);
                let mut args: Vec<&str> = vec!["-t", "mangle"];
                args.extend(toks.iter().map(|s| s.as_str()));
                let _ = langate::iptables(&args);
            }
        }
        true
    }
    fn gate_is_open(&self) -> bool {
        if !self.lg.check() || !self.lg.authorized() { return false; }
        run_stdout("ipset", &["test", langate::READY_SET, &self.lg.ip]).1
    }
    fn report_state(&self, gate: &str, reason: &str) {
        let content = format!("gate={} proc={} pre={} out={} tproxy={} port={} wan={}\n{}\n",
            gate, self.v_proc, self.v_pre, self.v_out, self.v_tp, self.v_port, langate::device("campus"), reason);
        let _ = write_file(&state_path(), &content);
    }
    pub(crate) fn evaluate(&mut self, do_func: bool) -> i32 {
        self.lg.lan();
        if !self.lg.check() && !self.lg.arm() {
            let _ = self.lg.revoke();
            self.report_state("error", "无法确认 LAN 阻断规则，请断开校园出口并检查防火墙");
            logf("err", "gate.error", &reason_of());
            return 0;
        }
        if !self.lg.authorized() {
            let _ = run_stdout("ipset", &["flush", langate::READY_SET]);
            if !self.lg.ip.is_empty() && run_stdout("ipset", &["test", langate::AUTH_SET, &self.lg.ip]).1 {
                let _ = self.lg.revoke();
            }
            self.report_state("closed", "认证未确认或已过期，等待校园口重新验证");
            self.lg.update_panel();
            return 0;
        }
        let _ = run_stdout("ipset", &["flush", langate::PANEL_SET]);
        self.verify();
        if self.v_proc == 1 && self.v_pre == 0 && self.v_out == 0 && self.v_tp == 0 {
            let pids = pidof("ua3f"); let pid = pids.first().map(|s| s.as_str()).unwrap_or("");
            let pa = Self::proc_age(pid);
            if pa.map(|a| a >= 20).unwrap_or(true) && Self::restore_guard_ok() && self.snapshot_restore() {
                logf("warn", "gate.mangle_restored", &format!("UA3F 的 mangle 链不见了（进程已运行 {}s）-> 已按 {} 重放恢复", pa.map(|a| a.to_string()).unwrap_or_else(|| "?".into()), self.cfg.snap));
                self.verify();
            }
        }
        let mut ok = self.v_proc == 1 && self.v_pre == 1 && self.v_out == 1 && self.v_tp == 1 && self.v_port == 1;
        let mut why;
        if ok {
            why = "三重证明通过（进程/PREROUTING/OUTPUT/TPROXY/监听）".to_string();
            if do_func && self.cfg.func_enabled {
                match func_check(&self.cfg) {
                    1 => { ok = false; why = "功能自检失败：规则全过，但回显不含伪装标识".into(); }
                    0 => { why = "三重证明 + 功能自检通过".into(); }
                    _ => { why = "三重证明通过（功能自检无法判定，已忽略）".into(); }
                }
            }
        } else { why = self.why(); }
        if ok && self.lg.authorized()
            && run_stdout("ipset", &["add", langate::READY_SET, &self.lg.net, "timeout", "25", "-exist"]).1 && self.gate_is_open() {
                self.report_state("open", &why);
                if !non_empty_file(&self.cfg.snap) { self.snapshot_take(); }
                return 1;
            }
        let _ = run_stdout("ipset", &["flush", langate::READY_SET]);
        if ok { why = "认证或本机处理许可未生效".into(); }
        self.report_state("closed", &why);
        0
    }
    pub(crate) fn run(&mut self) -> i32 {
        let lock = lock_dir();
        if fs::create_dir(&lock).is_err() {
            let mut op = 0i32;
            if let Ok(d) = read_trim(&format!("{}/pid", lock)) { op = d.trim().parse().unwrap_or(0); }
            if op > 0 && op != std::process::id() as i32 && exists(&format!("/proc/{}", op)) {
                logf("info", "gate.lock_skip", &format!("another instance (pid {}) is running, exit", op)); return 0;
            }
            let _ = fs::remove_dir_all(&lock); let _ = fs::create_dir(&lock);
        }
        let _ = write_file(&format!("{}/pid", lock), &format!("{}\n", std::process::id()));
        let mut prev = String::new();
        let mut last_func = 0i64;
        logf("notice", "gate.started", &format!("started: lan={} port={} interval={}s (fail-closed)", langate::device("lan"), self.cfg.port, self.cfg.interval));
        loop {
            beat();
            let now = now_unix();
            let mut do_func = false;
            if self.cfg.func_enabled && now - last_func >= self.cfg.func_every as i64 { do_func = true; last_func = now; }
            let r = self.evaluate(do_func);
            let rs = if r == 1 { "1" } else { "0" };
            if rs != prev {
                let why = reason_of();
                if r == 1 { logf("notice", "gate.open", &format!("GATE OPEN：校园口在线，处理许可有效 -> {}", why)); }
                else { logf("warn", "gate.closed", &format!("GATE CLOSED：{}（认证与探测走 OUTPUT，不受影响；每 {}s 重证一次，恢复后自动开闸）", why, self.cfg.interval)); }
                prev = rs.to_string();
            }
            let mut iv = self.cfg.interval;
            if r != 1 {
                let up = uptime_seconds().unwrap_or(99999);
                if up < 180 { iv = 3; }
            }
            thread::sleep(Duration::from_secs(iv.max(0) as u64));
        }
    }
    pub(crate) fn status(&mut self) -> String {
        self.lg.lan();
        self.verify();
        let rules = if self.lg.check() { "ok" } else { "missing" };
        let auth = if self.lg.authorized() { "online" } else { "unconfirmed" };
        let gate = if self.gate_is_open() { "open" } else { "closed" };
        format!("lan: {}  rules: {}  auth: {}\nprobe: proc={} pre={} out={} tproxy={} port={}\ngate:  {}\nlast decision: {}\n",
            self.lg.iface, rules, auth, self.v_proc, self.v_pre, self.v_out, self.v_tp, self.v_port, gate, reason_of())
    }
}

pub(crate) fn reason_of() -> String {
    fs::read_to_string(state_path()).ok().and_then(|d| d.lines().nth(1).map(|s| s.to_string())).unwrap_or_default()
}

pub(crate) fn func_check(cfg: &Config) -> i32 {
    let (out, ok) = {
        let r = std::process::Command::new("curl").args(["-q", "-4", "-s", "-m", "8", "-i", &cfg.func_url]).output();
        match r { Ok(o) => (String::from_utf8_lossy(&o.stdout).into_owned(), o.status.success()), Err(_) => (String::new(), false) }
    };
    let out_file = func_out();
    if !ok && out.is_empty() { let _ = fs::remove_file(&out_file); return 2; }
    let (head, body) = match out.find("\r\n\r\n") { Some(i) => (&out[..i], &out[i+4..]), None => match out.find("\n\n") { Some(i) => (&out[..i], &out[i+2..]), None => (&out[..], "") } };
    let status: i32 = head.lines().next().and_then(|l| l.split_whitespace().nth(1)).and_then(|s| s.parse().ok()).unwrap_or(0);
    if body.is_empty() { let _ = fs::remove_file(&out_file); return 2; }
    let _ = fs::write(&out_file, body.as_bytes());
    if status != 204 { return 2; }
    let low = body.to_lowercase();
    if low.contains("ua3f") || low.contains("fff") { 0 } else { 1 }
}

pub(crate) fn arm() -> bool {
    let mut g = Disguise::new(Config::load());
    g.lg.lan();
    let ok = g.lg.arm();
    if ok { g.verify(); g.report_state("closed", "认证待重新确认，已重建阻断规则"); }
    else {
        g.report_state("error", "无法确认 LAN 阻断规则");
        logf("err", "gate.error", "无法确认 LAN 阻断规则，停止使用校园出口并检查防火墙依赖");
    }
    ok
}
pub(crate) fn arm_dsh(_args: &[String]) -> i32 { if arm() { 0 } else { 1 } }

pub(crate) fn run(args: &[String]) -> i32 {
    let mut d = Disguise::new(Config::load());
    if args.iter().any(|a| a == "-h" || a == "--help") {
        println!("usage: net-guardian.sh gate [run|arm|check|status]");
        return 0;
    }
    match args.first().map(|s| s.as_str()) {
        Some("arm") => { if arm() { 0 } else { 1 } }
        Some("check") => { let mut lg = Gate::default(); lg.lan(); if lg.lan() && lg.check() { 0 } else { 1 } }
        Some("status") => { print!("{}", d.status()); 0 }
        Some("run") | Some("") | None => d.run(),
        _ => { eprintln!("usage: net-guardian.sh gate [run|arm|check|status]"); 64 }
    }
}

fn shell_split(line: &str) -> Vec<String> {
    let mut out = Vec::new(); let mut cur = String::new();
    let (mut s, mut dq, mut esc, mut has) = (false, false, false, false);
    for ch in line.chars() {
        if esc { cur.push(ch); esc = false; has = true; continue; }
        match ch {
            '\\' if !s => { esc = true; has = true; }
            '\'' if !dq => { s = !s; has = true; }
            '"' if !s => { dq = !dq; has = true; }
            ' ' | '\t' if !s && !dq => { if !cur.is_empty() || has { out.push(cur.clone()); cur.clear(); has = false; } }
            _ => { cur.push(ch); has = true; }
        }
    }
    if !cur.is_empty() || has { out.push(cur); }
    out
}
