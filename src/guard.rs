use std::env;
use std::fs;
use std::process::Command;
use std::thread;
use std::time::Duration;
use crate::util::*;
use crate::{langate, netstate};

pub(crate) const CHECK_HOST: &str = "connect.rom.miui.com";
pub(crate) const CHECK_PATH: &str = "/generate_204";
pub(crate) const STATE_PATH: &str = "/tmp/guardian-guard.state";
pub(crate) const HB_PATH: &str = "/tmp/guardian-guard.hb";
pub(crate) const CURFEW_STAMP: &str = "/tmp/guardian-guard.curfew.stamp";
pub(crate) const BLOCKED_FILE: &str = "/tmp/guardian-guard.blocked";
pub(crate) const DEAD_LIMIT: i32 = 3;
pub(crate) const AUTH_COOLDOWN: i64 = 180;

#[derive(Clone)]
pub(crate) struct Options {
    pub ok_min: i32, pub ok_max: i32, pub fast_min: i32, pub fast_max: i32, pub deg_min: i32, pub deg_max: i32,
    pub dead_limit: i32, pub auth_cooldown: i64, pub portal_timeout: i32, pub portal_check_gap: i64, pub curfew_hold: i64,
    pub probe_urls: Vec<String>, pub portal_url: String, pub state_path: String, pub hb_path: String, pub curfew_stamp: String,
    pub blocked_path: String,
}
fn envint(name: &str, def: i32) -> i32 {
    let Ok(raw) = env::var(name) else { return def; };
    let t = raw.trim();
    if t.is_empty() { return def; }
    let digits = t.strip_prefix('-').unwrap_or(t);
    if digits.is_empty() || !digits.bytes().all(|b| b.is_ascii_digit()) {
        log_msg("guardian-guard", "warn", "guard.config_invalid", &format!("{}={:?} 不是整数，使用默认值 {}", name, raw, def));
        return def;
    }
    t.parse::<i32>().unwrap_or(def)
}
impl Options {
    pub(crate) fn load() -> Self {
        let mut urls = netstate::urls();
        if urls.is_empty() { urls = vec![format!("http://{}{}", CHECK_HOST, CHECK_PATH)]; }
        let portal = uci_get_def("campus-drcom.main.portal", "http://1.1.1.1:8888");
        let portal_url = format!("{}/", portal.trim_end_matches('/'));
        Options {
            ok_min: envint("GUARDIAN_GUARD_OK_MIN", 12), ok_max: envint("GUARDIAN_GUARD_OK_MAX", 28),
            fast_min: envint("GUARDIAN_GUARD_FAST_MIN", 5), fast_max: envint("GUARDIAN_GUARD_FAST_MAX", 10),
            deg_min: envint("GUARDIAN_GUARD_DEG_MIN", 20), deg_max: envint("GUARDIAN_GUARD_DEG_MAX", 40),
            dead_limit: DEAD_LIMIT, auth_cooldown: AUTH_COOLDOWN,
            portal_timeout: envint("GUARDIAN_GUARD_PORTAL_TIMEOUT", 5), portal_check_gap: envint("GUARDIAN_GUARD_PORTAL_CHECK_GAP", 60) as i64,
            curfew_hold: envint("GUARDIAN_GUARD_CURFEW_HOLD", 1800) as i64, probe_urls: urls, portal_url,
            state_path: env_or("GUARD_STATE", STATE_PATH), hb_path: env_or("GUARD_HB", HB_PATH),
            curfew_stamp: env_or("GUARD_CURFEW_STAMP", CURFEW_STAMP), blocked_path: env_or("GUARD_BLOCKED_FILE", BLOCKED_FILE),
        }
    }
}
fn logf(level: &str, event: &str, msg: &str) { log_msg("guardian-guard", level, event, msg); }

pub(crate) struct Guard {
    pub opt: Options, dead: i32, degraded: bool, state_word: String,
    last_auth: i64, last_portal_check: i64, portal_state: String, portal_fresh: bool,
    code: String, uplink: String,
}
pub(crate) fn portal_alive(portal_url: &str, timeout_sec: i32, device: &str) -> bool {
    let t = if timeout_sec <= 0 { 5 } else { timeout_sec }.to_string();
    let mut cmd = Command::new("curl");
    cmd.args(["-q", "-4", "--noproxy", "*", "-s", "-m", &t, "-o", "/dev/null"]);
    if !device.is_empty() { cmd.args(["--interface", device]); }
    cmd.arg(portal_url);
    match cmd.output() { Ok(o) => o.status.success(), Err(_) => false }
}
fn default_run_once() {
    let exe = env::current_exe().ok();
    if let Some(exe) = exe {
        let _ = Command::new(exe).args(["campus-drcom", "once"]).stdout(std::process::Stdio::null()).stderr(std::process::Stdio::null()).status();
        return;
    }
    if fs::metadata("/usr/libexec/campus-drcom.sh").map(|m| !m.is_dir()).unwrap_or(false) {
        let _ = Command::new("/usr/libexec/campus-drcom.sh").args(["once"]).stdout(std::process::Stdio::null()).stderr(std::process::Stdio::null()).status();
    }
}
fn uptime() -> i64 { uptime_seconds().unwrap_or(0) }
fn write_uptime(path: &str) { let _ = write_file(path, &format!("{}\n", uptime())); }

impl Guard {
    pub(crate) fn new(opt: Options) -> Self {
        Guard { opt, dead: 0, degraded: false, state_word: String::new(), last_auth: 0, last_portal_check: 0,
            portal_state: "unknown".into(), portal_fresh: false, code: String::new(), uplink: String::new() }
    }
    pub(crate) fn next_gap(&self) -> i32 {
        let (mut min, mut max) = (self.opt.ok_min, self.opt.ok_max);
        if self.degraded { min = self.opt.deg_min; max = self.opt.deg_max; }
        else if self.dead > 0 { min = self.opt.fast_min; max = self.opt.fast_max; }
        match rand_range(min as i64, max as i64) {
            Some(v) => v as i32,
            None => {
                if log_gate("/tmp/guardian-guard.rnd-gate", "fallback", 3600) {
                    logf("warn", "guard.random_fallback", "熵源不可用，退化为固定节拍");
                }
                min
            }
        }
    }
    fn portal_reach(&mut self, device: &str) {
        let now = now_unix();
        self.portal_fresh = false;
        if self.last_portal_check != 0 && now - self.last_portal_check < self.opt.portal_check_gap { return; }
        self.last_portal_check = now; self.portal_fresh = true;
        self.portal_state = if portal_alive(&self.opt.portal_url, self.opt.portal_timeout, device) { "alive".into() } else { "dead".into() };
    }
    fn curfew_hold_active(&self) -> bool {
        let Ok(data) = fs::read_to_string(&self.opt.curfew_stamp) else { return false; };
        let s = data.trim();
        if s.is_empty() || !s.bytes().all(|b| b.is_ascii_digit()) { return false; }
        let Ok(stamp) = s.parse::<i64>() else { return false; };
        let now = uptime();
        if stamp > now { return false; }
        now - stamp < self.opt.curfew_hold
    }
    fn clear_mark(&mut self) {
        self.degraded = false; self.state_word.clear();
        let _ = fs::remove_file(&self.opt.state_path); let _ = fs::remove_file(&self.opt.curfew_stamp);
    }
    fn mark_failure(&mut self, device: &str, probe_code: &str) {
        let mut word = "degraded";
        self.portal_fresh = false;
        if (probe_code == "000" || probe_code.is_empty())
            && !device.is_empty() {
                self.portal_reach(device);
                if self.portal_state == "alive" { word = "curfew"; }
            }
        if !self.degraded || self.state_word != word {
            self.degraded = true; self.state_word = word.into();
            let _ = write_file(&self.opt.state_path, &format!("{}\n", word));
            let code_str = if probe_code.is_empty() { "timeout" } else { probe_code };
            if word == "curfew" {
                write_uptime(&self.opt.curfew_stamp);
                logf("warn", "guard.curfew", &format!("CURFEW: portal still answers but uplink does not (probe={}); re-login cannot fix this, keep probing", code_str));
            } else {
                let _ = fs::remove_file(&self.opt.curfew_stamp);
                logf("warn", "guard.degraded", &format!("DEGRADED: campus uplink unreachable (probe={}); routes untouched, keep probing", code_str));
            }
            return;
        }
        if word == "curfew" && self.portal_fresh { write_uptime(&self.opt.curfew_stamp); }
    }
    fn probe_campus(&mut self, lg: &langate::Gate) -> (String, String) {
        let Some(up) = lg.uplink() else { let _ = lg.revoke(); return ("noroute".into(), String::new()); };
        if !lg.can_auth() { let _ = lg.revoke(); return ("blocked".into(), up); }
        let epoch = read_trim(&langate::epoch_file()).unwrap_or_default().trim().to_string();
        let dev = up.split_whitespace().next().unwrap_or("").to_string();
        let code = netstate::run_fallback(&netstate::cache_path(), &self.opt.probe_urls, 6, &dev).unwrap_or_default();
        let code = if code.is_empty() { "000".into() } else { code };
        let _ = lg.publish(&code, &up, &epoch);
        (code, up)
    }
    fn attempt_auth(&mut self, lg: &langate::Gate) {
        if !lg.can_auth() { return; }
        let now = now_unix();
        if now - self.last_auth < self.opt.auth_cooldown { return; }
        self.last_auth = now;
        logf("info", "guard.nudge_auth", "campus line alive but blocked -> asking keeper to authenticate");
        default_run_once();
    }
    fn clear_blocked(&mut self) {
        if exists(&self.opt.blocked_path) {
            let _ = fs::remove_file(&self.opt.blocked_path);
            logf("notice", "guard.unblocked", "认证阻断解除，恢复看门狗正常运行");
        }
    }
    pub(crate) fn step(&mut self, lg: &langate::Gate) {
        let _ = write_atomic(&self.opt.hb_path, &format!("{}\n", now_unix()), 0o644);
        let (code, uplink) = self.probe_campus(lg);
        self.code = code.clone(); self.uplink = uplink.clone();
        match code.as_str() {
            "blocked" => {
                let reason = lg.auth_block_reason();
                let prev = read_trim(&self.opt.blocked_path).unwrap_or_default();
                if prev.trim() != reason {
                    let _ = write_file(&self.opt.blocked_path, &format!("{}\n", reason));
                    logf("warn", "guard.blocked", &format!("认证被阻止（{}），出口看门狗暂停工作", reason));
                }
                thread::sleep(Duration::from_secs(3)); return;
            }
            _ => self.clear_blocked(),
        }
        match code.as_str() {
            "204" => {
                self.dead = 0;
                if self.degraded { self.clear_mark(); logf("notice", "guard.recovered", "RECOVERED: campus uplink answers again (probe 204)"); }
            }
            "302" | "200" => {
                self.dead = 0;
                if self.degraded {
                    if self.state_word == "curfew" && self.curfew_hold_active() { /* hold */ }
                    else {
                        self.clear_mark();
                        logf("notice", "guard.recovered", &format!("RECOVERED: line answers (probe {}), portal blocks again -> nudge keeper", code));
                        self.attempt_auth(lg);
                    }
                }
            }
            _ => {
                self.dead += 1;
                let code_str = if code.is_empty() { "timeout".to_string() } else { code.clone() };
                if self.dead <= self.opt.dead_limit { logf("info", "guard.strike", &format!("probe={} strike {}/{}", code_str, self.dead, self.opt.dead_limit)); }
                if self.dead >= self.opt.dead_limit {
                    let device = uplink.split_whitespace().next().unwrap_or("");
                    self.mark_failure(device, &code);
                }
            }
        }
        let gap = self.next_gap();
        thread::sleep(Duration::from_secs(gap.max(0) as u64));
    }
    pub(crate) fn run(&mut self) -> i32 {
        let lg = langate::Gate::default(); let _ = lg.revoke();
        logf("notice", "guard.started", &format!("started on {} (gap {}-{}s random, {}-{}s while failing, {}-{}s when degraded; {} strikes -> DEGRADED or CURFEW, route changes disabled)",
            langate::device("campus"), self.opt.ok_min, self.opt.ok_max, self.opt.fast_min, self.opt.fast_max, self.opt.deg_min, self.opt.deg_max, self.opt.dead_limit));
        if let Ok(m) = fs::metadata(&self.opt.state_path)
            && !m.is_dir() {
                self.degraded = true;
                let data = fs::read_to_string(&self.opt.state_path).unwrap_or_default().replace(['\r', '\n'], "");
                let word = if data == "curfew" || data == "degraded" { data } else { "degraded".into() };
                self.state_word = word;
                logf("info", "guard.started_marked", &format!("started in marked state ({}, stale {} from before restart), will keep probing", self.state_word, self.opt.state_path));
            }
        loop { self.step(&lg); }
    }
}
