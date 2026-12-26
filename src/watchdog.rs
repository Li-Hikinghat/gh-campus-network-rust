use std::fs;
use crate::util::*;

const RESTART_GAP: i64 = 600;
const MISS_LIMIT: i64 = 3;
const DEFAULTS: [&str; 6] = [
    "guardian-guard /tmp/guardian-guard.hb 180",
    "diag-log /tmp/diag-log.hb 180",
    "guardian-box /tmp/guardian-box.hb 420",
    "campus-drcom /tmp/campus-drcom.hb 120",
    "guardian-gate /tmp/guardian-gate.hb 180",
    "monitor /tmp/monitor.json 60",
];

pub(crate) struct Runner { pub check: bool, pub verbose: bool, pub conf: String }
impl Runner {
    pub(crate) fn new() -> Self {
        Runner { check: false, verbose: false, conf: env_or("GUARDIAN_CHECK_CONF", "/etc/guardian-check.conf") }
    }
    fn say(&self, level: &str, event: &str, msg: &str) {
        if !self.check { log_msg("guardian-check", level, event, msg); }
        if self.verbose { println!("{}", msg); }
    }
    fn load_service(&self, name: &str) -> Option<String> {
        let payload = format!("{{\"name\":\"{}\"}}", name);
        let (svc, ok) = run_stdout("ubus", &["call", "service", "list", &payload]);
        if !ok || svc.trim().is_empty() { return None; }
        let (_o, ok2) = run_stdout("jsonfilter", &["-s", &svc, "-e", "@"]);
        if !ok2 { return None; }
        Some(svc)
    }
    fn recover(&self, up: i64, name: &str, key: &str, action: &str, reason: &str, instance: &str) {
        let stamp = format!("/tmp/guardian-check.{}.stamp", key);
        if let Ok(last) = read_trim(&stamp) {
            let last = last.trim();
            if !last.is_empty() && !last.is_empty() && last.bytes().all(|b| b.is_ascii_digit()) && last.len() <= 18
                && let Ok(last_n) = last.parse::<i64>()
                    && last_n <= up && up - last_n < RESTART_GAP {
                        self.say("info", "check.cooldown", &format!("{} 仍异常（{}），{}s 前已恢复过，跳过", key, reason, up - last_n));
                        return;
                    }
        }
        if self.check { self.say("info", "check.recover_dry", &format!("{} 需要 {}（{}），仅检查", key, action, reason)); return; }
        self.say("warn", "check.recover", &format!("{} {}：{}", action, key, reason));
        let (_, ok) = run_stdout(&format!("/etc/init.d/{}", name), &[action]);
        if !ok { self.say("warn", "check.recover_failed", &format!("{} {} 失败（rc=1），下轮重试", key, action)); return; }
        let svc = self.load_service(name).unwrap_or_default();
        if svc.is_empty() || service_field(&svc, name, instance, "running") != "true" {
            self.say("warn", "check.unverified", &format!("{} 未确认运行，下轮重试", key)); return;
        }
        let _ = write_file(&stamp, &format!("{}\n", up));
        let _ = fs::remove_file(format!("/tmp/guardian-check.{}.miss", key));
    }
    fn heartbeat_age(&self, up: i64, name: &str, hb: &str, max: i64, pid: &str) -> Option<i64> {
        if name == "monitor" && hb.ends_with("monitor.json") {
            let data = fs::read_to_string(hb).ok()?;
            let pos = data.find("\"up\":")?;
            let rest = &data[pos + 5..];
            let digits: String = rest.chars().take_while(|c| c.is_ascii_digit()).collect();
            if digits.is_empty() { return None; }
            let t = digits.parse::<i64>().ok()?;
            let now = up;
            if t > now + 1 { return None; }
            return Some((now - t).max(0));
        }
        let raw = read_trim(hb).ok()?;
        let t_str = raw.trim();
        if t_str.is_empty() || t_str.len() > 18 || !t_str.bytes().all(|b| b.is_ascii_digit()) { return None; }
        let t = t_str.parse::<i64>().ok()?;
        if t <= 0 { return None; }
        let now = now_unix();
        let mut age = now - t;
        let prev = format!("/tmp/guardian-check.{}.sample", name);
        if let Ok(data) = fs::read_to_string(&prev) {
            let f: Vec<&str> = data.split_whitespace().collect();
            if f.len() >= 4 && f[0].bytes().all(|b| b.is_ascii_digit()) && f[2].bytes().all(|b| b.is_ascii_digit()) && f[3].bytes().all(|b| b.is_ascii_digit())
                && let (Ok(old_up), Ok(old_age), Ok(old_now)) = (f[0].parse::<i64>(), f[2].parse::<i64>(), f[3].parse::<i64>())
                    && up >= old_up {
                        let elapsed = up - old_up;
                        if f[1] == t_str { age = old_age + elapsed; }
                        else if now - old_now - elapsed > 5 && age > max { age = 0; }
                    }
        }
        if age > max && !pid.is_empty() && pid.bytes().all(|b| b.is_ascii_digit())
            && let Ok(pidn) = pid.parse::<i32>()
                && let Ok(start) = proc_start_ticks(pidn)
                    && up - start / 100 <= max { age = 0; }
        let age = age.max(0);
        if !self.check { let _ = write_file(&prev, &format!("{} {} {} {}\n", up, t_str, age, now)); }
        Some(age)
    }
    fn has_rc_link(&self, name: &str) -> bool {
        let Ok(rd) = fs::read_dir("/etc/rc.d") else { return false; };
        for e in rd.flatten() {
            let n = e.file_name().to_string_lossy().into_owned();
            if let Some(rest) = n.strip_prefix('S') {
                let digits = rest.bytes().take_while(|b| b.is_ascii_digit()).count();
                if digits >= 1 && &rest[digits..] == name { return true; }
            }
        }
        false
    }
    fn check_one(&self, up: i64, name: &str, hb: &str, max: i64) {
        if name.is_empty() || !name.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'.' || b == b'-') { return; }
        if max < 0 { self.say("warn", "check.config_invalid", &format!("{} 心跳阈值无效", name)); return; }
        if !self.has_rc_link(name) { return; }
        if name == "campus-drcom" && uci_enabled("campus-drcom.main.enabled") == Some(false) { return; }
        if name == "monitor" && exists(&crate::langate::monitor_stopped()) { return; }
        let svc = match self.load_service(name) { Some(s) => s, None => { self.say("warn", "check.unreadable", &format!("{} 无法读取 procd 状态，跳过", name)); return; } };
        let mut instance = "instance1";
        let mut running = service_field(&svc, name, instance, "running");
        if running.is_empty() { instance = "main"; running = service_field(&svc, name, instance, "running"); }
        if running != "true" {
            if running.is_empty() { instance = "instance1"; }
            self.recover(up, name, name, "restart", "主进程不在", instance); return;
        }
        let pid = service_field(&svc, name, instance, "pid");
        let miss = format!("/tmp/guardian-check.{}.miss", name);
        if let Some(age) = self.heartbeat_age(up, name, hb, max, &pid) {
            if !self.check { let _ = fs::remove_file(&miss); }
            if age > max { self.recover(up, name, name, "restart", &format!("心跳 {}s 超过 {}s", age, max), instance); return; }
            if self.verbose { self.say("info", "check.heartbeat_ok", &format!("{} 主进程运行中，心跳 {}s", name, age)); }
        } else {
            let count = read_trim(&miss).ok().and_then(|s| s.parse::<i64>().ok()).unwrap_or(0) + 1;
            if !self.check { let _ = write_file(&miss, &format!("{}\n", count)); }
            if count >= MISS_LIMIT { self.recover(up, name, name, "restart", &format!("连续 {} 轮无有效心跳", count), instance); return; }
            if self.verbose { self.say("info", "check.miss", &format!("{} 无有效心跳（{}/{}）", name, count, MISS_LIMIT)); }
        }
        if name == "guardian-gate" && service_field(&svc, name, "jump", "running") == "false"
            && !exists(&crate::langate::monitor_stopped()) && non_empty_file("/www/monitor/index.html")
            && is_executable("/www/cgi-bin/monitor") && is_executable("/usr/libexec/monitor-jump/jump") {
            self.recover(up, name, &format!("{}.jump", name), "reload", "跳转进程不在", "jump");
        }
    }
    pub(crate) fn run(&self) -> i32 {
        let up = match uptime_seconds() { Ok(v) if v >= 0 => v, _ => { self.say("warn", "check.skip", "缺少 uptime 或 jsonfilter，本轮跳过"); return 1; } };
        if !look_path("jsonfilter") { self.say("warn", "check.skip", "缺少 uptime 或 jsonfilter，本轮跳过"); return 1; }
        let lines: Vec<String> = match fs::read_to_string(&self.conf) {
            Ok(s) if !s.is_empty() => s.trim_end_matches('\n').split('\n').map(|x| x.to_string()).collect(),
            _ => DEFAULTS.iter().map(|x| x.to_string()).collect(),
        };
        let mut idx = 0usize;
        for line in lines {
            idx += 1;
            let f: Vec<&str> = line.split_whitespace().collect();
            if f.is_empty() || f[0].starts_with('#') { continue; }
            let name = f[0];
            let hb = if f.len() > 1 { f[1] } else { "" };
            let max = if f.len() > 2 && !f[2].is_empty() {
                let raw = f[2];
                let ok = raw.strip_prefix('-').unwrap_or(raw);
                let parsed = if !ok.is_empty() && ok.bytes().all(|b| b.is_ascii_digit()) { raw.parse::<i64>().ok() } else { None };
                match parsed {
                    Some(v) => v,
                    None => {
                        self.say("warn", "check.config_invalid", &format!("{}:{} 心跳阈值无效（{}），使用默认 300s", self.conf, idx, raw));
                        300
                    }
                }
            } else { 300 };
            self.check_one(up, name, hb, max);
        }
        0
    }
}
