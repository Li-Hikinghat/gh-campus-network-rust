use std::env;
use std::fs;
use std::process::Command;
use std::thread;
use std::time::Duration;
use crate::util::*;

pub(crate) const DEFAULT_URL: &str = "http://connect.rom.miui.com/generate_204";

pub(crate) fn cache_path() -> String {
    env_or("WAN_PROBE_CACHE", "/tmp/wan-probe.cache")
}
pub(crate) fn urls() -> Vec<String> {
    let mut p = uci_get("wan-probe.main.check_url").unwrap_or_default();
    let f = uci_get("wan-probe.main.check_url_fallback").unwrap_or_default();
    if p.is_empty() { p = DEFAULT_URL.to_string(); }
    if f.is_empty() { vec![p] } else { vec![p, f] }
}
fn all_digits(s: &str) -> bool { !s.is_empty() && s.bytes().all(|b| b.is_ascii_digit()) }
pub(crate) fn cache_get(path: &str, key: &str, ttl: i64) -> Option<String> {
    let data = fs::read_to_string(path).ok()?;
    let line = data.split('\n').next().unwrap_or("");
    let parts: Vec<&str> = line.splitn(3, '|').collect();
    if parts.len() != 3 { return None; }
    let (ts, url, code) = (parts[0], parts[1], parts[2]);
    if !all_digits(ts) || url != key || code.is_empty() { return None; }
    let tsn: i64 = ts.parse().ok()?;
    if now_unix() - tsn > ttl { return None; }
    Some(code.to_string())
}
pub(crate) fn cache_age(path: &str) -> Option<i64> {
    let data = fs::read_to_string(path).ok()?;
    let line = data.split('\n').next().unwrap_or("");
    let first = line.split('|').next().unwrap_or("");
    if !all_digits(first) { return None; }
    let tsn: i64 = first.parse().ok()?;
    Some(now_unix() - tsn)
}
fn probe_one(url: &str, timeout: i64, bind_dev: &str) -> String {
    let t = if timeout <= 0 { 6 } else { timeout }.to_string();
    let mut cmd = Command::new("curl");
    cmd.args(["-q", "-4"]);
    if !bind_dev.is_empty() { cmd.args(["--interface", bind_dev]); }
    cmd.args(["--noproxy", "*", "-s", "-m", &t, "-o", "/dev/null", "-w", "%{http_code}", url]);
    match cmd.output() {
        Ok(o) => {
            let c = String::from_utf8_lossy(&o.stdout).trim().to_string();
            if c.is_empty() { "000".to_string() } else { c }
        }
        Err(_) => "000".to_string(),
    }
}
fn finish_run(path: &str, first: &str, last: &str) -> String {
    let data = format!("{}|{}|{}\n", now_unix(), first, last);
    let _ = write_atomic(path, &data, 0o600);
    last.to_string()
}
pub(crate) fn run_fallback(path: &str, urls: &[String], timeout: i64, bind_dev: &str) -> Option<String> {
    let joined = urls.join(" ");
    let f: Vec<&str> = joined.split_whitespace().collect();
    if f.is_empty() { return None; }
    let first = f[0];
    let mut last = "000".to_string();
    for u in f {
        let c = probe_one(u, timeout, bind_dev);
        match c.as_str() {
            "204" => return Some(finish_run(path, first, "204")),
            "302" | "200" => return Some(finish_run(path, first, &c)),
            _ => last = c,
        }
    }
    Some(finish_run(path, first, &last))
}
pub(crate) fn shared(path: &str, urls: &[String], timeout: i64, ttl: i64) -> String {
    let joined = urls.join(" ");
    let f: Vec<&str> = joined.split_whitespace().collect();
    if f.is_empty() { return String::new(); }
    let key = f[0];
    if let Some(c) = cache_get(path, key, ttl) { return c; }
    run_fallback(path, urls, timeout, "").unwrap_or_default()
}

#[derive(Clone, Default)]
pub(crate) struct ResultState { pub state: String, pub code: String, pub age: String, pub source: String }
impl ResultState {
    pub(crate) fn json(&self) -> String {
        let st = if self.state.is_empty() { "unknown" } else { &self.state };
        format!("{{\"state\":\"{}\",\"code\":\"{}\",\"age\":\"{}\",\"source\":\"{}\"}}", st, self.code, self.age, self.source)
    }
}
pub(crate) fn classify(code: &str) -> String {
    match code {
        "204" => "online".into(), "302" | "200" => "captive".into(), "noroute" => "offline".into(),
        "" => "unknown".into(), _ => "offline".into(),
    }
}
pub(crate) fn net_cache_path() -> String {
    if let Ok(v) = env::var("NET_STATE_CACHE") && !v.is_empty() { return v; }
    cache_path()
}
pub(crate) fn guard_path() -> String { env_or("NET_STATE_GUARD", &env_or("GUARD_STATE", "/tmp/guardian-guard.state")) }
fn guard_word() -> String {
    let p = guard_path();
    match fs::read_to_string(&p) { Ok(s) if !s.is_empty() => s.replace(['\r','\n'], ""), _ => String::new() }
}
pub(crate) fn state(ttl_override: i64) -> ResultState {
    let mut res = ResultState::default();
    let cache = net_cache_path();
    if look_path("ip") {
        let (out, _) = run_stdout("ip", &["route", "show", "default"]);
        if out.trim().is_empty() {
            res.state = "offline".into(); res.code = "noroute".into(); res.source = "route".into();
            return res;
        }
    }
    let us = urls();
    let key = us.first().and_then(|s| s.split_whitespace().next()).unwrap_or("").to_string();
    let ttl = if ttl_override >= 0 { ttl_override } else { num(&env_or("NET_STATE_TTL", "40"), 40) };
    let mut code = String::new();
    let mut source = String::new();
    if !key.is_empty()
        && let Some(c) = cache_get(&cache, &key, ttl) { code = c; source = "cache".into(); }
    if code.is_empty() {
        if us.is_empty() || us.join(" ").trim().is_empty() {
            res.state = "unknown".into(); res.source = "nourl".into(); return res;
        }
        let timeout = num(&env_or("NET_STATE_TIMEOUT", "6"), 6);
        code = shared(&cache, &us, timeout, 0);
        source = "probe".into();
        if code.is_empty() { code = "000".into(); }
    }
    res.code = code.clone();
    res.source = source.clone();
    res.state = classify(&code);
    if let Some(a) = cache_age(&cache) { res.age = a.to_string(); }
    if res.state != "online" {
        let w = guard_word();
        if !w.is_empty() {
            res.state = if w == "curfew" { "curfew".into() } else { "offline".into() };
            res.source.push_str("+guard");
        }
    }
    res
}
pub(crate) fn exit_code(state: &str) -> i32 {
    match state { "online" => 0, "offline" => 1, "captive" => 2, "curfew" => 4, _ => 3 }
}
pub(crate) fn wait(want: &str, timeout_sec: i64, gap: i64) -> (ResultState, bool) {
    let to = if timeout_sec <= 0 { 60 } else { timeout_sec };
    let g = if gap <= 0 { 5 } else { gap };
    let deadline = now_unix() + to;
    loop {
        let r = state(-1);
        if r.state == want { return (r, true); }
        if now_unix() >= deadline { return (r, false); }
        thread::sleep(Duration::from_secs(g as u64));
    }
}
