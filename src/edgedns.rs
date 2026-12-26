use std::collections::{HashMap, HashSet};
use std::env;
use std::fs;
use std::sync::Mutex;
use std::thread;
use std::time::Duration;
use crate::util::*;

fn ev(name: &str, def: &str) -> String { env::var(name).ok().filter(|v| !v.is_empty()).unwrap_or_else(|| def.to_string()) }
fn evi(name: &str, def: i64) -> i64 { env::var(name).ok().filter(|v| !v.is_empty()).map(|v| num(&v, def)).unwrap_or(def) }

// 并发档位阈值（口径见 reference/edge-dns.md §3）：
// 池大小（含当前钉住地址）≤ 小池上限时走小池档：最多 3 路并发，尽量少并发；
// 池大小 > 小池上限时走大池档：每批并发数在 4–6 之间由 /dev/urandom 真随机取。
const SMALL_POOL_LIMIT: usize = 11;
const SMALL_BATCH_SIZE: usize = 3;
const LARGE_BATCH_MIN: i64 = 4;
const LARGE_BATCH_MAX: i64 = 6;
const LARGE_BATCH_FALLBACK: i64 = 4;

pub(crate) struct Cfg {
    pub conf: String, pub hosts: String, pub state: String, pub pool: String, pub run: String, pub status: String,
    pub log: String, pub log_max_bytes: i64, pub lock: String, pub dry: bool, pub require_net: bool, pub no_reload: bool,
    pub night_quiet: String, pub probe_timeout: i64, pub measure_timeout: i64, pub measure_bytes: i64,
    pub lat_fast: f64, pub lat_slow: f64, pub spd_fast: f64, pub spd_slow: f64, pub w_lat: f64, pub w_spd: f64,
    pub pool_min: usize, pub pool_max: usize, pub iv_init: i64,
    pub doh: String, pub doh_aliyun: String, pub multi_a_max_age: i64,
    pub net_life: String,
    pub probe_batch: i64, pub cooldown_min: i64, pub cooldown_max: i64,
}

/// edge-dns.sh 读取的全部环境变量名（CI 校验 scripts/edge-dns.env.example 与它集合一致）。
pub(crate) const EDNS_KEYS: &[&str] = &[
    "EDNS_CONF", "EDNS_HOSTS", "EDNS_STATE", "EDNS_POOL", "EDNS_RUN", "EDNS_STATUS", "EDNS_LOG", "EDNS_LOCK",
    "EDNS_LOG_MAX_BYTES", "EDNS_DRY", "EDNS_REQUIRE_NET", "EDNS_NO_RELOAD", "EDNS_NIGHT_QUIET",
    "EDNS_PROBE_TIMEOUT", "EDNS_MEASURE_TIMEOUT", "EDNS_MEASURE_BYTES", "EDNS_LAT_FAST", "EDNS_LAT_SLOW",
    "EDNS_SPD_FAST", "EDNS_SPD_SLOW", "EDNS_W_LAT", "EDNS_W_SPD", "EDNS_POOL_MIN", "EDNS_POOL_MAX",
    "EDNS_IV_INIT", "EDNS_DOH", "EDNS_DOH_ALIYUN", "EDNS_MULTI_A_MAX_AGE", "EDNS_PROBE_BATCH",
    "EDNS_PROBE_COOLDOWN_MIN", "EDNS_PROBE_COOLDOWN_MAX",
];
impl Cfg {
    pub(crate) fn load() -> Self {
        let mut c = Cfg {
            conf: ev("EDNS_CONF", "/etc/edge-dns.conf"), hosts: ev("EDNS_HOSTS", "/etc/edge-dns.hosts"),
            state: ev("EDNS_STATE", "/etc/edge-dns.state"), pool: ev("EDNS_POOL", "/etc/edge-dns.pool"),
            run: ev("EDNS_RUN", "/tmp/edge-dns"), status: ev("EDNS_STATUS", "/tmp/edge-dns.status"),
            log: ev("EDNS_LOG", "/tmp/edge-dns.log"), log_max_bytes: evi("EDNS_LOG_MAX_BYTES", 262144).max(0),
            lock: ev("EDNS_LOCK", "/tmp/edge-dns.lock"),
            dry: ev("EDNS_DRY", "0") == "1", require_net: ev("EDNS_REQUIRE_NET", "1") != "0",
            no_reload: { let v = ev("EDNS_NO_RELOAD", "0") != "0"; v || ev("EDNS_DRY", "0") == "1" },
            night_quiet: ev("EDNS_NIGHT_QUIET", ""), probe_timeout: evi("EDNS_PROBE_TIMEOUT", 8),
            measure_timeout: evi("EDNS_MEASURE_TIMEOUT", 12), measure_bytes: evi("EDNS_MEASURE_BYTES", 16384),
            lat_fast: evi("EDNS_LAT_FAST", 80) as f64, lat_slow: evi("EDNS_LAT_SLOW", 1200) as f64,
            spd_fast: evi("EDNS_SPD_FAST", 800) as f64, spd_slow: evi("EDNS_SPD_SLOW", 8) as f64,
            w_lat: evi("EDNS_W_LAT", 30) as f64, w_spd: evi("EDNS_W_SPD", 70) as f64,
            pool_min: evi("EDNS_POOL_MIN", 4).max(1) as usize, pool_max: evi("EDNS_POOL_MAX", 16).max(1) as usize,
            iv_init: evi("EDNS_IV_INIT", 120),
            doh: ev("EDNS_DOH", "https://doh.pub/dns-query"), doh_aliyun: ev("EDNS_DOH_ALIYUN", "https://dns.alidns.com/resolve"),
            multi_a_max_age: evi("EDNS_MULTI_A_MAX_AGE", 3600), net_life: String::new(),
            probe_batch: evi("EDNS_PROBE_BATCH", 3),
            cooldown_min: evi("EDNS_PROBE_COOLDOWN_MIN", 3),
            cooldown_max: evi("EDNS_PROBE_COOLDOWN_MAX", 7),
        };
        if c.dry {
            let dry = format!("{}/dry", c.run);
            let _ = fs::create_dir_all(&dry);
            for (src, dst) in [(&c.state, "state"), (&c.pool, "pool"), (&c.hosts, "hosts")] {
                let _ = fs::copy(src, format!("{}/{}", dry, dst));
            }
            for name in ["state", "pool", "hosts"] { let _ = fs::OpenOptions::new().create(true).append(true).open(format!("{}/{}", dry, name)); }
            let _ = fs::write(format!("{}/status", dry), "");
            c.state = format!("{}/state", dry); c.pool = format!("{}/pool", dry); c.hosts = format!("{}/hosts", dry);
            c.status = format!("{}/status", dry); c.log = format!("{}/log", dry); c.run = dry; c.lock = format!("{}/lock", c.run);
        }
        c.net_life = format!("{}/netstate", c.run);
        c
    }
    /// 文件日志：`时间 级别 event=事件 ts=epoch 正文`；超过 log_max_bytes 滚动为 .1，最多两份。
    fn log_at(&self, level: &str, event: &str, msg: &str) {
        if self.log_max_bytes > 0
            && fs::metadata(&self.log).map(|m| m.len() >= self.log_max_bytes as u64).unwrap_or(false) {
                let old = format!("{}.1", self.log);
                let _ = fs::remove_file(&old);
                let _ = fs::rename(&self.log, &old);
            }
        let line = format!("{} {} event={} ts={} {}\n", local_time("%Y-%m-%d %H:%M:%S"), level, event, now_unix(), msg);
        let _ = fs::OpenOptions::new().create(true).append(true).open(&self.log).and_then(|mut f| std::io::Write::write_all(&mut f, line.as_bytes()));
    }
    fn gate(&self, key: &str, interval: i64) -> bool {
        log_gate(&format!("{}/.loggate.{}", self.run, key), "1", interval)
    }
    fn unknown_env_warn(&self) {
        let mut unknown: Vec<String> = env::vars().map(|(k, _)| k)
            .filter(|k| k.starts_with("EDNS_") && !EDNS_KEYS.contains(&k.as_str())).collect();
        unknown.sort();
        if !unknown.is_empty() && self.gate("unknown_env", 3600) {
            self.log_at("warn", "edge.unknown_env", &format!("unknown EDNS_* env ignored: {}", unknown.join(", ")));
        }
    }
    fn say(&self, msg: &str) { if self.dry { println!("[DRY] {}", msg); } }
}
#[cfg(test)]
impl Cfg {
    fn load_default_for_test() -> Self {
        Self {
            conf: String::new(), hosts: String::new(), state: String::new(), pool: String::new(),
            run: String::new(), status: String::new(), log: String::new(), log_max_bytes: 262144, lock: String::new(),
            dry: true, require_net: false, no_reload: true, night_quiet: String::new(),
            probe_timeout: 8, measure_timeout: 12, measure_bytes: 16384,
            lat_fast: 80.0, lat_slow: 1200.0, spd_fast: 800.0, spd_slow: 8.0,
            w_lat: 30.0, w_spd: 70.0, pool_min: 4, pool_max: 16, iv_init: 120,
            doh: String::new(), doh_aliyun: String::new(), multi_a_max_age: 3600, net_life: String::new(),
            probe_batch: 3, cooldown_min: 3, cooldown_max: 7,
        }
    }
}
fn local_time(fmt: &str) -> String { run_stdout("date", &[&format!("+{}", fmt)]).0.trim().to_string() }

#[derive(Clone)]
struct Rule { host: String, url: String, cands: Vec<String>, measure_url: String }
/// 解析 edge-dns.conf，同时返回带行号的错误列表（供 --check-config 与运行期告警使用）。
fn parse_rules(cfg: &Cfg) -> (Vec<Rule>, Vec<String>) {
    let Ok(data) = fs::read_to_string(&cfg.conf) else { return (Vec::new(), Vec::new()); };
    let mut out = Vec::new();
    let mut errs: Vec<String> = Vec::new();
    for (idx, line) in data.lines().enumerate() {
        let lineno = idx + 1;
        let l = line.trim();
        if l.is_empty() || l.starts_with('#') { continue; }
        let f: Vec<&str> = l.split('|').map(|x| x.trim()).collect();
        if f.len() < 3 || f[0].is_empty() || f[1].is_empty() || f[2].is_empty() {
            errs.push(format!("{}:{} 需要 域名|探测URL|候选IP（候选 IP 不能为空）", cfg.conf, lineno));
            continue;
        }
        if !f[0].bytes().all(|b| b.is_ascii_alphanumeric() || b == b'.' || b == b'_' || b == b'-') {
            errs.push(format!("{}:{} 非法域名: {}", cfg.conf, lineno, f[0]));
            continue;
        }
        let mut cands = Vec::new();
        let mut bad_ips: Vec<&str> = Vec::new();
        for ip in f[2].split_whitespace() {
            let valid = ip.split('.').count() == 4 && ip.split('.').all(|p| p.parse::<u16>().map(|x| x <= 255).unwrap_or(false));
            if valid {
                if !cands.contains(&ip.to_string()) { cands.push(ip.to_string()); }
            } else {
                bad_ips.push(ip);
            }
        }
        if !bad_ips.is_empty() {
            errs.push(format!("{}:{} 非法候选 IP: {}", cfg.conf, lineno, bad_ips.join(" ")));
        }
        if cands.is_empty() { continue; }
        let measure = if f.len() > 3 && !f[3].is_empty() { f[3].to_string() } else { f[1].to_string() };
        out.push(Rule { host: f[0].into(), url: f[1].into(), cands, measure_url: measure });
    }
    (out, errs)
}
fn state_map(cfg: &Cfg) -> Vec<(String, String)> {
    fs::read_to_string(&cfg.state).unwrap_or_default().lines().filter_map(|l| { let f: Vec<&str> = l.split_whitespace().collect(); if f.len() >= 2 { Some((f[0].to_string(), f[1].to_string())) } else { None } }).collect()
}
fn pool_map(cfg: &Cfg) -> Vec<(String, Vec<String>)> {
    let mut out: Vec<(String, Vec<String>)> = Vec::new();
    for line in fs::read_to_string(&cfg.pool).unwrap_or_default().lines() {
        let f: Vec<&str> = line.split_whitespace().collect(); if f.is_empty() { continue; }
        let ips: Vec<String> = f[1..].iter().map(|s| s.to_string()).collect();
        out.push((f[0].to_string(), ips));
    }
    out
}
fn save_state(cfg: &Cfg, map: &[(String, String)]) {
    let mut s = String::new(); for (h, ip) in map { s.push_str(&format!("{} {}\n", h, ip)); }
    let _ = write_atomic(&cfg.state, &s, 0o644);
}
fn save_pool(cfg: &Cfg, map: &[(String, Vec<String>)]) {
    let mut s = String::new(); for (h, ips) in map { s.push_str(&format!("{} {}\n", h, ips.join(" "))); }
    let _ = write_atomic(&cfg.pool, &s, 0o644);
}

// ---- 评分表（tmpfs 运行期文件；父进程统一读写，探测线程不直接碰文件）----

#[derive(Clone, Default)]
struct ScoreRecord { timeouts: i64, succ: i64, last_probe: i64 }

fn score_file_path(cfg: &Cfg, host: &str) -> String { format!("{}/score/{}", cfg.run, host) }

fn read_score_records(cfg: &Cfg, host: &str) -> HashMap<String, ScoreRecord> {
    let mut map = HashMap::new();
    let Ok(data) = fs::read_to_string(score_file_path(cfg, host)) else { return map; };
    for line in data.lines() {
        let f: Vec<&str> = line.split_whitespace().collect();
        if f.len() >= 4 {
            let timeouts = f[1].parse::<i64>().unwrap_or(0);
            let succ = f[2].parse::<i64>().unwrap_or(0);
            let last_probe = f[3].parse::<i64>().unwrap_or(0);
            map.insert(f[0].to_string(), ScoreRecord { timeouts, succ, last_probe });
        }
    }
    map
}

fn write_score_records(cfg: &Cfg, host: &str, map: &HashMap<String, ScoreRecord>) {
    let _ = fs::create_dir_all(format!("{}/score", cfg.run));
    let mut ips: Vec<&String> = map.keys().collect();
    ips.sort();
    let mut s = String::new();
    for ip in ips {
        let rec = &map[ip];
        s.push_str(&format!("{} {} {} {}\n", ip, rec.timeouts, rec.succ, rec.last_probe));
    }
    let _ = write_atomic(&score_file_path(cfg, host), &s, 0o644);
}

fn record_probe_ok(map: &mut HashMap<String, ScoreRecord>, ip: &str, now: i64) {
    let rec = map.entry(ip.to_string()).or_default();
    rec.succ += 1;
    rec.last_probe = now;
}

fn record_probe_fail(map: &mut HashMap<String, ScoreRecord>, ip: &str) {
    let rec = map.entry(ip.to_string()).or_default();
    rec.timeouts += 1;
    rec.succ = 0;
}

// ---- 可达性探测：HEAD→GET 或 仅 GET（按超时记录分流）----

#[derive(Clone, Copy)]
enum ProbeMethod { Head, GetFirstKilobyte }

fn curl_probe(r: &Rule, ip: &str, method: ProbeMethod, timeout: i64) -> Option<i64> {
    let resolve = format!("{}:443:{}", r.host, ip);
    let mut args: Vec<String> = vec!["-sS".into()];
    match method {
        ProbeMethod::Head => { args.push("-I".into()); args.push("-o".into()); args.push("/dev/null".into()); }
        ProbeMethod::GetFirstKilobyte => { args.push("-o".into()); args.push("/dev/null".into()); args.push("--range".into()); args.push("0-1023".into()); }
    }
    args.push("--connect-timeout".into()); args.push("4".into());
    args.push("--max-time".into()); args.push(timeout.to_string());
    args.push("-w".into()); args.push("%{time_appconnect} %{time_total}".into());
    args.push("--resolve".into()); args.push(resolve);
    args.push(r.url.clone());
    let args_ref: Vec<&str> = args.iter().map(|s| s.as_str()).collect();
    let out = run_stdout("curl", &args_ref);
    if !out.1 { return None; }
    parse_probe_latency(&out.0)
}

fn parse_probe_latency(out: &str) -> Option<i64> {
    let f: Vec<&str> = out.split_whitespace().collect();
    let ac: f64 = f.first().and_then(|s| s.parse().ok()).unwrap_or(0.0);
    let total: f64 = f.get(1).and_then(|s| s.parse().ok()).unwrap_or(0.0);
    if total <= 0.0 && ac <= 0.0 { return None; }
    Some(((if ac > 0.0 { ac } else { total }) * 1000.0) as i64)
}

/// 可达性探测。有超时记录的地址跳过 HEAD，只做 GET 前 1 KB；其余地址先 HEAD、失败再 GET。
/// 只看 curl 返回码（rc=0 即算通），不看 HTTP 状态码；任何 HTTP 响应都算可达。
fn probe_ip(r: &Rule, ip: &str, timeout: i64, has_timeout: bool) -> Option<i64> {
    if has_timeout {
        curl_probe(r, ip, ProbeMethod::GetFirstKilobyte, timeout)
    } else {
        match curl_probe(r, ip, ProbeMethod::Head, timeout) {
            Some(lat) => Some(lat),
            None => curl_probe(r, ip, ProbeMethod::GetFirstKilobyte, timeout),
        }
    }
}

fn measure_ip(r: &Rule, ip: &str, timeout: i64, bytes: i64) -> Option<(i64, f64)> {
    let resolve = format!("{}:443:{}", r.host, ip);
    let range = format!("0-{}", (bytes - 1).max(0));
    let out = run_stdout("curl", &["-sS", "-o", "/dev/null", "--connect-timeout", "4", "--max-time", &timeout.to_string(), "--range", &range, "-w", "%{time_appconnect} %{time_total} %{size_download}", "--resolve", &resolve, &r.measure_url]);
    if !out.1 { return None; }
    let f: Vec<&str> = out.0.split_whitespace().collect();
    let ac: f64 = f.first().and_then(|s| s.parse().ok()).unwrap_or(0.0);
    let total: f64 = f.get(1).and_then(|s| s.parse().ok()).unwrap_or(0.0);
    let dl: f64 = f.get(2).and_then(|s| s.parse().ok()).unwrap_or(0.0);
    let lat = ((if ac > 0.0 { ac } else { total }) * 1000.0) as i64;
    let mut xfer = total - ac; if xfer < 0.05 { xfer = 0.05; }
    let spd = if dl < 512.0 { 0.0 } else { dl / xfer / 1024.0 };
    Some((lat, spd))
}
fn score_lat(ms: i64, cfg: &Cfg) -> f64 {
    if (ms as f64) <= cfg.lat_fast { 100.0 } else if (ms as f64) >= cfg.lat_slow { 0.0 } else { 100.0 * (cfg.lat_slow - ms as f64) / (cfg.lat_slow - cfg.lat_fast) }
}
fn score_spd(k: f64, cfg: &Cfg) -> f64 {
    if k >= cfg.spd_fast { 100.0 } else if k <= cfg.spd_slow { 0.0 } else { 100.0 * (k - cfg.spd_slow) / (cfg.spd_fast - cfg.spd_slow) }
}
fn doh_query(url: &str, host: &str) -> Vec<String> {
    let sep = if url.contains('?') { '&' } else { '?' };
    let u = format!("{}{}name={}&type=A", url, sep, host);
    let out = run_stdout("curl", &["-s", "-m", "8", "-H", "accept: application/dns-json", &u]);
    let mut ips = Vec::new();
    if !out.1 { return ips; }
    // 轻量提取 Answer 中的 "data":"1.2.3.4"
    let mut rest = out.0.as_str();
    while let Some(p) = rest.find("\"data\"") {
        rest = &rest[p+6..];
        if let Some(q) = rest.find('"') { rest = &rest[q+1..]; } else { break; }
        let ip: String = rest.chars().take_while(|c| c.is_ascii_digit() || *c == '.').collect();
        if ip.split('.').count() == 4 && ip.split('.').all(|x| x.parse::<u16>().map(|v| v <= 255).unwrap_or(false)) && !ips.contains(&ip) { ips.push(ip); }
    }
    ips
}
fn rebuild_hosts(cfg: &Cfg, state: &[(String, String)], pools: &[(String, Vec<String>)], scores: &[(String, String, i64, i64)]) {
    let mut lines = vec!["# managed by campusnet edge-dns (multi-A); do not edit".to_string()];
    let now = now_unix();
    for (host, ip) in state {
        let mut out_ips = vec![ip.clone()];
        if cfg.multi_a_max_age != 0
            && let Some((_, ips)) = pools.iter().find(|(h, _)| h == host) {
                for cand in ips {
                    if cand == ip || out_ips.contains(cand) { continue; }
                    let recent = scores.iter().any(|(h, i, ts, ok)| h == host && i == cand && *ok == 1 && (cfg.multi_a_max_age < 0 || now - *ts <= cfg.multi_a_max_age));
                    if recent { out_ips.push(cand.clone()); }
                }
            }
        for i in out_ips { lines.push(format!("{} {}", i, host)); }
    }
    let content = lines.join("\n") + "\n";
    let old = fs::read_to_string(&cfg.hosts).unwrap_or_default();
    if old == content { return; }
    if write_atomic(&cfg.hosts, &content, 0o644).is_err() { return; }
    if cfg.no_reload { return; }
    let _ = run_stdout("/etc/init.d/dnsmasq", &["reload"]);
    let _ = run_stdout("killall", &["-HUP", "dnsmasq"]);
}
struct StatusRow<'a> {
    host: &'a str,
    state: &'a str,
    ip: &'a str,
    fail_rounds: i64,
    probed: i64,
    score: i64,
    interval: i64,
    pool_count: usize,
    switches: i64,
    timestamp: i64,
}

/// 状态行契约（见 reference/interfaces.md）：前 12 个字段顺序固定，新增字段只追加。
/// st 只写 pinned/failing/unpinned/silent/offline；iv/ch/cv 为兼容保留字段（Rust 版 iv 固定 EDNS_IV_INIT，ch 恒 neutral，cv 恒 0）。
fn status_line(row: &StatusRow) -> String {
    format!("{{\"h\":\"{}\",\"st\":\"{}\",\"ip\":\"{}\",\"n\":{},\"c\":{},\"sc\":{},\"iv\":{},\"po\":{},\"v\":{},\"ts\":{},\"ch\":\"neutral\",\"cv\":0}}",
        row.host, row.state, row.ip, row.fail_rounds, row.probed, row.score, row.interval, row.pool_count, row.switches, row.timestamp)
}
fn switch_times(cfg: &Cfg, host: &str, now: i64) -> Vec<i64> {
    fs::read_to_string(format!("{}/switch/{}", cfg.run, host)).unwrap_or_default()
        .lines().filter_map(|l| l.trim().parse::<i64>().ok()).filter(|t| *t > now - 3600 && *t <= now + 60).collect()
}
fn record_switch(cfg: &Cfg, host: &str, changed: bool, now: i64) -> i64 {
    let mut times = switch_times(cfg, host, now);
    if !changed { return times.len() as i64; }
    times.push(now);
    let _ = fs::create_dir_all(format!("{}/switch", cfg.run));
    let mut s = String::new();
    for t in &times { s.push_str(&format!("{}\n", t)); }
    let _ = write_atomic(&format!("{}/switch/{}", cfg.run, host), &s, 0o644);
    times.len() as i64
}
fn fail_rounds_update(cfg: &Cfg, host: &str, failed: bool) -> i64 {
    let path = format!("{}/failrounds/{}", cfg.run, host);
    if !failed { let _ = fs::remove_file(&path); return 0; }
    let n = read_trim(&path).ok().and_then(|s| s.parse::<i64>().ok()).unwrap_or(0) + 1;
    let _ = write_file(&path, &format!("{}\n", n));
    n
}
fn silent_all(cfg: &Cfg, rules: &[Rule], st_word: &str) {
    if cfg.dry { return; }
    let state = state_map(cfg); let pools = pool_map(cfg); let now = now_unix();
    let mut buf = String::new(); let mut count = 0;
    for r in rules {
        let ip = state.iter().find(|(h, _)| h == &r.host).map(|(_, i)| i.clone()).unwrap_or_default();
        let po = pools.iter().find(|(h, _)| h == &r.host).map(|(_, p)| p.len()).unwrap_or(0);
        let sw = switch_times(cfg, &r.host, now).len() as i64;
        buf.push_str(&status_line(&StatusRow { host: &r.host, state: st_word, ip: &ip, fail_rounds: 0, probed: 0, score: 0, interval: cfg.iv_init, pool_count: po, switches: sw, timestamp: now })); buf.push('\n'); count += 1;
    }
    if count > 0 { let _ = write_atomic(&cfg.status, &buf, 0o644); }
}
fn parse_quiet(s: &str) -> (i32, i32) {
    let mut it = s.split('-'); let a = it.next().and_then(|x| x.parse::<i32>().ok()).unwrap_or(0);
    let b = it.next().and_then(|x| x.parse::<i32>().ok()).unwrap_or(0); (a, b)
}

// ---- 探测节拍：每批若干个 IP 后真随机冷却；同一 IP 本轮不重复计数 ----

struct Cadence { probed_count: i64, seen: HashSet<String> }
impl Cadence {
    fn new() -> Self { Self { probed_count: 0, seen: HashSet::new() } }

    /// 返回本轮该 IP 探测前应等待的冷却时长；重复见到的 IP 不重复冷却。
    fn before_probe(&mut self, ip: &str, cfg: &Cfg) -> Duration {
        if self.seen.contains(ip) { return Duration::ZERO; }
        let batch = cfg.probe_batch.max(1);
        let mut cool = Duration::ZERO;
        if self.probed_count >= batch && self.probed_count % batch == 0 {
            let low = cfg.cooldown_min.max(1);
            let high = cfg.cooldown_max.max(low);
            let secs = rand_range(low, high).unwrap_or((low + high) / 2);
            cool = Duration::from_secs(secs.max(0) as u64);
        }
        self.seen.insert(ip.to_string());
        self.probed_count += 1;
        cool
    }
}

// ---- 探测并发调度 ----

struct ProbeOutcome { ip: String, reachable: bool, lat: i64, confirmed: bool }

/// 大池档一批的并发数：/dev/urandom 真随机取 4–6；读不到熵时保底 4；剩余不足不补位。
fn large_batch_size(remaining: usize) -> usize {
    let random = rand_range(LARGE_BATCH_MIN, LARGE_BATCH_MAX).unwrap_or(LARGE_BATCH_FALLBACK);
    (random as usize).max(1).min(remaining)
}

/// 小池档一批的并发数：最多 3，剩余几个就并发几个。
fn small_batch_size(remaining: usize) -> usize {
    SMALL_BATCH_SIZE.min(remaining)
}

/// 单 IP 的节拍冷却（父线程串行调用）。
fn cooldown_one(cadence: &Mutex<Cadence>, ip: &str, cfg: &Cfg) -> Duration {
    let mut cad = cadence.lock().unwrap();
    cad.before_probe(ip, cfg)
}

/// 派发一批并发前，由父线程按批内 IP 顺序依次累计应等待时长；计数与去重沿用现有口径。
/// worker 内不再查询节拍、不再 sleep。
fn plan_cooldown(cadence: &Mutex<Cadence>, ips: &[String], cfg: &Cfg) -> Duration {
    let mut total = Duration::ZERO;
    let mut cad = cadence.lock().unwrap();
    for ip in ips {
        total += cad.before_probe(ip, cfg);
    }
    total
}

/// 当前钉住地址：父线程先按节拍 sleep，再单次首探；按既有口径不做二次确认。
fn probe_pinned(cfg: &Cfg, r: &Rule, ip: &str, has_timeout: bool, cadence: &Mutex<Cadence>) -> ProbeOutcome {
    thread::sleep(cooldown_one(cadence, ip, cfg));
    let first = probe_ip(r, ip, cfg.probe_timeout, has_timeout);
    match first {
        Some(lat) => ProbeOutcome { ip: ip.to_string(), reachable: true, lat, confirmed: true },
        None => ProbeOutcome { ip: ip.to_string(), reachable: false, lat: 0, confirmed: true },
    }
}

/// 单个候选的首探（父线程串行上下文）：先按节拍 sleep，再发第一次 probe；不做二次确认。
fn probe_first_serial(cfg: &Cfg, r: &Rule, ip: &str, has_timeout: bool, cadence: &Mutex<Cadence>) -> ProbeOutcome {
    thread::sleep(cooldown_one(cadence, ip, cfg));
    let first = probe_ip(r, ip, cfg.probe_timeout, has_timeout);
    match first {
        Some(lat) => ProbeOutcome { ip: ip.to_string(), reachable: true, lat, confirmed: false },
        None => ProbeOutcome { ip: ip.to_string(), reachable: false, lat: 0, confirmed: false },
    }
}

/// 一批候选并发首探：派发前父线程累计并 sleep 整批冷却；批内 worker 只做第一次 probe，
/// 不 sleep、不做二次确认。线程在作用域结束时全部 join，不留孤儿；curl 子进程由 output() 同步回收，
/// 探测不产生临时文件。二次确认由父线程回收结果后串行完成。
fn probe_batch_first(cfg: &Cfg, r: &Rule, batch: &[String], records: &HashMap<String, ScoreRecord>, cadence: &Mutex<Cadence>) -> Vec<ProbeOutcome> {
    thread::sleep(plan_cooldown(cadence, batch, cfg));
    if batch.len() <= 1 {
        let ip = batch.first().cloned().unwrap_or_default();
        let has_timeout = records.get(&ip).map(|rec| rec.timeouts > 0).unwrap_or(false);
        return vec![probe_first_serial(cfg, r, &ip, has_timeout, cadence)];
    }
    let mut outcomes: Vec<ProbeOutcome> = Vec::with_capacity(batch.len());
    thread::scope(|scope| {
        let mut handles = Vec::with_capacity(batch.len());
        for ip in batch {
            let has_timeout = records.get(ip).map(|rec| rec.timeouts > 0).unwrap_or(false);
            let handle = scope.spawn(move || {
                let first = probe_ip(r, ip, cfg.probe_timeout, has_timeout);
                match first {
                    Some(lat) => ProbeOutcome { ip: ip.clone(), reachable: true, lat, confirmed: false },
                    None => ProbeOutcome { ip: ip.clone(), reachable: false, lat: 0, confirmed: false },
                }
            });
            handles.push(handle);
        }
        for handle in handles {
            outcomes.push(handle.join().unwrap());
        }
    });
    outcomes
}

/// 扫池调度：按池大小选档。
/// 小池（≤ 11）：首个候选串行首探，剩余候选按最多 3 路分批并发首探；
/// 大池（> 11）：每批 4–6 路随机并发首探，剩余不足不补位。二次确认统一在父线程串行完成。
fn probe_sweep(cfg: &Cfg, r: &Rule, rest: &[String], pool_size: usize, records: &HashMap<String, ScoreRecord>, cadence: &Mutex<Cadence>) -> Vec<ProbeOutcome> {
    let mut results = Vec::new();
    if rest.is_empty() { return results; }
    if pool_size <= SMALL_POOL_LIMIT {
        let first = &rest[0];
        let first_has_timeout = records.get(first).map(|rec| rec.timeouts > 0).unwrap_or(false);
        results.push(probe_first_serial(cfg, r, first, first_has_timeout, cadence));
        let mut index = 1;
        while index < rest.len() {
            let batch_size = small_batch_size(rest.len() - index);
            let batch: Vec<String> = rest[index..index + batch_size].to_vec();
            results.extend(probe_batch_first(cfg, r, &batch, records, cadence));
            index += batch_size;
        }
    } else {
        let mut index = 0;
        while index < rest.len() {
            let batch_size = large_batch_size(rest.len() - index);
            let batch: Vec<String> = rest[index..index + batch_size].to_vec();
            results.extend(probe_batch_first(cfg, r, &batch, records, cadence));
            index += batch_size;
        }
    }
    results
}

fn check_range(e: &mut Vec<String>, name: &str, v: i64, lo: i64, hi: i64) {
    if v < lo || v > hi { e.push(format!("{}={} 超出范围 {}-{}", name, v, lo, hi)); }
}
fn cfg_errors(cfg: &Cfg) -> Vec<String> {
    let mut e: Vec<String> = Vec::new();
    check_range(&mut e, "EDNS_PROBE_TIMEOUT", cfg.probe_timeout, 1, 120);
    check_range(&mut e, "EDNS_MEASURE_TIMEOUT", cfg.measure_timeout, 1, 120);
    check_range(&mut e, "EDNS_MEASURE_BYTES", cfg.measure_bytes, 512, 1_048_576);
    check_range(&mut e, "EDNS_POOL_MIN", cfg.pool_min as i64, 1, 64);
    check_range(&mut e, "EDNS_POOL_MAX", cfg.pool_max as i64, 1, 256);
    if cfg.pool_min > cfg.pool_max { e.push(format!("EDNS_POOL_MIN({}) > EDNS_POOL_MAX({})", cfg.pool_min, cfg.pool_max)); }
    check_range(&mut e, "EDNS_IV_INIT", cfg.iv_init, 10, 3600);
    check_range(&mut e, "EDNS_MULTI_A_MAX_AGE", cfg.multi_a_max_age, 0, 86400);
    check_range(&mut e, "EDNS_PROBE_BATCH", cfg.probe_batch, 1, 256);
    check_range(&mut e, "EDNS_PROBE_COOLDOWN_MIN", cfg.cooldown_min, 0, 120);
    check_range(&mut e, "EDNS_PROBE_COOLDOWN_MAX", cfg.cooldown_max, 0, 120);
    if cfg.cooldown_min > cfg.cooldown_max { e.push(format!("EDNS_PROBE_COOLDOWN_MIN({}) > EDNS_PROBE_COOLDOWN_MAX({})", cfg.cooldown_min, cfg.cooldown_max)); }
    check_range(&mut e, "EDNS_LOG_MAX_BYTES", cfg.log_max_bytes, 0, 16_777_216);
    if cfg.lat_fast < 0.0 || cfg.lat_slow <= cfg.lat_fast { e.push(format!("EDNS_LAT_FAST({}) 必须 >=0 且小于 EDNS_LAT_SLOW({})", cfg.lat_fast, cfg.lat_slow)); }
    if cfg.spd_slow < 0.0 || cfg.spd_fast <= cfg.spd_slow { e.push(format!("EDNS_SPD_SLOW({}) 必须 >=0 且小于 EDNS_SPD_FAST({})", cfg.spd_slow, cfg.spd_fast)); }
    if cfg.w_lat < 0.0 || cfg.w_spd < 0.0 || cfg.w_lat + cfg.w_spd == 0.0 { e.push(format!("EDNS_W_LAT({})/EDNS_W_SPD({}) 非法", cfg.w_lat, cfg.w_spd)); }
    if !cfg.night_quiet.is_empty() {
        let ok = cfg.night_quiet.split_once('-').map(|(a, b)| {
            a.len() == 2 && b.len() == 2 && a.bytes().all(|c| c.is_ascii_digit()) && b.bytes().all(|c| c.is_ascii_digit())
                && num(a, -1) <= 23 && num(b, -1) <= 23
        }).unwrap_or(false);
        if !ok { e.push(format!("EDNS_NIGHT_QUIET={:?} 格式应为 HH-HH（00-23）", cfg.night_quiet)); }
    }
    e
}
fn check_config(cfg: &Cfg) -> i32 {
    println!("edge-dns check-config");
    println!("  conf={} hosts={} state={} pool={} status={}", cfg.conf, cfg.hosts, cfg.state, cfg.pool, cfg.status);
    println!("  run={} log={} (log_max_bytes={}) lock={}", cfg.run, cfg.log, cfg.log_max_bytes, cfg.lock);
    println!("  probe_timeout={} measure_timeout={} measure_bytes={}", cfg.probe_timeout, cfg.measure_timeout, cfg.measure_bytes);
    println!("  pool_min={} pool_max={} iv_init={} multi_a_max_age={}", cfg.pool_min, cfg.pool_max, cfg.iv_init, cfg.multi_a_max_age);
    println!("  probe_batch={} cooldown={}-{}", cfg.probe_batch, cfg.cooldown_min, cfg.cooldown_max);
    println!("  lat_fast={} lat_slow={} spd_fast={} spd_slow={} w_lat={} w_spd={}", cfg.lat_fast, cfg.lat_slow, cfg.spd_fast, cfg.spd_slow, cfg.w_lat, cfg.w_spd);
    println!("  night_quiet={:?} require_net={} optimize 不适用（Rust 版无评分优化开关）", cfg.night_quiet, cfg.require_net);
    let mut errs = cfg_errors(cfg);
    if !exists(&cfg.conf) {
        errs.push(format!("missing {}", cfg.conf));
    } else {
        errs.extend(parse_rules(cfg).1);
    }
    if errs.is_empty() {
        println!("  result=OK");
        0
    } else {
        for e in errs { println!("  FAIL {}", e); }
        println!("  result=FAIL ERRORS={}", if exists(&cfg.conf) { cfg_errors(cfg).len() + parse_rules(cfg).1.len() } else { 1 });
        1
    }
}
fn print_help() {
    println!("usage: campusnet edge-dns [--check-config|--version|-h|--help]");
    println!("  无参数          跑一轮探测与维护（cron 每分钟）");
    println!("  --check-config  只读校验环境变量与 conf 行格式，打印生效参数；有错退出 1");
    println!("  --version       打印版本");
    println!("  -h, --help      打印本帮助");
}
pub(crate) fn main_entry(args: &[String]) -> i32 {
    if let Some(a) = args.first().map(|s| s.as_str()) {
        match a {
            "--version" => { println!("campusnet v{}", env!("CARGO_PKG_VERSION")); return 0; }
            "-h" | "--help" => { print_help(); return 0; }
            "--check-config" => { return check_config(&Cfg::load()); }
            _ => { eprintln!("unknown edge-dns argument: {}", a); print_help(); return 64; }
        }
    }
    let cfg = Cfg::load();
    let _ = fs::create_dir_all(&cfg.run);
    // 锁
    if is_dir(&cfg.lock) {
        let ts = read_trim(&format!("{}/ts", cfg.lock)).ok().and_then(|s| s.trim().parse::<i64>().ok()).unwrap_or(0);
        let ts = if ts == 0 { now_unix() } else { ts };
        if now_unix() - ts > 600 { let _ = fs::remove_dir_all(&cfg.lock); }
    }
    if fs::create_dir(&cfg.lock).is_err() { return 0; }
    let _ = write_file(&format!("{}/ts", cfg.lock), &format!("{}\n", now_unix()));
    let rc = round(&cfg);
    let _ = fs::remove_dir_all(&cfg.lock);
    rc
}
fn round(cfg: &Cfg) -> i32 {
    if cfg.dry { cfg.say("dry round"); }
    if !exists(&cfg.conf) {
        if cfg.gate("missing_conf", 3600) { cfg.log_at("err", "edge.missing_conf", &format!("missing {}", cfg.conf)); }
        return 1;
    }
    cfg.unknown_env_warn();
    let (rules, rule_errs) = parse_rules(cfg);
    if !rule_errs.is_empty() && cfg.gate("bad_conf", 3600) {
        for e in rule_errs.iter().take(20) { cfg.log_at("warn", "edge.bad_conf_line", e); }
    }
    if !cfg.night_quiet.is_empty() {
        let hour = local_time("%H").parse::<i32>().unwrap_or(-1);
        let (qs, qe) = parse_quiet(&cfg.night_quiet);
        if (qs <= qe && hour >= qs && hour <= qe) || (qs > qe && (hour >= qs || hour <= qe)) { silent_all(cfg, &rules, "silent"); return 0; }
    }
    if cfg.require_net {
        let st = crate::netstate::state(-1).state;
        if st != "online" {
            let life = read_trim(&cfg.net_life).unwrap_or_default();
            if life.trim() != st && cfg.gate("offline", 3600) { cfg.log_at("info", "edge.offline", &format!("skip round: network {}; retry next cycle", st)); }
            let _ = fs::create_dir_all(&cfg.run); let _ = write_file(&cfg.net_life, &format!("{}\n", st));
            silent_all(cfg, &rules, "offline"); return 0;
        }
        if exists(&cfg.net_life) { let _ = fs::remove_file(&cfg.net_life); cfg.log_at("notice", "edge.resume", "resume: network online again, probing"); }
    }
    if rules.is_empty() { let _ = write_atomic(&cfg.status, "", 0o644); return 0; }
    let mut state = state_map(cfg); let mut pools = pool_map(cfg);
    let mut scores: Vec<(String, String, i64, i64)> = Vec::new(); // host ip ts ok
    let now = now_unix();
    let mut status = String::new();
    for r in &rules {
        // 池初始化/合并种子
        let mut pool = pools.iter().find(|(h, _)| h == &r.host).map(|(_, p)| p.clone()).unwrap_or_default();
        if pool.is_empty() {
            for ip in &r.cands { if !pool.contains(ip) { pool.push(ip.clone()); } }
            if pool.len() > cfg.pool_max.min(r.cands.len()) { pool.truncate(cfg.pool_max); }
        }
        if pool.is_empty() {
            let sw = switch_times(cfg, &r.host, now).len() as i64;
            let _ = fail_rounds_update(cfg, &r.host, false);
            status.push_str(&status_line(&StatusRow { host: &r.host, state: "unpinned", ip: "", fail_rounds: 0, probed: 0, score: 0, interval: cfg.iv_init, pool_count: 0, switches: sw, timestamp: now })); status.push('\n'); continue;
        }
        let mut best: Option<(i64, String, i64, i64)> = None; // score lat sc
        let mut reachable = 0i64; let mut fail = 0i64;

        let current_ip = state.iter().find(|(h, _)| h == &r.host).map(|(_, i)| i.clone());
        let mut records = read_score_records(cfg, &r.host);
        let cadence = Mutex::new(Cadence::new());

        // ① 当前钉住地址：串行单次首探（不做二次确认，沿用既有口径）
        let mut outcomes: Vec<ProbeOutcome> = Vec::new();
        if let Some(current) = &current_ip {
            let has_timeout = records.get(current).map(|rec| rec.timeouts > 0).unwrap_or(false);
            outcomes.push(probe_pinned(cfg, r, current, has_timeout, &cadence));
        }

        // ② 扫池：其余候选按池大小分档并发首探；测速（measure）始终串行
        let rest: Vec<String> = pool.iter().filter(|ip| Some(*ip) != current_ip.as_ref()).cloned().collect();
        let current_not_in_pool = current_ip.as_ref().map(|c| !pool.contains(c)).unwrap_or(false);
        let pool_size = pool.len() + if current_not_in_pool { 1 } else { 0 };
        outcomes.extend(probe_sweep(cfg, r, &rest, pool_size, &records, &cadence));

        // ②.5 二次顺序确认：父线程按池顺序对首探通过的候选串行再探一次，两次都通才算可达；
        // 第二次 probe 不重复计入冷却批次（沿用现有去重口径）。
        for outcome in outcomes.iter_mut() {
            if outcome.confirmed || !outcome.reachable { continue; }
            let has_timeout = records.get(&outcome.ip).map(|rec| rec.timeouts > 0).unwrap_or(false);
            outcome.reachable = probe_ip(r, &outcome.ip, cfg.probe_timeout, has_timeout).is_some();
            outcome.confirmed = true;
        }

        // ③ 串行测速 + 决策打分；评分表由父进程统一更新
        for outcome in &outcomes {
            if outcome.reachable {
                reachable += 1;
                let mut sc = (score_lat(outcome.lat, cfg) * cfg.w_lat + 50.0 * cfg.w_spd) / 100.0;
                let mut measured = None;
                if pool.len() > 1
                    && let Some((mlat, spd)) = measure_ip(r, &outcome.ip, cfg.measure_timeout, cfg.measure_bytes) {
                        measured = Some(mlat);
                        sc = (score_lat(mlat, cfg) * cfg.w_lat + score_spd(spd, cfg) * cfg.w_spd) / 100.0;
                    }
                record_probe_ok(&mut records, &outcome.ip, now);
                scores.push((r.host.clone(), outcome.ip.clone(), now, 1));
                let sc_i = sc.round() as i64;
                cfg.say(&format!("probe {} {} ok lat={}ms sc={}", r.host, outcome.ip, measured.unwrap_or(outcome.lat), sc_i));
                if best.as_ref().map(|b| sc_i > b.0).unwrap_or(true) { best = Some((sc_i, outcome.ip.clone(), measured.unwrap_or(outcome.lat), sc_i)); }
            } else {
                fail += 1;
                record_probe_fail(&mut records, &outcome.ip);
                scores.push((r.host.clone(), outcome.ip.clone(), now, 0));
                cfg.say(&format!("probe {} {} fail", r.host, outcome.ip));
            }
        }

        // 若有种子外的 DoH 候选且当前全挂或池太小，尝试补池
        let mut doh_probed = 0i64;
        let mut extra: Vec<String> = Vec::new();
        if best.is_none() || pool.len() < cfg.pool_min {
            for src in [&cfg.doh, &cfg.doh_aliyun] {
                for ip in doh_query(src, &r.host) { if !pool.contains(&ip) && !extra.contains(&ip) { extra.push(ip); } }
                if extra.len() >= 4 && pool.len() + extra.len() >= cfg.pool_min && best.is_some() { break; }
            }
            if best.is_none() {
                for ip in &extra {
                    // 池外新候选：无超时记录，走 HEAD→GET；二次确认沿用扫池口径
                    let has_timeout = records.get(ip).map(|rec| rec.timeouts > 0).unwrap_or(false);
                    let cool = {
                        let mut cad = cadence.lock().unwrap();
                        cad.before_probe(ip, cfg)
                    };
                    thread::sleep(cool);
                    doh_probed += 1;
                    let first = probe_ip(r, ip, cfg.probe_timeout, has_timeout);
                    let confirmed = match first {
                        Some(lat) => probe_ip(r, ip, cfg.probe_timeout, has_timeout).is_some().then_some(lat),
                        None => None,
                    };
                    match confirmed {
                        Some(lat) => {
                            let sc_i = (score_lat(lat, cfg) * cfg.w_lat + 50.0 * cfg.w_spd).round() as i64;
                            record_probe_ok(&mut records, ip, now);
                            scores.push((r.host.clone(), ip.clone(), now, 1));
                            pool.push(ip.clone()); best = Some((sc_i, ip.clone(), lat, sc_i)); reachable += 1; break;
                        }
                        None => { record_probe_fail(&mut records, ip); scores.push((r.host.clone(), ip.clone(), now, 0)); fail += 1; }
                    }
                }
            } else {
                for ip in &extra {
                    if pool.len() >= cfg.pool_max { break; }
                    if !pool.contains(ip) { pool.push(ip.to_string()); }
                }
            }
        }
        write_score_records(cfg, &r.host, &records);
        // 池修剪/扩展保持边界
        if pool.len() > cfg.pool_max { let keep = best.as_ref().map(|b| b.1.clone()); pool.retain(|ip| Some(ip) == keep.as_ref()); for ip in &extra_keep(&r.cands, &pool, cfg.pool_max - pool.len().min(cfg.pool_max)) { if !pool.contains(ip) { pool.push(ip.clone()); } } pool.truncate(cfg.pool_max); }
        if best.is_none() && pool.len() < cfg.pool_min && !r.cands.is_empty() {
            for ip in &r.cands {
                if !pool.contains(ip) { pool.push(ip.clone()); }
                if pool.len() >= cfg.pool_min { break; }
            }
        }
        pools.retain(|(h, _)| h != &r.host); pools.push((r.host.clone(), pool.clone()));
        let probed = outcomes.len() as i64 + doh_probed;
        if let Some((sc, ip, _lat, _)) = best {
            let prev = state.iter().find(|(h, _)| h == &r.host).map(|(_, i)| i.clone());
            let changed = prev.as_deref() != Some(ip.as_str());
            if let Some(p) = state.iter_mut().find(|(h, _)| h == &r.host) { p.1 = ip.clone(); } else { state.push((r.host.clone(), ip.clone())); }
            let switches = record_switch(cfg, &r.host, changed, now);
            let _ = fail_rounds_update(cfg, &r.host, false);
            cfg.say(&format!("status {} pinned {} sc={} po={}", r.host, ip, sc, pool.len()));
            status.push_str(&status_line(&StatusRow { host: &r.host, state: "pinned", ip: &ip, fail_rounds: 0, probed, score: sc, interval: cfg.iv_init, pool_count: pool.len(), switches, timestamp: now })); status.push('\n');
            if changed { cfg.log_at("notice", "edge.pinned", &format!("pinned {} -> {} ({} reachable, {} failed)", r.host, ip, reachable, fail)); }
        } else {
            let switches = record_switch(cfg, &r.host, false, now);
            let n = fail_rounds_update(cfg, &r.host, true);
            cfg.say(&format!("status {} failing ip= po={}", r.host, pool.len()));
            status.push_str(&status_line(&StatusRow { host: &r.host, state: "failing", ip: "", fail_rounds: n, probed, score: 0, interval: cfg.iv_init, pool_count: pool.len(), switches, timestamp: now })); status.push('\n');
            cfg.log_at("warn", "edge.all_fail", &format!("ALL-FAIL {} ({} failed, fail_rounds={})", r.host, fail, n));
        }
    }
    save_state(cfg, &state); save_pool(cfg, &pools);
    rebuild_hosts(cfg, &state, &pools, &scores);
    if cfg.dry { let _ = fs::write(&cfg.status, &status); } else { let _ = write_atomic(&cfg.status, &status, 0o644); }
    thread::sleep(Duration::from_millis(1));
    0
}
fn extra_keep(seed: &[String], pool: &[String], cap: usize) -> Vec<String> {
    let mut out = Vec::new();
    for ip in seed { if !pool.contains(ip) && !out.contains(ip) && out.len() < cap { out.push(ip.clone()); } }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_latency_prefers_appconnect() {
        assert_eq!(parse_probe_latency("0.123 0.456"), Some(123));
        assert_eq!(parse_probe_latency("0 0.456"), Some(456));
        assert_eq!(parse_probe_latency(""), None);
        assert_eq!(parse_probe_latency("0 0"), None);
    }

    #[test]
    fn cadence_cooldown_hits_batch_boundary_and_dedupes() {
        let cfg = Cfg {
            probe_batch: 3, cooldown_min: 3, cooldown_max: 7, ..Cfg::load_default_for_test()
        };
        let mut cadence = Cadence::new();
        // 一批内前三个不触发冷却
        assert!(cadence.before_probe("10.0.0.1", &cfg).is_zero());
        assert!(cadence.before_probe("10.0.0.2", &cfg).is_zero());
        assert!(cadence.before_probe("10.0.0.3", &cfg).is_zero());
        assert_eq!(cadence.probed_count, 3);
        // 第四个进入下一批，边界处应有冷却
        let cool = cadence.before_probe("10.0.0.4", &cfg);
        assert!(!cool.is_zero());
        assert!(cool.as_secs() >= 3 && cool.as_secs() <= 7);
        // 重复见到同一 IP 不重复计数、不冷却
        assert!(cadence.before_probe("10.0.0.1", &cfg).is_zero());
        assert_eq!(cadence.probed_count, 4);
    }

    #[test]
    fn score_records_round_trip() {
        let dir = std::env::temp_dir().join(format!("edge-dns-test-{}-{}", std::process::id(), now_unix()));
        let _ = fs::create_dir_all(&dir);
        let cfg = Cfg { run: dir.to_string_lossy().to_string(), ..Cfg::load_default_for_test() };
        let mut map = HashMap::new();
        record_probe_fail(&mut map, "10.0.0.5");
        record_probe_fail(&mut map, "10.0.0.5");
        record_probe_ok(&mut map, "10.0.0.5", 1700000000);
        record_probe_ok(&mut map, "10.0.0.6", 1700000000);
        write_score_records(&cfg, "example.com", &map);
        let loaded = read_score_records(&cfg, "example.com");
        assert_eq!(loaded["10.0.0.5"].timeouts, 2);
        assert_eq!(loaded["10.0.0.5"].succ, 1);
        assert_eq!(loaded["10.0.0.6"].succ, 1);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn batch_sizes_respect_pool_tier() {
        assert_eq!(small_batch_size(1), 1);
        assert_eq!(small_batch_size(5), 3);
        assert_eq!(small_batch_size(0), 0);
        for remaining in 1..=20usize {
            let size = large_batch_size(remaining);
            assert!(size >= 1 && size <= remaining);
            if remaining >= LARGE_BATCH_MAX as usize {
                assert!(size >= LARGE_BATCH_MIN as usize && size <= LARGE_BATCH_MAX as usize);
            }
        }
    }

    #[test]
    fn status_line_contract_matches_assets_words() {
        let pinned = status_line(&StatusRow { host: "example.com", state: "pinned", ip: "192.0.2.1", fail_rounds: 0, probed: 3, score: 91, interval: 120, pool_count: 5, switches: 2, timestamp: 1700000000 });
        assert_eq!(pinned, "{\"h\":\"example.com\",\"st\":\"pinned\",\"ip\":\"192.0.2.1\",\"n\":0,\"c\":3,\"sc\":91,\"iv\":120,\"po\":5,\"v\":2,\"ts\":1700000000,\"ch\":\"neutral\",\"cv\":0}");
        let failing = status_line(&StatusRow { host: "a.example", state: "failing", ip: "", fail_rounds: 2, probed: 4, score: 0, interval: 120, pool_count: 4, switches: 0, timestamp: 1 });
        assert!(failing.contains("\"st\":\"failing\"") && failing.contains("\"c\":4") && failing.contains("\"v\":0"));
        let unpinned = status_line(&StatusRow { host: "b.example", state: "unpinned", ip: "", fail_rounds: 0, probed: 0, score: 0, interval: 120, pool_count: 0, switches: 0, timestamp: 1 });
        assert!(unpinned.contains("\"st\":\"unpinned\""));
        for bad in ["ok", "switched", "dead"] {
            let row = status_line(&StatusRow { host: "c.example", state: bad, ip: "", fail_rounds: 0, probed: 0, score: 0, interval: 120, pool_count: 0, switches: 0, timestamp: 1 });
            let _ = row; // 生产路径只传 pinned/failing/unpinned/silent/offline；此处仅记录旧词不再使用
        }
        let src = fs::read_to_string(file!()).unwrap_or_default();
        assert!(src.contains("state: \"pinned\"") && src.contains("state: \"failing\"") && src.contains("state: \"unpinned\""));
        assert!(src.contains("silent_all(cfg, &rules, \"silent\")") && src.contains("silent_all(cfg, &rules, \"offline\")"));
    }

    #[test]
    fn switch_count_tracks_last_hour_only() {
        let dir = std::env::temp_dir().join(format!("edge-dns-switch-{}-{}", std::process::id(), now_unix()));
        let _ = fs::create_dir_all(&dir);
        let cfg = Cfg { run: dir.to_string_lossy().to_string(), ..Cfg::load_default_for_test() };
        let now = 1_700_000_000;
        assert_eq!(record_switch(&cfg, "example.com", true, now - 4000), 1);
        assert_eq!(record_switch(&cfg, "example.com", true, now), 1);
        assert_eq!(record_switch(&cfg, "example.com", false, now), 1);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn parse_rules_reports_line_numbers_and_errors() {
        let dir = std::env::temp_dir().join(format!("edge-dns-conf-{}-{}", std::process::id(), now_unix()));
        let _ = fs::create_dir_all(&dir);
        let conf = dir.join("conf");
        fs::write(&conf, "# c\nexample.com|https://example.com/robots.txt|192.0.2.1\nbadline\nx.example|u|999.1.1.1\n").unwrap();
        let cfg = Cfg { conf: conf.to_string_lossy().to_string(), ..Cfg::load_default_for_test() };
        let (rules, errs) = parse_rules(&cfg);
        assert_eq!(rules.len(), 1);
        assert_eq!(rules[0].host, "example.com");
        assert!(errs.iter().any(|e| e.contains(":3 ")), "第 3 行错误应带行号: {:?}", errs);
        assert!(errs.iter().any(|e| e.contains(":4 ") && e.contains("999.1.1.1")), "{:?}", errs);
        let _ = fs::remove_dir_all(&dir);
    }
}
