use std::env;
use std::fs;
use std::thread;
use std::time::Duration;
use crate::util::*;

fn ev(name: &str, def: &str) -> String { env::var(name).ok().filter(|v| !v.is_empty()).unwrap_or_else(|| def.to_string()) }
fn evi(name: &str, def: i64) -> i64 { env::var(name).ok().filter(|v| !v.is_empty()).map(|v| num(&v, def)).unwrap_or(def) }

pub struct Cfg {
    pub conf: String, pub hosts: String, pub state: String, pub pool: String, pub run: String, pub status: String,
    pub log: String, pub lock: String, pub dry: bool, pub require_net: bool, pub no_reload: bool,
    pub night_quiet: String, pub probe_timeout: i64, pub measure_timeout: i64, pub measure_bytes: i64,
    pub lat_fast: f64, pub lat_slow: f64, pub spd_fast: f64, pub spd_slow: f64, pub w_lat: f64, pub w_spd: f64,
    pub pool_min: usize, pub pool_max: usize, pub iv_init: i64,
    pub doh: String, pub doh_aliyun: String, pub multi_a_max_age: i64,
    pub net_life: String,
}
impl Cfg {
    pub fn load() -> Self {
        let mut c = Cfg {
            conf: ev("EDNS_CONF", "/etc/edge-dns.conf"), hosts: ev("EDNS_HOSTS", "/etc/edge-dns.hosts"),
            state: ev("EDNS_STATE", "/etc/edge-dns.state"), pool: ev("EDNS_POOL", "/etc/edge-dns.pool"),
            run: ev("EDNS_RUN", "/tmp/edge-dns"), status: ev("EDNS_STATUS", "/tmp/edge-dns.status"),
            log: ev("EDNS_LOG", "/tmp/edge-dns.log"), lock: ev("EDNS_LOCK", "/tmp/edge-dns.lock"),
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
    fn log(&self, msg: &str) {
        let line = format!("[{}] {}\n", local_time("%Y-%m-%d %H:%M:%S"), msg);
        let _ = fs::OpenOptions::new().create(true).append(true).open(&self.log).and_then(|mut f| std::io::Write::write_all(&mut f, line.as_bytes()));
        if self.dry { println!("[DRY] {}", msg); }
    }
    fn say(&self, msg: &str) { if self.dry { println!("[DRY] {}", msg); } }
}
fn local_time(fmt: &str) -> String { run_stdout("date", &[&format!("+{}", fmt)]).0.trim().to_string() }

#[derive(Clone)]
struct Rule { host: String, url: String, cands: Vec<String>, measure_url: String }
fn read_rules(cfg: &Cfg) -> Vec<Rule> {
    let Ok(data) = fs::read_to_string(&cfg.conf) else { return Vec::new(); };
    let mut out = Vec::new();
    for line in data.lines() {
        let l = line.trim();
        if l.is_empty() || l.starts_with('#') { continue; }
        let f: Vec<&str> = l.split('|').map(|x| x.trim()).collect();
        if f.len() < 3 || f[0].is_empty() || f[1].is_empty() || f[2].is_empty() { continue; }
        if !f[0].bytes().all(|b| b.is_ascii_alphanumeric() || b == b'.' || b == b'_' || b == b'-') { continue; }
        let mut cands = Vec::new();
        for ip in f[2].split_whitespace() {
            if ip.split('.').count() == 4 && ip.split('.').all(|p| p.parse::<u16>().map(|x| x <= 255).unwrap_or(false)) && !cands.contains(&ip.to_string()) { cands.push(ip.to_string()); }
        }
        if cands.is_empty() { continue; }
        let measure = if f.len() > 3 && !f[3].is_empty() { f[3].to_string() } else { f[1].to_string() };
        out.push(Rule { host: f[0].into(), url: f[1].into(), cands, measure_url: measure });
    }
    out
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

fn probe_ip(r: &Rule, ip: &str, timeout: i64) -> Option<i64> {
    let resolve = format!("{}:443:{}", r.host, ip);
    let out = run_stdout("curl", &["-sS", "-I", "-o", "/dev/null", "--connect-timeout", "4", "--max-time", &timeout.to_string(), "-w", "%{time_appconnect} %{time_total}", "--resolve", &resolve, &r.url]);
    if !out.1 { return None; }
    let f: Vec<&str> = out.0.split_whitespace().collect();
    let ac: f64 = f.first().and_then(|s| s.parse().ok()).unwrap_or(0.0);
    let total: f64 = f.get(1).and_then(|s| s.parse().ok()).unwrap_or(0.0);
    if total <= 0.0 && ac <= 0.0 { return None; }
    Some(((if ac > 0.0 { ac } else { total }) * 1000.0) as i64)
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
        if cfg.multi_a_max_age != 0 {
            if let Some((_, ips)) = pools.iter().find(|(h, _)| h == host) {
                for cand in ips {
                    if cand == ip || out_ips.contains(cand) { continue; }
                    let recent = scores.iter().any(|(h, i, ts, ok)| h == host && i == cand && *ok == 1 && (cfg.multi_a_max_age < 0 || now - *ts <= cfg.multi_a_max_age));
                    if recent { out_ips.push(cand.clone()); }
                }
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
fn status_line(host: &str, st: &str, ip: &str, n: i64, c: i64, sc: i64, iv: i64, po: usize, ts: i64) -> String {
    format!("{{\"h\":\"{}\",\"st\":\"{}\",\"ip\":\"{}\",\"n\":{},\"c\":{},\"sc\":{},\"iv\":{},\"po\":{},\"v\":1,\"ts\":{},\"ch\":\"neutral\",\"cv\":0}}", host, st, ip, n, c, sc, iv, po, ts)
}
fn silent_all(cfg: &Cfg, rules: &[Rule], st_word: &str) {
    if cfg.dry { return; }
    let state = state_map(cfg); let pools = pool_map(cfg); let now = now_unix();
    let mut buf = String::new(); let mut count = 0;
    for r in rules {
        let ip = state.iter().find(|(h, _)| h == &r.host).map(|(_, i)| i.clone()).unwrap_or_default();
        let po = pools.iter().find(|(h, _)| h == &r.host).map(|(_, p)| p.len()).unwrap_or(0);
        buf.push_str(&status_line(&r.host, st_word, &ip, 0, 0, 0, cfg.iv_init, po, now)); buf.push('\n'); count += 1;
    }
    if count > 0 { let _ = write_atomic(&cfg.status, &buf, 0o644); }
}
fn parse_quiet(s: &str) -> (i32, i32) {
    let mut it = s.split('-'); let a = it.next().and_then(|x| x.parse::<i32>().ok()).unwrap_or(0);
    let b = it.next().and_then(|x| x.parse::<i32>().ok()).unwrap_or(0); (a, b)
}
pub fn main_entry() -> i32 {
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
    if !exists(&cfg.conf) { cfg.log(&format!("missing {}", cfg.conf)); return 1; }
    let rules = read_rules(cfg);
    if cfg.night_quiet != "" {
        let hour = local_time("%H").parse::<i32>().unwrap_or(-1);
        let (qs, qe) = parse_quiet(&cfg.night_quiet);
        if (qs <= qe && hour >= qs && hour <= qe) || (qs > qe && (hour >= qs || hour <= qe)) { silent_all(cfg, &rules, "silent"); return 0; }
    }
    if cfg.require_net {
        let st = crate::netstate::state(-1).state;
        if st != "online" {
            let life = read_trim(&cfg.net_life).unwrap_or_default();
            if life.trim() != st { cfg.log(&format!("skip round: network {}; retry next cycle", st)); let _ = fs::create_dir_all(&cfg.run); let _ = write_file(&cfg.net_life, &format!("{}\n", st)); }
            silent_all(cfg, &rules, "offline"); return 0;
        }
        if exists(&cfg.net_life) { let _ = fs::remove_file(&cfg.net_life); cfg.log("resume: network online again, probing"); }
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
        if pool.is_empty() { status.push_str(&status_line(&r.host, "dead", "", 0, 0, 0, cfg.iv_init, 0, now)); status.push('\n'); continue; }
        let mut best: Option<(i64, String, i64, i64)> = None; // score lat sc
        let mut reachable = 0i64; let mut fail = 0i64;
        for ip in &pool {
            if let Some(lat) = probe_ip(r, ip, cfg.probe_timeout) {
                reachable += 1;
                let mut sc = (score_lat(lat, cfg) * cfg.w_lat + 50.0 * cfg.w_spd) / 100.0;
                let mut measured = None;
                if pool.len() > 1 {
                    if let Some((mlat, spd)) = measure_ip(r, ip, cfg.measure_timeout, cfg.measure_bytes) {
                        measured = Some(mlat);
                        sc = (score_lat(mlat, cfg) * cfg.w_lat + score_spd(spd, cfg) * cfg.w_spd) / 100.0;
                    }
                }
                scores.push((r.host.clone(), ip.clone(), now, 1));
                let sc_i = sc.round() as i64;
                cfg.say(&format!("probe {} {} ok lat={}ms sc={}", r.host, ip, measured.unwrap_or(lat), sc_i));
                if best.as_ref().map(|b| sc_i > b.0).unwrap_or(true) { best = Some((sc_i, ip.clone(), measured.unwrap_or(lat), sc_i)); }
            } else {
                fail += 1; scores.push((r.host.clone(), ip.clone(), now, 0));
                cfg.say(&format!("probe {} {} fail", r.host, ip));
            }
        }
        // 若有种子外的 DoH 候选且当前全挂或池太小，尝试补池
        if best.is_none() || pool.len() < cfg.pool_min {
            let mut extra: Vec<String> = Vec::new();
            for src in [&cfg.doh, &cfg.doh_aliyun] {
                for ip in doh_query(src, &r.host) { if !pool.contains(&ip) && !extra.contains(&ip) { extra.push(ip); } }
                if extra.len() >= 4 && pool.len() + extra.len() >= cfg.pool_min { if best.is_some() { break; } }
            }
            if best.is_none() {
                for ip in &extra {
                    if let Some(lat) = probe_ip(r, ip, cfg.probe_timeout) {
                        let sc_i = (score_lat(lat, cfg) * cfg.w_lat + 50.0 * cfg.w_spd).round() as i64;
                        scores.push((r.host.clone(), ip.clone(), now, 1));
                        pool.push(ip.clone()); best = Some((sc_i, ip.clone(), lat, sc_i)); reachable += 1; break;
                    } else { scores.push((r.host.clone(), ip.clone(), now, 0)); fail += 1; }
                }
            } else {
                for ip in extra {
                    if pool.len() >= cfg.pool_max { break; }
                    if !pool.contains(&ip) { pool.push(ip); }
                }
            }
        }
        // 池修剪/扩展保持边界
        if pool.len() > cfg.pool_max { let keep = best.as_ref().map(|b| b.1.clone()); pool.retain(|ip| Some(ip) == keep.as_ref()); for ip in &extra_keep(&r.cands, &pool, cfg.pool_max - pool.len().min(cfg.pool_max)) { if !pool.contains(ip) { pool.push(ip.clone()); } } pool.truncate(cfg.pool_max); }
        if best.is_none() && pool.len() < cfg.pool_min && !r.cands.is_empty() { for ip in &r.cands { if !pool.contains(ip) { pool.push(ip.clone()); } if pool.len() >= cfg.pool_min { break; } } }
        pools.retain(|(h, _)| h != &r.host); pools.push((r.host.clone(), pool.clone()));
        if let Some((sc, ip, _lat, _)) = best {
            let prev = state.iter().find(|(h, _)| h == &r.host).map(|(_, i)| i.clone());
            let changed = prev.as_deref() != Some(ip.as_str());
            if let Some(p) = state.iter_mut().find(|(h, _)| h == &r.host) { p.1 = ip.clone(); } else { state.push((r.host.clone(), ip.clone())); }
            let st = if changed { "switched" } else { "ok" };
            cfg.say(&format!("status {} {} {} sc={} po={}", r.host, st, ip, sc, pool.len()));
            status.push_str(&status_line(&r.host, st, &ip, fail, if changed { 1 } else { 0 }, sc, cfg.iv_init, pool.len(), now)); status.push('\n');
            if changed { cfg.log(&format!("pin {} -> {} ({} reachable, {} failed)", r.host, ip, reachable, fail)); }
        } else {
            cfg.say(&format!("status {} dead ip= po={}", r.host, pool.len()));
            status.push_str(&status_line(&r.host, "dead", "", fail, 0, 0, cfg.iv_init, pool.len(), now)); status.push('\n');
            cfg.log(&format!("all candidates unreachable for {} ({} failed)", r.host, fail));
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
