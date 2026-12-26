use std::env;
use std::fs;
use std::io::Write;
use std::path::Path;
use std::process::{Command, Stdio};
use std::thread;
use std::time::Duration;
use crate::util::*;
use crate::{langate, netstate};

pub(crate) const NAME: &str = "campus-drcom";
pub(crate) const AUTH_DIR_DEFAULT: &str = "/overlay/guardian-box/auth";
pub(crate) const AUTH_DIR_FALLBACK: &str = "/tmp/guardian-box-auth";
pub(crate) const AUTH_KEEP: usize = 5;
pub(crate) const LOCK_STALE: i64 = 180;

#[derive(Clone)]
pub(crate) struct Config {
    pub iface: String, pub portal: String, pub acip: String, pub acname: String, pub vlan: String,
    pub userid: String, pub password: String, pub check_urls: String, pub interval: i32,
    pub return_url: String, pub enabled: String, pub quiet_start: String, pub quiet_end: String, pub max_fail: i32,
}
fn uci_get(name: &str, key: &str) -> String { uci_get_full(&format!("{}.main.{}", name, key)) }
fn uci_get_full(key: &str) -> String { crate::util::uci_get(key).unwrap_or_default() }

pub(crate) fn load_creds() -> Config {
    let mut c = Config {
        iface: uci_get(NAME, "iface"), portal: uci_get(NAME, "portal"), acip: uci_get(NAME, "acip"),
        acname: uci_get(NAME, "acname"), vlan: uci_get(NAME, "vlan"),
        userid: uci_get(NAME, "user").replace('\r', ""), password: uci_get(NAME, "password").replace('\r', ""),
        check_urls: String::new(), interval: 60, return_url: uci_get(NAME, "return_url"),
        enabled: uci_get(NAME, "enabled"), quiet_start: uci_get(NAME, "quiet_start"),
        quiet_end: uci_get(NAME, "quiet_end"), max_fail: 8,
    };
    if c.iface.is_empty() { c.iface = "eth0.2".into(); }
    let l3 = uci_l3_device("campus");
    if !l3.is_empty() { c.iface = l3; }
    if c.portal.is_empty() { c.portal = "http://1.1.1.1:8888".into(); }
    if c.acip.is_empty() { c.acip = "1.1.1.1".into(); }
    if c.acname.is_empty() { c.acname = "hhxy".into(); }
    let urls = netstate::urls();
    c.check_urls = urls.join(" ");
    if c.check_urls.is_empty() { c.check_urls = netstate::DEFAULT_URL.to_string(); }
    if let Some(v) = crate::util::uci_get(&format!("{}.main.interval", NAME)) && !v.is_empty() { c.interval = num(&v, 60) as i32; }
    if c.return_url.is_empty() { c.return_url = "http://connect.rom.miui.com/".into(); }
    if c.enabled.is_empty() { c.enabled = "1".into(); }
    if let Some(v) = crate::util::uci_get(&format!("{}.main.max_fail", NAME)) && !v.is_empty() { c.max_fail = num(&v, 8) as i32; }
    c
}
fn logf(level: &str, event: &str, msg: &str) {
    log_msg(NAME, level, event, msg);
}
fn gate(event: &str, interval: i64) -> bool {
    log_gate(&format!("/tmp/{}.log-gate", NAME), event, interval)
}
fn local_datetime(fmt: &str) -> String {
    // 通过 date 命令生成本地时间字符串，避免引入时区 crate
    run_stdout("date", &[&format!("+{}", fmt)]).0.trim().to_string()
}
fn hb_path() -> String { env::var("CAMPUS_DRCOM_HB").ok().filter(|v| !v.is_empty()).unwrap_or_else(|| format!("/tmp/{}.hb", NAME)) }
fn nap_chunk() -> i32 { env::var("CAMPUS_DRCOM_NAP_CHUNK").ok().filter(|v| !v.is_empty()).map(|v| num(&v, 30) as i32).unwrap_or(30) }
fn beat() { let data = format!("{}\n", now_unix()); if write_atomic(&hb_path(), &data, 0o644).is_err() { let _ = write_file(&hb_path(), &data); } }
pub(crate) fn nap(seconds: i32) {
    let mut seconds = seconds.max(0);
    beat();
    let mut chunk = nap_chunk(); if chunk <= 0 { chunk = 30; }
    while seconds > 0 {
        let s = seconds.min(chunk);
        thread::sleep(Duration::from_secs(s as u64));
        seconds -= s;
        if seconds > 0 { beat(); }
    }
}
fn hhmm_min(s: &str) -> i32 {
    let digits: Vec<char> = s.chars().take(4).collect();
    let hh: String = digits.iter().take(2).filter(|c| c.is_ascii_digit()).collect();
    let mm: String = digits.iter().skip(2).take(2).filter(|c| c.is_ascii_digit()).collect();
    let h = num(&hh, 0) as i32;
    let m = num(&mm, 0) as i32;
    h * 60 + m
}
pub(crate) fn in_quiet_hours(start: &str, end: &str, now_hhmm: &str) -> bool {
    if start.is_empty() || end.is_empty() { return false; }
    let now_min = hhmm_min(now_hhmm); let s = hhmm_min(start); let e = hhmm_min(end);
    if s <= e { now_min >= s && now_min < e } else { now_min >= s || now_min < e }
}
fn iface_ip(cfg: &Config) -> String { iface_ipv4(&cfg.iface) }
fn iface_mac(cfg: &Config) -> String { read_trim(&format!("/sys/class/net/{}/address", cfg.iface)).unwrap_or_default().trim().to_string() }
fn iface_gw() -> String { uci_nexthop("campus") }
fn pin_portal_route(cfg: &Config) {
    let gw = iface_gw(); if gw.is_empty() { return; }
    let rest = cfg.portal.strip_prefix("http://").or_else(|| cfg.portal.strip_prefix("https://"));
    let Some(rest) = rest else { return; };
    let ip: String = rest.chars().take_while(|c| c.is_ascii_digit() || *c == '.').collect();
    if ip.is_empty() || !ip.contains('.') { return; }
    let _ = run_stdout("ip", &["route", "replace", &format!("{}/32", ip), "via", &gw, "dev", &cfg.iface]);
}
fn probe(cfg: &Config) -> String {
    let urls: Vec<String> = cfg.check_urls.split_whitespace().map(|s| s.to_string()).collect();
    netstate::run_fallback(&netstate::cache_path(), &urls, 8, "").unwrap_or_default()
}
fn probe_shared(cfg: &Config) -> String {
    let urls: Vec<String> = cfg.check_urls.split_whitespace().map(|s| s.to_string()).collect();
    netstate::shared(&netstate::cache_path(), &urls, 8, 35)
}
fn auth_dir() -> String {
    let mut d = uci_get(NAME, "auth_dir"); if d.is_empty() { d = AUTH_DIR_DEFAULT.into(); }
    let _ = fs::create_dir_all(&d);
    // 尝试写测试文件确定可写
    if fs::metadata(&d).map(|m| m.is_dir()).unwrap_or(false) {
        let test = format!("{}/.wtest.{}", d, std::process::id());
        if fs::write(&test, b"x").is_ok() { let _ = fs::remove_file(&test); return d; }
    }
    let _ = fs::create_dir_all(AUTH_DIR_FALLBACK);
    AUTH_DIR_FALLBACK.into()
}
pub(crate) fn keep_auth_evidence(cfg: &Config, http_code: &str, mut pr: String, mut tag: String) {
    let dir = auth_dir(); if dir.is_empty() { return; }
    let ts = local_datetime("%Y%m%d-%H%M%S").replace([':', ' '], "-");
    if tag.is_empty() { if pr.is_empty() { pr = "000".into(); } tag = format!("probe{}", pr); }
    let base = format!("{}/auth-{}-{}", dir, ts, tag);
    let mut bytes = 0usize; let mut loc = "none".to_string();
    let last_path = format!("/tmp/{}.last", NAME); let hdr_path = format!("/tmp/{}.hdr", NAME);
    if let Ok(data) = fs::read(&last_path) {
        bytes = data.len();
        if bytes > 0 { let red = redact_secrets(&String::from_utf8_lossy(&data), true); let _ = write_file(&format!("{}.body", base), &red); }
    }
    if let Ok(red) = fs::read_to_string(&hdr_path)
        && !red.is_empty() {
            let red = redact_secrets(&red, true);
            let _ = write_file(&format!("{}.hdr", base), &red);
            for line in red.lines() {
                let trim = line.trim_start_matches([' ', '\t']);
                if trim.len() >= 9 && trim.as_bytes()[..9].eq_ignore_ascii_case(b"location:") {
                    let val = trim.get(9..).unwrap_or("").trim_end_matches('\r').trim().to_string();
                    if !val.is_empty() { loc = val; }
                    break;
                }
            }
        }
    let http_str = if http_code.is_empty() { "none" } else { http_code };
    let pr_str = if pr.is_empty() { "timeout" } else { &pr };
    let meta = format!("time={}\nhttp={} probe={} body_bytes={}\niface={} ip={} gw={}\nportal={} acname={} vlan={}\nlocation={}\n",
        local_datetime("%Y-%m-%d %H:%M:%S %Z"), http_str, pr_str, bytes, cfg.iface, iface_ip(cfg), iface_gw(), cfg.portal, cfg.acname, cfg.vlan, loc);
    if write_file(&format!("{}.meta", base), &meta).is_err() { return; }
    let mut metas: Vec<(String, std::time::SystemTime)> = Vec::new();
    if let Ok(rd) = fs::read_dir(&dir) {
        for e in rd.flatten() {
            let n = e.file_name().to_string_lossy().into_owned();
            if n.starts_with("auth-") && n.ends_with(".meta")
                && let Ok(m) = e.metadata() && let Ok(t) = m.modified() { metas.push((e.path().to_string_lossy().into_owned(), t)); }
        }
    }
    metas.sort_by_key(|entry| std::cmp::Reverse(entry.1));
    for (p, _) in metas.iter().skip(AUTH_KEEP) {
        let stem = p.trim_end_matches(".meta");
        let _ = fs::remove_file(format!("{}.body", stem)); let _ = fs::remove_file(format!("{}.hdr", stem)); let _ = fs::remove_file(p);
    }
    logf("debug", "drcom.evidence", &format!("auth evidence kept: {}.meta (http={} probe={})", base, http_str, pr_str));
}

fn post_login(cfg: &Config) -> bool {
    let lg = langate::Gate::default(); let _ = lg.revoke();
    let ip = iface_ip(cfg);
    if ip.is_empty() { if gate("drcom.wait_ipv4", 600) { logf("info", "drcom.wait_ipv4", &format!("no IPv4 on {} yet, skip", cfg.iface)); } return false; }
    if cfg.userid.is_empty() || cfg.password.is_empty() { logf("err", "drcom.no_credentials", "account/password empty in /etc/config/campus-drcom"); return false; }
    if cfg.vlan.is_empty() { logf("err", "drcom.no_vlan", "vlan empty in /etc/config/campus-drcom (uci campus-drcom.main.vlan)，从门户 302 的 Location 里取，每栋楼不同"); return false; }
    let mac = iface_mac(cfg); pin_portal_route(cfg);
    let qs = format!("wlanacip={}&wlanacname={}&wlanuserip={}&mac={}&vlan={}&url={}", cfg.acip, cfg.acname, ip, mac, cfg.vlan, cfg.return_url);
    let jar = format!("/tmp/campus-drcom.jar.{}", std::process::id());
    let hdr_tmp = format!("/tmp/campus-drcom.hdr.{}", std::process::id());
    let _ = fs::remove_file(&jar);
    let get_url = format!("{}/webauth.do?{}", cfg.portal, qs);
    let (_, ok) = run_stdout("curl", &["-q", "-4", "--noproxy", "*", "-s", "-m", "10", "-o", "/dev/null", "-D", &hdr_tmp, "-c", &jar, &get_url]);
    if !ok {
        logf("warn", "drcom.portal_unreachable", &format!("portal unreachable at {}", cfg.portal)); keep_auth_evidence(cfg, "", "".into(), "portal-down".into()); let _ = fs::remove_file(&jar); return false;
    }
    let mut sid = String::new();
    if let Ok(lines) = fs::read_to_string(&jar) {
        for line in lines.lines() {
            if line.starts_with("#") || line.trim().is_empty() { continue; }
            let f: Vec<&str> = line.split('\t').collect();
            if f.len() >= 7 && f[5].contains("JSESSIONID") { sid = f[6].to_string(); break; }
        }
    }
    let url_session = if !sid.is_empty() { format!("{}/webauth.do;JSESSIONID-BOSS-0={}?{}", cfg.portal, sid, qs) }
        else { logf("warn", "drcom.no_session", "WARN: no JSESSIONID in cookie jar, posting to plain webauth.do"); format!("{}/webauth.do?{}", cfg.portal, qs) };
    if cfg.password.contains('\n') { logf("err", "drcom.bad_password", "password contains a newline; refusing to build the login form"); let _ = fs::remove_file(&jar); return false; }
    let form_urlencode = |v: &str| -> String {
        let mut out = String::new();
        for b in v.bytes() { match b { b'A'..=b'Z'|b'a'..=b'z'|b'0'..=b'9'|b'-'|b'_'|b'.'|b'~' => out.push(b as char), b' ' => out.push('+'), _ => out.push_str(&format!("%{:02X}", b)) } }
        out
    };
    let form = format!("userId={}&passwd={}&wlanuserip={}&wlanacname={}&wlanacip={}&mac={}&vlan={}&pageid=-1&url={}",
        form_urlencode(&cfg.userid), form_urlencode(&cfg.password), form_urlencode(&ip), form_urlencode(&cfg.acname),
        form_urlencode(&cfg.acip), form_urlencode(&mac), form_urlencode(&cfg.vlan), form_urlencode(&cfg.return_url));
    let last_path = format!("/tmp/{}.last", NAME);
    let mut child = match Command::new("curl").args([
        "-q", "-4", "--noproxy", "*", "-s", "-m", "15", "-b", &jar, "-c", &jar,
        "-D", &hdr_tmp, "-o", &last_path, "-w", "%{http_code}", "-X", "POST",
        "-H", "Content-Type: application/x-www-form-urlencoded", "--data-binary", "@-", &url_session,
    ]).stdin(Stdio::piped()).stdout(Stdio::piped()).stderr(Stdio::null()).spawn() {
        Ok(c) => c,
        Err(_) => { let _ = fs::remove_file(&jar); let _ = fs::remove_file(&hdr_tmp); return false; }
    };
    if let Some(mut si) = child.stdin.take() { let _ = si.write_all(form.as_bytes()); }
    let (curl_out, ok) = match child.wait_with_output() {
        Ok(o) => (String::from_utf8_lossy(&o.stdout).into_owned(), o.status.success()),
        Err(_) => (String::new(), false),
    };
    let mut code = if ok { curl_out.trim().to_string() } else { String::new() };
    if !code.is_empty() && code != "000" {
        // 重新以响应头方式抓取保存 /tmp/campus-drcom.hdr 比较麻烦；直接把 curl -D 头复制到标准路径
        if let Ok(h) = fs::read_to_string(&hdr_tmp) { let _ = write_file(&format!("/tmp/{}.hdr", NAME), &h); }
    } else { code.clear(); }
    let _ = fs::remove_file(&hdr_tmp); let _ = fs::remove_file(&jar);
    let http_str = if code.is_empty() { "none" } else { &code };
    logf("info", "drcom.login_attempt", &format!("login attempt: user={} ip={} http={}", mask_id(&cfg.userid), ip, http_str));
    thread::sleep(Duration::from_secs(3));
    let p = probe(cfg);
    if p == "204" { logf("notice", "drcom.auth_ok", "authenticated OK (probe 204)"); let _ = fs::remove_file(format!("/tmp/{}.hdr", NAME)); let _ = fs::remove_file(&last_path); return true; }
    let pstr = if p.is_empty() { "timeout".to_string() } else { p.clone() };
    logf("warn", "drcom.auth_blocked", &format!("still blocked after login (probe {})", pstr));
    keep_auth_evidence(cfg, &code, p, "".into());
    false
}

fn lock_path() -> String { env::var("CAMPUS_DRCOM_LOCK").ok().filter(|v| !v.is_empty()).unwrap_or_else(|| "/tmp/campus-drcom.lock".into()) }
fn lock_uptime_int() -> String { match uptime_raw() { Ok(raw) => raw.split('.').next().unwrap_or("").to_string(), Err(_) => String::new() } }
fn read_first_field(path: &str) -> Option<String> { let s = read_trim(path).ok()?; Some(s.lines().next().unwrap_or("").trim().to_string()) }
fn parse_pid_file(path: &str) -> (String, String, bool) {
    let Ok(data) = read_trim(path) else { return (String::new(), String::new(), false); };
    let f: Vec<&str> = data.split_whitespace().collect();
    (f.first().copied().unwrap_or("").to_string(), f.get(1).copied().unwrap_or("").to_string(), true)
}
fn lock_clean(mode: &str) {
    let mut dir = lock_path();
    if !Path::new(&dir).is_absolute() { dir = format!("{}/{}", env::current_dir().unwrap_or_default().display(), dir); }
    let Ok(meta) = fs::symlink_metadata(&dir) else { return; };
    if meta.file_type().is_symlink() || !meta.is_dir() { return; }
    let (pid, start, has_pid) = parse_pid_file(&format!("{}/pid", dir));
    if mode == "drop" {
        if pid != std::process::id().to_string() { return; }
    } else {
        let pid_valid = !pid.is_empty() && !pid.starts_with('0') && pid.bytes().all(|b| b.is_ascii_digit());
        if pid_valid
            && let Ok(pidn) = pid.parse::<i32>()
                && Path::new(&format!("/proc/{}", pidn)).exists() {
                    let current = proc_start_ticks(pidn).map(|t| t.to_string()).unwrap_or_default();
                    if start.is_empty() || current.is_empty() || start == current { return; }
                }
        let up_s = lock_uptime_int();
        let up: Option<i64> = up_s.parse::<i64>().ok();
        let stamp_uptime_path = format!("{}/uptime", dir);
        let stamp_up_s = read_first_field(&stamp_uptime_path).unwrap_or_default();
        let stamp_up: Option<i64> = stamp_up_s.parse::<i64>().ok();
        let mut stale = false;
        if let (Some(u), Some(st)) = (up, stamp_up)
            && st >= 0 && st <= u { stale = st < u - LOCK_STALE; }
        if !stale {
            // 兼容旧版 ts；或者 uptime 字段缺失/尚未写入时看 ts
            let need_fallback = !matches!((up, stamp_up), (Some(_), Some(st)) if st >= 0);
            if need_fallback {
                let ts_path = format!("{}/ts", dir);
                let now_ts = now_unix();
                let stamp_ts = read_first_field(&ts_path).unwrap_or_default();
                let ts_val: Option<i64> = stamp_ts.parse::<i64>().ok();
                match ts_val {
                    Some(v) if v > 0 && v <= now_ts => { stale = v < now_ts - LOCK_STALE; }
                    _ => {
                        for name in ["uptime", "ts"] { if let Ok(m) = fs::symlink_metadata(format!("{}/{}", dir, name)) && m.file_type().is_symlink() { return; } }
                        if !up_s.is_empty() { let _ = write_file(&stamp_uptime_path, &format!("{}\n", up_s)); }
                        else { let _ = write_file(&ts_path, &format!("{}\n", now_ts)); }
                        return;
                    }
                }
            }
        }
        if !stale { return; }
    }
    if has_pid { let _ = fs::remove_file(format!("{}/pid", dir)); }
    let _ = fs::remove_file(format!("{}/ts", dir)); let _ = fs::remove_file(format!("{}/uptime", dir)); let _ = fs::remove_dir(&dir);
}
pub(crate) struct Locker { pub locked: bool }
impl Locker {
    pub(crate) fn take(&mut self) -> bool {
        let dir = lock_path();
        if let Ok(m) = fs::symlink_metadata(&dir) && m.is_dir() { lock_clean("stale"); }
        if fs::create_dir(&dir).is_err() { return false; }
        let start = proc_start_ticks(std::process::id() as i32).map(|t| t.to_string()).unwrap_or_default();
        if fs::OpenOptions::new().write(true).create_new(true).open(format!("{}/pid", dir)).is_err() { return false; }
        let _ = write_file(&format!("{}/pid", dir), &format!("{} {}\n", std::process::id(), start));
        if !lock_uptime_int().is_empty() { let _ = write_file(&format!("{}/uptime", dir), &format!("{}\n", lock_uptime_int())); }
        let _ = write_file(&format!("{}/ts", dir), &format!("{}\n", now_unix()));
        self.locked = true; true
    }
    pub(crate) fn drop(&mut self) { if self.locked { lock_clean("drop"); } self.locked = false; }
}
pub(crate) fn run_once() -> i32 {
    let cfg = load_creds(); let mut l = Locker { locked: false };
    if !l.take() { logf("info", "drcom.once_lock", "once: another login is in progress, skip"); return 0; }
    let lg = langate::Gate::default(); let _ = lg.revoke();
    let p = probe(&cfg); logf("info", "drcom.once_probe", &format!("once: probe {}", if p.is_empty() { "timeout" } else { &p }));
    let ok = post_login(&cfg); l.drop(); if ok { 0 } else { 1 }
}
pub(crate) fn run(force_arg: bool) -> i32 {
    let mut cfg = load_creds(); let mut backoff = cfg.interval; let mut fails = 0; let mut force = force_arg;
    logf("notice", "drcom.started", &format!("started: iface={} portal={} acname={} vlan={} interval={}s", cfg.iface, cfg.portal, cfg.acname, cfg.vlan, cfg.interval));
    if !cfg.quiet_start.is_empty() { logf("info", "drcom.quiet_hours", &format!("quiet hours: {}-{} (no login attempts)", cfg.quiet_start, cfg.quiet_end)); }
    beat();
    loop {
        if let Ok(m) = fs::symlink_metadata(lock_path()) && m.is_dir() { lock_clean("stale"); }
        cfg = load_creds(); beat(); let lg = langate::Gate::default();
        if !enabled_value(&cfg.enabled) { let _ = lg.revoke(); if gate("drcom.disabled", 600) { logf("warn", "drcom.disabled", "disabled in config, idling"); } nap(60); continue; }
        if iface_ip(&cfg).is_empty() { let _ = lg.revoke(); if gate("drcom.wait_ipv4", 600) { logf("info", "drcom.wait_ipv4", &format!("waiting for IPv4 on {} (link not ready yet)", cfg.iface)); } nap(10); continue; }
        let p = probe_shared(&cfg);
        if p == "204" && !force { fails = 0; backoff = cfg.interval; nap(cfg.interval); continue; }
        let _ = lg.revoke();
        let hhmm = local_datetime("%H%M");
        if !force && in_quiet_hours(&cfg.quiet_start, &cfg.quiet_end, &hhmm) {
            if gate("drcom.quiet", 600) { logf("debug", "drcom.quiet_skip", &format!("quiet hours {}-{}, skip login (probe {})", cfg.quiet_start, cfg.quiet_end, if p.is_empty() { "timeout" } else { &p })); }
            nap(300); continue;
        }
        if force { logf("info", "drcom.force_login", &format!("forced login (probe {})", if p.is_empty() { "timeout" } else { &p })); }
        let mut l = Locker { locked: false };
        if !l.take() {
            if gate("drcom.lock_skip", 600) { logf("info", "drcom.skip_lock", &format!("login skipped: another login is in progress (lock {})", lock_path())); }
            if backoff < cfg.interval { backoff = cfg.interval; }
            force = false; nap(backoff); continue;
        }
        if post_login(&cfg) { fails = 0; backoff = cfg.interval; }
        else {
            fails += 1; backoff *= 2; if backoff > 600 { backoff = 600; }
            if fails >= cfg.max_fail { backoff = 1800; }
            logf("info", "drcom.retry", &format!("next retry in {}s (consecutive failures: {})", backoff, fails));
        }
        let _ = write_file(&format!("/tmp/{}.fail", NAME), &format!("fails={} ts={}\n", fails, now_unix()));
        l.drop(); force = false; nap(backoff);
    }
}
