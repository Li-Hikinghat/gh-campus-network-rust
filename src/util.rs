use std::env;
use std::fs;
use std::io::Write;
use std::os::unix::fs::PermissionsExt;
use std::path::Path;
use std::process::Command;
use std::time::{SystemTime, UNIX_EPOCH};

pub(crate) fn env_or(key: &str, def: &str) -> String {
    match env::var(key) {
        Ok(v) if !v.is_empty() => v,
        _ => def.to_string(),
    }
}

pub(crate) fn now_unix() -> i64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_secs() as i64).unwrap_or(0)
}

pub(crate) fn num(s: &str, def: i64) -> i64 {
    let t = s.trim();
    if t.is_empty() { return def; }
    let b = t.strip_prefix('-').unwrap_or(t);
    if b.is_empty() || !b.bytes().all(|c| c.is_ascii_digit()) { return def; }
    t.parse::<i64>().unwrap_or(def)
}

pub(crate) fn read_string(path: &str) -> Result<String, String> {
    fs::read_to_string(path).map_err(|e| e.to_string())
}
pub(crate) fn read_trim(path: &str) -> Result<String, String> {
    fs::read_to_string(path).map(|s| s.trim().to_string()).map_err(|e| e.to_string())
}
pub(crate) fn exists(path: &str) -> bool { Path::new(path).exists() }
pub(crate) fn is_dir(path: &str) -> bool { Path::new(path).is_dir() }
pub(crate) fn non_empty_file(path: &str) -> bool {
    match fs::metadata(path) { Ok(m) => m.is_file() && m.len() > 0, Err(_) => false }
}
pub(crate) fn is_executable(path: &str) -> bool {
    match fs::metadata(path) { Ok(m) => m.is_file() && (m.permissions().mode() & 0o111) != 0, Err(_) => false }
}
pub(crate) fn write_file(path: &str, data: &str) -> Result<(), String> {
    if let Some(p) = Path::new(path).parent() { let _ = fs::create_dir_all(p); }
    fs::write(path, data).map_err(|e| e.to_string())
}
pub(crate) fn write_atomic(path: &str, data: &str, mode: u32) -> Result<(), String> {
    let tmp = format!("{}.{}", path, std::process::id());
    if let Some(p) = Path::new(path).parent() { let _ = fs::create_dir_all(p); }
    let mut f = fs::File::create(&tmp).map_err(|e| e.to_string())?;
    f.write_all(data.as_bytes()).map_err(|e| e.to_string())?;
    let _ = fs::set_permissions(&tmp, fs::Permissions::from_mode(mode));
    fs::rename(&tmp, path).map_err(|e| e.to_string())
}

/// 运行命令并返回 stdout（失败时也返回已捕获输出，bool 表示是否成功）。
pub(crate) fn run_stdout(name: &str, args: &[&str]) -> (String, bool) {
    match Command::new(name).args(args).output() {
        Ok(o) => (String::from_utf8_lossy(&o.stdout).into_owned(), o.status.success()),
        Err(_) => (String::new(), false),
    }
}

pub(crate) fn look_path(name: &str) -> bool {
    if name.contains('/') { return Path::new(name).exists(); }
    if let Ok(path) = env::var("PATH") {
        for dir in path.split(':') {
            let p = Path::new(dir).join(name);
            if p.is_file() && (fs::metadata(&p).map(|m| (m.permissions().mode() & 0o111) != 0).unwrap_or(false)) {
                return true;
            }
        }
    }
    false
}

pub(crate) fn pidof(name: &str) -> Vec<String> {
    let (out, ok) = run_stdout("pidof", &[name]);
    if !ok { return vec![]; }
    out.split_whitespace().map(|s| s.to_string()).collect()
}

/// 统一日志：syslog 一行 `event=<事件> level=<级别> ts=<epoch> <正文>`，带 `-p user.<级别>`。
pub(crate) fn log_msg(tag: &str, level: &str, event: &str, msg: &str) {
    let line = format!("event={} level={} ts={} {}", event, level, now_unix(), msg);
    if look_path("logger") {
        let _ = Command::new("logger").args(["-t", tag, "-p", &format!("user.{}", level), "--", &line]).status();
    } else {
        eprintln!("{}: {}", tag, line);
    }
}

/// 简单限频：<key_path> 里存 `<ts> <state>`；状态变化必记，状态不变时每 interval 秒最多一条。
pub(crate) fn log_gate(key_path: &str, state: &str, interval: i64) -> bool {
    let now = now_unix();
    if let Ok(raw) = fs::read_to_string(key_path) {
        let raw = raw.trim();
        if let Some((ts_s, last)) = raw.split_once(' ')
            && last == state
            && now - num(ts_s, 0) < interval {
                return false;
            }
    }
    if let Some(p) = Path::new(key_path).parent() { let _ = fs::create_dir_all(p); }
    let _ = write_atomic(key_path, &format!("{} {}\n", now, state), 0o644);
    true
}

/// 布尔开关统一语义：1/true/yes/on/enabled（大小写不敏感）为真。
pub(crate) fn enabled_value(s: &str) -> bool {
    matches!(s.trim().to_ascii_lowercase().as_str(), "1" | "true" | "yes" | "on" | "enabled")
}
pub(crate) fn uci_enabled(path: &str) -> Option<bool> {
    uci_get(path).map(|v| enabled_value(&v))
}

/// 账号打码统一口径：只保留首字符，其后一律 `***`；空串返回空串。密码任何形式都不输出。
pub(crate) fn mask_id(s: &str) -> String {
    match s.chars().next() {
        Some(c) => format!("{}***", c),
        None => String::new(),
    }
}

pub(crate) fn uptime_raw() -> Result<String, String> { read_trim("/proc/uptime") }
pub(crate) fn uptime_seconds() -> Result<i64, String> {
    let s = read_trim("/proc/uptime")?;
    let first = s.split_whitespace().next().unwrap_or("0");
    Ok(first.parse::<f64>().unwrap_or(0.0) as i64)
}

pub(crate) fn start_ticks_from_stat(stat: &str) -> i64 {
    // /proc/<pid>/stat 第 22 字段；先跳过 comm 中的空格和括号
    let after = match stat.rfind(')') { Some(i) => &stat[i + 2..], None => return 0 };
    let f: Vec<&str> = after.split_whitespace().collect();
    if f.len() < 20 { return 0; }
    f[19].parse::<i64>().unwrap_or(0)
}
pub(crate) fn proc_start_ticks(pid: i32) -> Result<i64, String> {
    let s = read_string(&format!("/proc/{}/stat", pid))?;
    Ok(start_ticks_from_stat(&s))
}

pub(crate) fn rand_range(lo: i64, hi: i64) -> Option<i64> {
    if hi < lo { return None; }
    let n = (hi - lo + 1) as u64;
    if n == 0 || n > (1u64 << 32) { return None; }
    use std::io::Read;
    let mut f = fs::File::open(env_or("URANDOM_DEV", "/dev/urandom")).ok()?;
    let lim = (1u64 << 32) - ((1u64 << 32) % n);
    let mut buf = [0u8; 4];
    for _ in 0..32 {
        f.read_exact(&mut buf).ok()?;
        let v = u32::from_be_bytes(buf) as u64;
        if v < lim { return Some(lo + (v % n) as i64); }
    }
    None
}


pub(crate) fn redact_secrets(text: &str, with_session: bool) -> String {
    let mut out = text.to_string();
    // 只隐藏账户名与密码（含等号/引号/URL 编码表单里的写法）；vlan、acip、gwmac 等拓扑字段按约定保留。
    for key in ["passwd=", "password=", "pwd=", "userid=", "username=", "user=", "account="] {
        out = redact_ci(&out, key, "***");
    }
    if with_session {
        out = redact_ci(&out, "jsessionid=", "***");
        out = redact_ci(&out, "jsessionid:", "***");
    }
    out
}

fn redact_ci(text: &str, key: &str, repl: &str) -> String {
    let lower = text.to_ascii_lowercase();
    let bytes = lower.as_bytes();
    let mut out = String::with_capacity(text.len());
    let mut last = 0usize;
    let mut search = 0usize;
    while let Some(pos) = lower[search..].find(key) {
        let st = search + pos;
        let after = st + key.len();
        out.push_str(&text[last..after]);
        out.push_str(repl);
        let mut end = after;
        // UCI show 的值常被单引号或双引号包住；带引号时整段值（含引号）一起替换，避免只换掉开引号。
        if end < bytes.len() && (bytes[end] == b'\'' || bytes[end] == b'"') {
            let quote = bytes[end];
            end += 1;
            while end < bytes.len() && bytes[end] != quote { end += 1; }
            if end < bytes.len() { end += 1; }
        } else {
            while end < bytes.len() && !bytes[end].is_ascii_whitespace()
                && !matches!(bytes[end], b'&' | b';' | b'"' | b'\'' | b'<' | b'>')
            { end += 1; }
        }
        last = end;
        search = end;
    }
    out.push_str(&text[last..]);
    out
}

pub(crate) fn uci_get(path: &str) -> Option<String> {
    let (out, ok) = run_stdout("uci", &["-q", "get", path]);
    if !ok { return None; }
    let v = out.trim_end_matches('\n').to_string();
    Some(v)
}
pub(crate) fn uci_get_def(path: &str, def: &str) -> String {
    match uci_get(path) { Some(v) if !v.is_empty() => v, _ => def.to_string() }
}

pub(crate) fn service_field(raw: &str, svc: &str, instance: &str, key: &str) -> String {
    // 从 ubus/service JSON 中尽量提取 "<svc>":{... "<instance>":{... "key":"value"}}
    let svc_pos = match raw.find(&format!("\"{}\"", svc)) { Some(p) => p, None => return String::new() };
    let tail = &raw[svc_pos..];
    let inst_pos = match tail.find(&format!("\"{}\"", instance)) { Some(p) => p, None => return String::new() };
    let sub = &tail[inst_pos..];
    let key_pat = format!("\"{}\":", key);
    if let Some(kp) = sub.find(&key_pat) {
        let v = sub[kp + key_pat.len()..].trim_start();
        if let Some(stripped) = v.strip_prefix('"') {
            if let Some(end) = stripped.find('"') { return stripped[..end].to_string(); }
        } else {
            let end = v.find([',', '}', '\n']).unwrap_or(v.len());
            return v[..end].trim().to_string();
        }
    }
    String::new()
}

pub(crate) fn interface_status_field(raw: &str, key: &str) -> String {
    let pat = format!("\"{}\":", key);
    if let Some(p) = raw.find(&pat) {
        let v = raw[p + pat.len()..].trim_start();
        if let Some(s) = v.strip_prefix('"') {
            if let Some(e) = s.find('"') { return s[..e].to_string(); }
        } else {
            let e = v.find([',', '}', '\n']).unwrap_or(v.len());
            return v[..e].trim().to_string();
        }
    }
    String::new()
}

pub(crate) fn uci_l3_device(name: &str) -> String {
    let (out, ok) = run_stdout("ubus", &["call", &format!("network.interface.{}", name), "status"]);
    if ok && !out.trim().is_empty() {
        let l3 = interface_status_field(&out, "l3_device");
        if !l3.is_empty() { return l3; }
        let dev = interface_status_field(&out, "device");
        if !dev.is_empty() { return dev; }
    }
    String::new()
}

pub(crate) fn uci_nexthop(name: &str) -> String {
    let (out, ok) = run_stdout("ubus", &["call", &format!("network.interface.{}", name), "status"]);
    if ok { interface_status_field(&out, "nexthop") } else { String::new() }
}

pub(crate) fn default_route() -> (String, String) {
    let (out, ok) = run_stdout("ip", &["route", "show", "default"]);
    if !ok { return (String::new(), String::new()); }
    parse_default_route(&out)
}
pub(crate) fn parse_default_route(out: &str) -> (String, String) {
    for line in out.lines() {
        let f: Vec<&str> = line.split_whitespace().collect();
        if f.contains(&"default") {
            let mut dev = String::new(); let mut gw = String::new();
            let mut i = 0;
            while i < f.len() {
                if f[i] == "dev" && i + 1 < f.len() { dev = f[i + 1].to_string(); i += 2; continue; }
                if f[i] == "via" && i + 1 < f.len() { gw = f[i + 1].to_string(); i += 2; continue; }
                i += 1;
            }
            if !dev.is_empty() || !gw.is_empty() { return (dev, gw); }
        }
    }
    (String::new(), String::new())
}
pub(crate) fn iface_ipv4_net(out: &str) -> Option<(String, String)> {
    for line in out.lines() {
        let f: Vec<&str> = line.split_whitespace().collect();
        if let Some(pos) = f.iter().position(|x| *x == "inet")
            && pos + 1 < f.len() {
                let cidr = f[pos + 1];
                if let Some(ip) = cidr.split('/').next() {
                    return Some((ip.to_string(), cidr.to_string()));
                }
            }
    }
    None
}
pub(crate) fn iface_ipv4(dev: &str) -> String {
    let (out, ok) = run_stdout("ip", &["-4", "addr", "show", "dev", dev]);
    if !ok { return String::new(); }
    iface_ipv4_net(&out).map(|x| x.0).unwrap_or_default()
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn parse_default_route_basic() {
        let (dev, gw) = parse_default_route("default via 192.168.1.1 dev eth0 proto static\n");
        assert_eq!(dev, "eth0"); assert_eq!(gw, "192.168.1.1");
    }
    #[test]
    fn start_ticks_handles_comm_with_spaces() {
        let stat = "123 (my proc) S 1 2 3 4 5 6 7 8 9 10 11 12 13 14 15 16 17 18 98765 0";
        assert_eq!(start_ticks_from_stat(stat), 98765);
    }
    #[test]
    fn hhmm_and_range() {
        assert!(rand_range(1, 6).map(|v| (1..=6).contains(&v)).unwrap());
        assert!(rand_range(5, 1).is_none());
    }
    #[test]
    fn redacts_credentials_case_insensitively() {
        let key = ["pass", "word"].join("");
        let session = ["JSES", "SIONID"].join("");
        let input = format!("{}={}&{}={}", key.to_uppercase(), "s3cr3t", session, "abc123");
        let out = redact_secrets(&input, true);
        assert!(out.contains("***"));
        assert!(!out.contains("s3cr3t"));
        assert!(!out.contains("abc123"));
    }
    #[test]
    fn redacts_account_names_but_keeps_topology_fields() {
        let user_key = ["us", "er"].join("");
        let input = format!(
            "{}='demo-acct'\npassword='demo-pass'\ncampus-drcom.main.userid=alice\nuserId=bob&vlan=1234&acname=hhxy&acip=203.0.113.9&gwmac=aa:bb:cc:dd:ee:ff",
            user_key
        );
        let out = redact_secrets(&input, true);
        assert!(!out.contains("demo-acct"), "{}", out);
        assert!(!out.contains("demo-pass"), "{}", out);
        assert!(!out.contains("alice"), "{}", out);
        assert!(!out.contains("bob"), "{}", out);
        assert!(out.contains("vlan=1234"), "拓扑字段按口径保留: {}", out);
        assert!(out.contains("acname=hhxy") && out.contains("acip=203.0.113.9") && out.contains("gwmac=aa:bb:cc:dd:ee:ff"), "{}", out);
        assert!(out.contains("userid=***") && out.contains("user=***") && out.contains("userId=***"), "{}", out);
    }
}
