use std::env;
use std::fs;
use std::os::unix::fs::MetadataExt;
use std::os::unix::fs::PermissionsExt;
use std::thread;
use std::time::Duration;
use crate::util::*;
use crate::netstate;

fn read_opt(path: &str) -> Option<String> {
    fs::read(path).ok().map(|b| String::from_utf8_lossy(&b).into_owned())
}

fn ls_perm_string(perm: u32) -> String {
    let mut b = *b"----------";
    let flags: [(u32, usize, u8); 9] = [
        (0o400, 1, b'r'), (0o200, 2, b'w'), (0o100, 3, b'x'),
        (0o040, 4, b'r'), (0o020, 5, b'w'), (0o010, 6, b'x'),
        (0o004, 7, b'r'), (0o002, 8, b'w'), (0o001, 9, b'x'),
    ];
    for (bit, pos, ch) in flags { if perm & bit != 0 { b[pos] = ch; } }
    String::from_utf8_lossy(&b).into_owned()
}

pub(crate) fn cred_problem_files(files: &str) -> String {
    let mut out: Vec<String> = Vec::new();
    for f in files.split_whitespace() {
        let md = match fs::metadata(f) { Ok(m) if !m.is_dir() => m, _ => continue };
        let owner = if md.uid() == 0 { "root".to_string() } else { md.uid().to_string() };
        let perm = md.permissions().mode() & 0o777;
        if perm == 0o600 {
            if owner != "root" { out.push(format!("{} 属主 {}（应 root）", f, owner)); }
        } else {
            out.push(format!("{} 权限 {}（应 -rw-------）", f, ls_perm_string(perm)));
        }
    }
    out.join("\n")
}
pub(crate) fn jesc(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for ch in s.chars() {
        match ch {
            '\\' => out.push_str("\\\\"),
            '"' => out.push_str("\\\""),
            '\r' | '\n' => {}
            _ => out.push(ch),
        }
    }
    out
}

fn pick_net(raw: &str, key: &str) -> String {
    let bytes = raw.as_bytes(); let len = bytes.len(); let mut i = 0usize;
    while i < len {
        if bytes[i] == b'"' {
            let start = i + 1; let mut j = start;
            while j < len && (bytes[j].is_ascii_lowercase() || bytes[j] == b'_') { j += 1; }
            if j > start && j + 2 < len && bytes[j] == b'"' && bytes[j + 1] == b':' && bytes[j + 2] == b'"' {
                let name = &raw[start..j];
                let vstart = j + 3; let mut k = vstart;
                while k < len && bytes[k] != b'"' { k += 1; }
                if k < len {
                    if name == key { return raw[vstart..k].to_string(); }
                    i = k + 1; continue;
                }
            }
            i = start; continue;
        }
        i += 1;
    }
    String::new()
}
fn first_gate_match(line: &str) -> Option<String> {
    line.strip_prefix("gate=").map(|rest| rest[..rest.bytes().take_while(|b| b.is_ascii_lowercase()).count()].to_string())
}
fn first_fails_match(line: &str) -> Option<String> {
    line.strip_prefix("fails=").map(|rest| rest[..rest.bytes().take_while(|b| b.is_ascii_digit()).count()].to_string())
}
fn find_ts(line: &str) -> Option<String> {
    line.find("ts=").map(|pos| { let rest = &line[pos + 3..]; rest[..rest.bytes().take_while(|b| b.is_ascii_digit()).count()].to_string() })
}

#[derive(Clone)]
struct HealthPaths {
    ns_json: String, gate_state: String, guard_state: String, guard_blocked: String,
    fail_file: String, since_file: String, cred_files: String, cn_fail_file: String,
}
impl HealthPaths {
    fn from_env() -> Self {
        HealthPaths {
            ns_json: env_or("NET_JSON", "/tmp/monitor.ns.json"),
            gate_state: env_or("GATE_STATE", "/tmp/guardian-gate.state"),
            guard_state: env_or("GUARD_STATE", "/tmp/guardian-guard.state"),
            guard_blocked: env_or("GUARD_BLOCKED_FILE", "/tmp/guardian-guard.blocked"),
            fail_file: env_or("FAIL_FILE", "/tmp/campus-drcom.fail"),
            since_file: env_or("SINCE_FILE", "/tmp/monitor.bad_since"),
            cred_files: env_or("CRED_FILES", "/etc/config/campus-drcom /etc/config/campus-auth-guardian"),
            cn_fail_file: env_or("CN_FAIL_FILE", "/etc/netscope/state/cn.fail_days"),
        }
    }
}
pub(crate) fn health_json() -> String { health_json_paths(&HealthPaths::from_env()) }
fn health_json_paths(h: &HealthPaths) -> String {
    let ns_raw = read_opt(&h.ns_json).map(|s| s.trim().to_string()).unwrap_or_default();
    let mut net_state = pick_net(&ns_raw, "state");
    if net_state.is_empty() { net_state = "unknown".into(); }
    let code = pick_net(&ns_raw, "code");
    let age = pick_net(&ns_raw, "age");
    let mut gate = String::new(); let mut gate_reason = String::new();
    if let Some(data) = read_opt(&h.gate_state)
        && !data.is_empty() {
            let lines: Vec<&str> = data.split('\n').collect();
            for line in &lines { if let Some(g) = first_gate_match(line) { gate = g; break; } }
            if lines.len() > 1 { gate_reason = lines[1].trim_end_matches('\r').to_string(); }
        }
    let mut guard = String::new();
    if let Some(data) = read_opt(&h.guard_state)
        && !data.is_empty() { guard = data.replace(['\r', '\n'], ""); }
    let blocked = read_opt(&h.guard_blocked).map(|s| s.trim().to_string()).unwrap_or_default();
    let mut fails: i64 = 0; let mut fage = String::new();
    if let Some(data) = read_opt(&h.fail_file)
        && !data.is_empty() {
            let mut fs_s = String::new(); let mut fts = String::new();
            for line in data.split('\n') {
                if let Some(m) = first_fails_match(line) && fs_s.is_empty() { fs_s = m; }
                if let Some(m) = find_ts(line) && fts.is_empty() { fts = m; }
            }
            fails = num(&fs_s, 0);
            if !fts.is_empty() {
                let fts_n = num(&fts, 0);
                if fts_n > 0 { fage = (now_unix() - fts_n).to_string(); }
            }
        }
    let cred = cred_problem_files(&h.cred_files);
    let mut cnnote = String::new();
    if let Some(data) = read_opt(&h.cn_fail_file) {
        let days = data.split_whitespace().last().and_then(|value| value.parse::<i64>().ok()).unwrap_or(0);
        if days >= 3 {
            cnnote = format!("国内地址清单更新已连续 {} 天全部更新源不可达，请人工检查更新源与网络", days);
        }
    }
    let mut level = "ok".to_string(); let mut title = String::new(); let mut detail = String::new();
    if gate == "error" {
        level = "down".into(); title = "无法确认内网阻断规则".into(); detail = "请先断开校园出口，再检查防火墙和依赖。".into();
    } else if gate == "closed" && gate_reason.starts_with("认证") {
        level = "down".into(); title = "校园网认证尚未确认，内网已暂停外发".into();
        detail = format!("{}。可继续在局域网查看本页。", gate_reason);
        if fails >= 1 && !fage.is_empty() && num(&fage, 0) < 1800 {
            detail.push_str(&format!(" 最近记录连续登录失败 {} 次。", fails));
        }
    } else if gate == "closed" {
        level = "down".into();
        if gate_reason.contains("ua3f进程不在") {
            title = "伪装层没在工作，内网已被主动切断".into();
            detail = "UA3F 进程不在运行，内核不再把 TCP 送进伪装。闸门按 fail-closed 阻断内网到校园的转发，避免原始指纹外泄被封号。".into();
        } else {
            title = "伪装失效，内网已被主动切断".into();
            let r = if gate_reason.is_empty() { "（未记录）" } else { gate_reason.as_str() };
            detail = format!("闸门的五条证据没有全部成立：{}。同样是为了不让未伪装的流量出校园口。", r);
        }
    } else if net_state == "curfew" {
        level = "down".into(); title = "已认证但外网不通（疑似隐蔽宵禁）".into();
        let c = if code.is_empty() { "000".to_string() } else { code.clone() };
        let a = if age.is_empty() { "?".to_string() } else { age.clone() };
        detail = format!("门户仍在应答、登录可以成功，但外网探测连续没有回应（code={}，{} 秒前的结论）。学校可能只在特定时段放行认证服务器：这时重复登录没有用，脚本会继续探测，外网恢复后自动解除。白天长时间不恢复，再查校园网上游。", c, a);
    } else if net_state == "offline" {
        level = "down".into(); title = "校园网断线".into();
        let c = if code.is_empty() { "000".to_string() } else { code.clone() };
        let a = if age.is_empty() { "?".to_string() } else { age.clone() };
        detail = format!("出口探测没有回应（code={}，{} 秒前的结论）。先查网线与端口。", c, a);
    } else if net_state == "captive" {
        level = "warn".into();
        if fails >= 3 && !fage.is_empty() && num(&fage, 0) < 1800 {
            title = "校园网未认证，登录连续失败".into();
            let c = if code.is_empty() { "302".to_string() } else { code.clone() };
            detail = format!("探测返回 {}，campus-drcom 已连续失败 {} 次（最近一次 {} 秒前）。先确认口令没被改、账号没被门户风控；口令里的换行/引号也会让表单发不出去（日志有 'refusing to build' 就是这种）。", c, fails, fage);
        } else {
            title = "校园网未认证（被门户拦截）".into();
            let c = if code.is_empty() { "302".to_string() } else { code.clone() };
            detail = format!("探测返回 {}。campus-drcom 正在按退避节奏重试登录，通常 1–2 分钟恢复。", c);
        }
    } else if guard == "curfew" {
        level = "warn".into(); title = "已认证但外网不通（疑似隐蔽宵禁）".into();
        detail = "出口看门狗已标记隐蔽宵禁：门户可达、外网连续探测失败。重登无用，脚本继续探测，恢复后自动解除。".into();
    } else if guard == "degraded" {
        level = "warn".into(); title = "校园出口连续探测失败（已标记降级）".into();
        detail = "出口看门狗连续 3 次探测失败才打这个标记。认证许可单独判定，默认路由不变。".into();
    }
    if !blocked.is_empty() {
        let label = match blocked.as_str() {
            "install-hold" => "安装中暂停",
            "auth-lock" => "登录进行中",
            "disabled" => "认证已禁用",
            "offload" => "硬件加速开启",
            _ => "认证被阻止",
        };
        if level == "ok" {
            level = "warn".into();
            title = "出口看门狗暂停工作".into();
            detail = format!("认证被阻止（{}），看门狗暂停探测与重登，解除后自动恢复。", label);
        } else {
            detail.push_str(&format!(" 另：出口看门狗因「{}」暂停工作。", label));
        }
    }
    let since: i64 = if level == "ok" {
        let _ = fs::write(&h.since_file, "0\n");
        0
    } else {
        let raw = read_opt(&h.since_file).unwrap_or_default();
        let mut v = num(raw.trim(), 0);
        if v == 0 { v = now_unix(); let _ = fs::write(&h.since_file, format!("{}\n", v)); }
        v
    };
    format!("{{\"level\":\"{}\",\"title\":\"{}\",\"detail\":\"{}\",\"net\":\"{}\",\"code\":\"{}\",\"gate\":\"{}\",\"gate_reason\":\"{}\",\"guard\":\"{}\",\"cred\":\"{}\",\"cnnote\":\"{}\",\"since\":{}}}",
        level, jesc(&title), jesc(&detail), net_state, code, gate, jesc(&gate_reason), guard, jesc(&cred), jesc(&cnnote), since)
}

pub(crate) fn cgi_monitor() -> i32 {
    print!("Content-Type: application/json\r\nCache-Control: no-store\r\n\r\n");
    let p = env_or("MONITOR_OUT", "/tmp/monitor.json");
    match fs::read_to_string(&p) {
        Ok(s) if !s.is_empty() => print!("{}", s),
        _ => println!("{{\"err\":\"collector not running\"}}"),
    }
    0
}

fn uptime_float() -> Option<f64> {
    read_trim("/proc/uptime").ok()?.split_whitespace().next()?.parse::<f64>().ok()
}

pub(crate) fn jump() -> i32 {
    let method = env::var("REQUEST_METHOD").unwrap_or_default();
    if method != "GET" && method != "HEAD" {
        print!("Status: 405 Method Not Allowed\r\nAllow: GET, HEAD\r\n\r\n");
        return 0;
    }
    let server_addr = env::var("SERVER_ADDR").unwrap_or_default();
    if server_addr.is_empty() || !server_addr.bytes().all(|c| c.is_ascii_digit() || c == b'.') { return 1; }
    let mon = env_or("MONITOR_OUT", "/tmp/monitor.json");
    let mut ok = false;
    if !exists(&crate::langate::monitor_stopped()) && non_empty_file("/www/monitor/index.html")
        && is_executable("/www/cgi-bin/monitor") && non_empty_file(&mon)
        && let Some(nowf) = uptime_float()
            && let Ok(data) = fs::read_to_string(&mon) {
                let line = data.split('\n').next().unwrap_or("");
                if line.starts_with('{')
                    && let Some(pos) = line.find("\"up\":") {
                        let rest = &line[pos + 5..];
                        let digits: String = rest.chars().take_while(|c| c.is_ascii_digit()).collect();
                        if let Ok(up) = digits.parse::<f64>() {
                            let age = nowf as i64 - up as i64;
                            ok = (-1..=10).contains(&age);
                        }
                    }
            }
    if !ok {
        print!("Status: 503 Service Unavailable\r\nCache-Control: no-store\r\n\r\n");
        return 0;
    }
    print!("Status: 302 Found\r\nLocation: http://{}/monitor/\r\nCache-Control: no-store\r\nReferrer-Policy: no-referrer\r\nContent-Length: 0\r\n\r\n", server_addr);
    0
}

struct Collector { out: String, lan_if: String, wan_if: String, share: String, dev: String,
    phys_if: String, r24_if: String, r5_if: String, pin: String, nap: u64,
    cnt: u64, disk: String, sharej: String, emmc: String, health: String, has_disk: bool,
    clients: String, switch_dev: String, wired: String,
    wired_prev_rx: Option<f64>, wired_prev_tx: Option<f64>, wired_prev_time: Option<f64>,
    wired_rx_rate: f64, wired_tx_rate: f64,
    p_total: f64, p_idle: f64, p_now: f64, p_wr: f64, p_wt: f64, p_lr: f64, p_lt: f64,
    p_dr: f64, p_dw: f64, p_pr: f64, p_pt: f64, p24r: f64, p24t: f64, p5r: f64, p5t: f64,
    s_rx: f64, s_tx: f64 }

// ---- WiFi 连接设备（协商速率）----
// iwinfo <接口> assoclist 每台设备是一段：MAC 行 + RX/TX 两行（老固件可能没有速率行）。
// 只保留速率（Mbit/s，取整），MAC 不输出；页面按序号叫「设备1」「设备2」。
// 5G + 2.4G 各查一次实测约 7 ms CPU，所以只在 10 秒一次的慢刷新里查。
fn rate_mbit(rest: &str) -> i64 {
    let Some(offset) = rest.find(" MBit/s") else { return -1; };
    match rest[..offset].trim().parse::<f64>() {
        Ok(value) => value.round() as i64,
        Err(_) => -1,
    }
}

fn is_mac_line(line: &str) -> bool {
    let mac = line.split_whitespace().next().unwrap_or("");
    let parts: Vec<&str> = mac.split(':').collect();
    parts.len() == 6 && parts.iter().all(|part| part.len() == 2 && part.chars().all(|letter| letter.is_ascii_hexdigit()))
}

pub(crate) fn parse_assoclist(text: &str) -> String {
    let mut stations: Vec<(i64, i64)> = Vec::new();     // (tx 下行, rx 上行)
    let mut current: Option<(i64, i64)> = None;
    for line in text.lines() {
        let trimmed = line.trim();
        if is_mac_line(trimmed) {
            if let Some(station) = current.take() { stations.push(station); }
            current = Some((-1, -1));
            continue;
        }
        let Some(station) = current.as_mut() else { continue; };
        if let Some(rest) = trimmed.strip_prefix("TX:") {
            station.0 = rate_mbit(rest);
        } else if let Some(rest) = trimmed.strip_prefix("RX:") {
            station.1 = rate_mbit(rest);
        }
    }
    if let Some(station) = current.take() { stations.push(station); }
    let mut out = String::from("[");
    for (index, (tx, rx)) in stations.iter().enumerate() {
        if index > 0 { out.push(','); }
        out.push_str(&format!("{{\"tx\":{},\"rx\":{}}}", tx, rx));
    }
    out.push(']');
    out
}

fn assoc_json(iface: &str) -> String {
    let (out, ok) = run_stdout("iwinfo", &[iface, "assoclist"]);
    if !ok { return "null".into(); }
    parse_assoclist(&out)
}

fn clients_json(r5_if: &str, r24_if: &str) -> String {
    let w5 = assoc_json(r5_if);
    let w24 = assoc_json(r24_if);
    if w5 == "null" && w24 == "null" { return "null".into(); }
    format!("{{\"w5\":{},\"w24\":{}}}", w5, w24)
}

// ---- 有线端口（纯物理 LAN 口）累计字节 ----
// 从 swconfig 的 VLAN 端口列表里去掉带 t 的 CPU 口，再合计各物理口的 MIB 字节计数。
// RxByte 是客户端发来（上行），TxByte 是发给客户端（下行）。
fn parse_vlan_ports(text: &str) -> Vec<String> {
    for line in text.lines() {
        let trimmed = line.trim();
        if let Some(rest) = trimmed.strip_prefix("ports:") {
            return rest.split_whitespace()
                .filter(|port| !port.ends_with('t'))
                .map(|port| port.to_string())
                .collect();
        }
    }
    Vec::new()
}

fn parse_port_mib(text: &str, wanted_ports: &[String]) -> Option<(u64, u64)> {
    let mut current_port = String::new();
    let mut rx_sum: u64 = 0;
    let mut tx_sum: u64 = 0;
    let mut matched = false;
    for line in text.lines() {
        let trimmed = line.trim();
        if let Some(rest) = trimmed.strip_prefix("Port ")
            && let Some(port_num) = rest.strip_suffix(':')
        {
            current_port = port_num.trim().to_string();
            continue;
        }
        if current_port.is_empty() || !wanted_ports.iter().any(|port| port == &current_port) {
            continue;
        }
        let Some((key, value)) = trimmed.split_once(':') else { continue; };
        match key.trim() {
            "RxByte" => { rx_sum += value.trim().parse::<u64>().unwrap_or(0); matched = true; }
            "TxByte" => { tx_sum += value.trim().parse::<u64>().unwrap_or(0); matched = true; }
            _ => {}
        }
    }
    if matched { Some((rx_sum, tx_sum)) } else { None }
}

impl Collector {
    fn new() -> Self {
        Collector { out: env_or("MONITOR_OUT", "/tmp/monitor.json"),
            lan_if: env_or("LAN_IF", "br-lan"), wan_if: env_or("WAN_IF", "br-campus"), share: env_or("SHARE_DIR", "/mnt/disk"),
            dev: env_or("DEV", "mmcblk0"), phys_if: env_or("PHYS_IF", "eth0"), r24_if: env_or("R24_IF", "ra0"),
            r5_if: env_or("R5_IF", "rax0"), pin: env_or("PIN_STATUS", "/tmp/edge-dns.status"),
            nap: 1, cnt: 0,
            disk: "{\"root\":{\"used\":0,\"total\":1,\"pct\":0},\"tmp\":{\"used\":0,\"total\":1,\"pct\":0}}".into(),
            sharej: "{\"used\":0,\"total\":1,\"avail\":0,\"pct\":0}".into(),
            emmc: "{\"life\":\"-\",\"eol\":\"-\"}".into(), health: health_json(), has_disk: false,
            clients: "null".into(), switch_dev: env_or("SWITCH_DEV", "switch0"), wired: "null".into(),
            wired_prev_rx: None, wired_prev_tx: None, wired_prev_time: None,
            wired_rx_rate: 0.0, wired_tx_rate: 0.0,
            p_total: 0.0, p_idle: 0.0, p_now: 0.0, p_wr: 0.0, p_wt: 0.0, p_lr: 0.0, p_lt: 0.0,
            p_dr: 0.0, p_dw: 0.0, p_pr: 0.0, p_pt: 0.0, p24r: 0.0, p24t: 0.0, p5r: 0.0, p5t: 0.0,
            s_rx: 0.0, s_tx: 0.0 }
    }
    fn wired_sample(&self) -> Option<(f64, f64)> {
        let entries = fs::read_dir(format!("/sys/class/net/{}/brif", self.lan_if)).ok()?;
        let mut vlan_id: Option<String> = None;
        for entry in entries.flatten() {
            let name = entry.file_name().to_string_lossy().into_owned();
            if let Some((_, vlan)) = name.rsplit_once('.')
                && !vlan.is_empty()
            {
                vlan_id = Some(vlan.to_string());
                break;
            }
        }
        let vlan_id = vlan_id?;
        let (vlan_out, vlan_ok) = run_stdout("swconfig", &["dev", &self.switch_dev, "vlan", &vlan_id, "show"]);
        if !vlan_ok { return None; }
        let wanted_ports = parse_vlan_ports(&vlan_out);
        if wanted_ports.is_empty() { return None; }
        let (mib_out, mib_ok) = run_stdout("swconfig", &["dev", &self.switch_dev, "show"]);
        if !mib_ok { return None; }
        let (rx_total, tx_total) = parse_port_mib(&mib_out, &wanted_ports)?;
        Some((rx_total as f64, tx_total as f64))
    }
    fn df_used_total(path: &str) -> Option<(f64, f64, f64)> {
        let (out, ok) = run_stdout("df", &["-k", path]);
        if !ok { return None; }
        let lines: Vec<&str> = out.lines().collect();
        if lines.len() < 2 { return None; }
        let f: Vec<&str> = lines[1].split_whitespace().collect();
        if f.len() < 4 { return None; }
        Some((f[2].parse().ok()?, f[1].parse().ok()?, f[3].parse().ok()?))
    }
    // 只认挂在非根文件系统上的路径：目录留在根文件系统里时 df 也能跑通，会给根分区的数字。
    fn df_mounted_usage(path: &str) -> Option<(f64, f64, f64)> {
        let (out, ok) = run_stdout("df", &["-k", path]);
        if !ok { return None; }
        let lines: Vec<&str> = out.lines().collect();
        if lines.len() < 2 { return None; }
        let fields: Vec<&str> = lines[1].split_whitespace().collect();
        if fields.len() < 6 || fields[5] == "/" { return None; }
        Some((fields[2].parse().ok()?, fields[1].parse().ok()?, fields[3].parse().ok()?))
    }
    fn refresh_slow(&mut self) {
        let (dev, _) = default_route();
        if !dev.is_empty() { self.wan_if = dev; }
        let pct = |u: f64, t: f64| if t > 0.0 { 100.0 * u / t } else { 0.0 };
        let (ru, rt) = Self::df_used_total("/").map(|(u,t,_)| (u,t)).unwrap_or((0.0,1.0));
        let (tu, tt) = Self::df_used_total("/tmp").map(|(u,t,_)| (u,t)).unwrap_or((0.0,1.0));
        self.disk = format!("{{\"root\":{{\"used\":{:.0},\"total\":{:.0},\"pct\":{:.1}}},\"tmp\":{{\"used\":{:.0},\"total\":{:.0},\"pct\":{:.1}}}}}", ru, rt, pct(ru,rt), tu, tt, pct(tu,tt));
        let share_usage = Self::df_mounted_usage(&self.share);
        if let Some((su, st, sa)) = share_usage {
            self.sharej = format!("{{\"used\":{:.0},\"total\":{:.0},\"avail\":{:.0},\"pct\":{:.1}}}", su, st, sa, pct(su, st));
        } else {
            self.sharej = "{\"used\":0,\"total\":1,\"avail\":0,\"pct\":0}".into();
        }
        // 外置盘：块设备存在，或 SHARE_DIR 挂在非根文件系统上；两者都没有时面板改用有线端口卡片。
        self.has_disk = exists(&format!("/sys/block/{}", self.dev)) || share_usage.is_some();
        let base = format!("/sys/block/{}/device", self.dev);
        if let Ok(life) = read_trim(&format!("{}/life_time", base)) {
            let eol = read_trim(&format!("{}/pre_eol_info", base)).unwrap_or_default();
            self.emmc = format!("{{\"life\":\"{}\",\"eol\":\"{}\"}}", life, eol);
        }
        // 没有外置盘时读交换芯片物理 LAN 口的累计字节，10 秒算一次平均速率，中间沿用上一次的值。
        if !self.has_disk
            && let Some((rx_total, tx_total)) = self.wired_sample()
        {
            let sample_time = uptime_float().unwrap_or(0.0);
            if let (Some(prev_rx), Some(prev_tx), Some(prev_time)) =
                (self.wired_prev_rx, self.wired_prev_tx, self.wired_prev_time) {
                let elapsed = if sample_time > prev_time { sample_time - prev_time } else { 1.0 };
                self.wired_rx_rate = if rx_total >= prev_rx { (rx_total - prev_rx) / elapsed } else { 0.0 };
                self.wired_tx_rate = if tx_total >= prev_tx { (tx_total - prev_tx) / elapsed } else { 0.0 };
            }
            self.wired_prev_rx = Some(rx_total);
            self.wired_prev_tx = Some(tx_total);
            self.wired_prev_time = Some(sample_time);
            self.wired = format!("{{\"rx\":{:.0},\"tx\":{:.0}}}", self.wired_rx_rate, self.wired_tx_rate);
        }
        // 刷新共享 netstate 缓存，并把结果落到 /tmp/monitor.ns.json 供面板/健康检查读取。
        let st = netstate::state(-1);
        let ns_path = env_or("NET_JSON", "/tmp/monitor.ns.json");
        if write_atomic(&ns_path, &format!("{}\n", st.json()), 0o644).is_err()
            && log_gate("/tmp/monitor.ns-write-fail.stamp", "fail", 600) {
                log_msg("monitor", "warn", "monitor.ns_write_failed", &format!("写入 {} 失败", ns_path));
            }
        let h = health_json(); if !h.is_empty() { self.health = h; }
        self.clients = clients_json(&self.r5_if, &self.r24_if);
    }
    fn pin_list(&self) -> String {
        // PIN_STATUS 优先；/tmp/dns-pin.status 仅作旧版兼容回退（新部署不再写该文件）。
        let p = if non_empty_file(&self.pin) { self.pin.clone() } else if non_empty_file("/tmp/dns-pin.status") { "/tmp/dns-pin.status".into() } else { return String::new(); };
        let Ok(data) = fs::read_to_string(p) else { return String::new(); };
        data.lines().map(|l| l.trim().to_string()).filter(|l| !l.is_empty()).collect::<Vec<_>>().join(",")
    }
    fn step(&mut self) -> String {
        if self.cnt.is_multiple_of(10) { self.refresh_slow(); }
        let nowf = uptime_float().unwrap_or_else(|| read_trim("/proc/uptime").ok().and_then(|s| s.split_whitespace().next().and_then(|x| x.parse().ok())).unwrap_or(0.0));
        let mut total = 0.0; let mut idle = 0.0;
        if let Ok(data) = read_trim("/proc/stat") {
            let f: Vec<&str> = data.split_whitespace().collect();
            if f.len() >= 9 && f[0] == "cpu" {
                for value in f.iter().skip(1).take(8) { total += value.parse::<f64>().unwrap_or(0.0); }
                idle = f[4].parse::<f64>().unwrap_or(0.0) + f[5].parse::<f64>().unwrap_or(0.0);
            }
        }
        let mut wr=0.0; let mut wt=0.0; let mut lr=0.0; let mut lt=0.0; let mut pr=0.0; let mut pt=0.0; let mut ar=0.0; let mut at=0.0; let mut br=0.0; let mut bt=0.0;
        if let Ok(data) = fs::read_to_string("/proc/net/dev") {
            for line in data.lines() {
                if let Some(idx) = line.find(':') {
                    let name = line[..idx].trim();
                    let f: Vec<&str> = line[idx+1..].split_whitespace().collect();
                    if f.len() < 10 { continue; }
                    let rx: f64 = f[0].parse().unwrap_or(0.0); let tx: f64 = f[8].parse().unwrap_or(0.0);
                    if name == self.wan_if { wr=rx; wt=tx; } else if name == self.lan_if { lr=rx; lt=tx; }
                    else if name == self.phys_if { pr=rx; pt=tx; } else if name == self.r24_if { ar=rx; at=tx; }
                    else if name == self.r5_if { br=rx; bt=tx; }
                }
            }
        }
        let (mut drd, mut dwr) = (0.0, 0.0);
        if let Ok(data) = read_trim(&format!("/sys/block/{}/stat", self.dev)) {
            let f: Vec<&str> = data.split_whitespace().collect();
            if f.len() >= 7 { drd = f[2].parse::<f64>().unwrap_or(0.0) * 512.0; dwr = f[6].parse::<f64>().unwrap_or(0.0) * 512.0; }
        }
        let (mut mt, mut ma) = (0.0, 0.0);
        if let Ok(data) = fs::read_to_string("/proc/meminfo") {
            for line in data.lines() {
                let f: Vec<&str> = line.split_whitespace().collect();
                if f.len() < 2 { continue; }
                if line.starts_with("MemTotal:") { mt = f[1].parse().unwrap_or(0.0); }
                if line.starts_with("MemAvailable:") { ma = f[1].parse().unwrap_or(0.0); }
                if mt != 0.0 && ma != 0.0 { break; }
            }
        }
        let temp = read_trim("/sys/class/thermal/thermal_zone0/temp").ok().and_then(|s| s.parse::<f64>().ok()).unwrap_or(0.0) / 1000.0;
        let conn = read_trim("/proc/sys/net/netfilter/nf_conntrack_count").ok().and_then(|s| s.parse::<f64>().ok()).unwrap_or(0.0);
        let cmax = read_trim("/proc/sys/net/netfilter/nf_conntrack_max").ok().and_then(|s| s.parse::<f64>().ok()).unwrap_or(0.0);
        let mut lav = vec!["0".to_string(),"0".into(),"0".into()];
        if let Ok(data) = read_trim("/proc/loadavg") {
            let f: Vec<String> = data.split_whitespace().map(|s| s.to_string()).collect();
            if f.len() >= 3 { lav = f[..3].to_vec(); }
        }
        let mut dt = nowf - self.p_now;
        if dt <= 0.0 || dt > 60.0 { dt = 1.0; }
        let rate = |cur: f64, prev: f64| if cur < prev { 0.0 } else { (cur - prev) / dt };
        let dtotal = total - self.p_total; let didle = idle - self.p_idle;
        let usage = if dtotal > 0.0 { 100.0 * (dtotal - didle) / dtotal } else { 0.0 };
        let rx = rate(wr, self.p_wr); let tx = rate(wt, self.p_wt);
        let lrx = rate(lr, self.p_lr); let ltx = rate(lt, self.p_lt);
        let prx = rate(pr, self.p_pr); let ptx = rate(pt, self.p_pt);
        let arx = rate(ar, self.p24r); let atx = rate(at, self.p24t);
        let brx = rate(br, self.p5r); let btx = rate(bt, self.p5t);
        let dir = rate(drd, self.p_dr); let diw = rate(dwr, self.p_dw);
        let used = mt - ma;
        self.s_rx = (self.s_rx + rx * dt).trunc(); self.s_tx = (self.s_tx + tx * dt).trunc();
        let plist = self.pin_list();
        let out = format!("{{\"t\":{},\"up\":{:.0},\"cpu\":{{\"usage\":{:.1},\"temp\":{:.1},\"load\":[{},{},{}]}},\"mem\":{{\"total\":{:.0},\"avail\":{:.0},\"used\":{:.0},\"pct\":{:.1}}},\"disk\":{},\"share\":{},\"net\":{{\"wan\":{{\"rx\":{:.0},\"tx\":{:.0},\"rx_total\":{:.0},\"tx_total\":{:.0}}},\"lan\":{{\"rx\":{:.0},\"tx\":{:.0},\"rx_total\":{:.0},\"tx_total\":{:.0}}},\"s_rx\":{:.0},\"s_tx\":{:.0}}},\"phys\":{{\"rx\":{:.0},\"tx\":{:.0}}},\"wifi\":{{\"r24\":{{\"rx\":{:.0},\"tx\":{:.0}}},\"r5\":{{\"rx\":{:.0},\"tx\":{:.0}}}}},\"conn\":{{\"n\":{:.0},\"max\":{:.0}}},\"dio\":{{\"r\":{:.0},\"w\":{:.0},\"r_total\":{:.0},\"w_total\":{:.0}}},\"has_disk\":{},\"wired\":{},\"emmc\":{},\"clients\":{},\"pin\":[{}],\"health\":{}}}",
            now_unix(), nowf, usage, temp, lav[0], lav[1], lav[2], mt, ma, used, if mt > 0.0 { 100.0 * used / mt } else { 0.0 },
            self.disk, self.sharej, rx, tx, wr, wt, lrx, ltx, lr, lt, self.s_rx, self.s_tx, prx, ptx, arx, atx, brx, btx,
            conn, cmax, dir, diw, drd, dwr, self.has_disk, self.wired, self.emmc, self.clients, plist, self.health);
        if write_atomic(&self.out, &format!("{}\n", out), 0o644).is_err()
            && log_gate("/tmp/monitor.write-fail.stamp", "fail", 600) {
                log_msg("monitor", "warn", "monitor.write_failed", &format!("写入 {} 失败", self.out));
            }
        self.p_total = total; self.p_idle = idle; self.p_now = nowf;
        self.p_wr = wr; self.p_wt = wt; self.p_lr = lr; self.p_lt = lt; self.p_dr = drd; self.p_dw = dwr;
        self.p_pr = pr; self.p_pt = pt; self.p24r = ar; self.p24t = at; self.p5r = br; self.p5t = bt; self.cnt += 1;
        out
    }
    fn run(&mut self) -> i32 {
        loop { let _ = self.step(); thread::sleep(Duration::from_secs(self.nap)); }
    }
}

pub(crate) fn monitor_daemon() -> i32 { Collector::new().run() }

#[cfg(test)]
mod tests {
    use super::*;

    fn tmp_dir(tag: &str) -> std::path::PathBuf {
        let d = std::env::temp_dir().join(format!("campusnet-monitor-{}-{}-{}", tag, std::process::id(), now_unix()));
        let _ = fs::create_dir_all(&d);
        d
    }

    #[test]
    fn health_reads_net_json_not_unknown() {
        let d = tmp_dir("health");
        let p = |name: &str| d.join(name).to_string_lossy().into_owned();
        fs::write(p("ns.json"), "{\"state\":\"online\",\"code\":\"204\",\"age\":\"5\",\"source\":\"cache\"}\n").unwrap();
        let h = HealthPaths {
            ns_json: p("ns.json"), gate_state: p("gate"), guard_state: p("guard"), guard_blocked: p("blocked"),
            fail_file: p("fail"), since_file: p("since"), cred_files: p("no-creds"), cn_fail_file: p("cnfail"),
        };
        let out = health_json_paths(&h);
        assert!(out.contains("\"net\":\"online\""), "health 应读取 netstate 缓存写入的 monitor.ns.json: {}", out);
        assert!(!out.contains("\"net\":\"unknown\""));
        let _ = fs::remove_dir_all(&d);
    }

    #[test]
    fn health_reports_blocked_guard_reason() {
        let d = tmp_dir("blocked");
        let p = |name: &str| d.join(name).to_string_lossy().into_owned();
        fs::write(p("ns.json"), "{\"state\":\"online\",\"code\":\"204\",\"age\":\"5\",\"source\":\"cache\"}\n").unwrap();
        fs::write(p("blocked"), "install-hold\n").unwrap();
        let h = HealthPaths {
            ns_json: p("ns.json"), gate_state: p("gate"), guard_state: p("guard"), guard_blocked: p("blocked"),
            fail_file: p("fail"), since_file: p("since"), cred_files: p("no-creds"), cn_fail_file: p("cnfail"),
        };
        let out = health_json_paths(&h);
        assert!(out.contains("\"level\":\"warn\""), "blocked 时健康状态应升级为 warn: {}", out);
        assert!(out.contains("出口看门狗暂停工作"));
        assert!(out.contains("安装中暂停"));
        let _ = fs::remove_dir_all(&d);
    }

    #[test]
    fn health_reports_cn_fail_note_only_after_three_days() {
        let d = tmp_dir("cnnote");
        let p = |name: &str| d.join(name).to_string_lossy().into_owned();
        fs::write(p("ns.json"), "{\"state\":\"online\",\"code\":\"204\",\"age\":\"5\",\"source\":\"cache\"}\n").unwrap();
        fs::write(p("cnfail"), "1798896285 2\n").unwrap();
        let h = HealthPaths {
            ns_json: p("ns.json"), gate_state: p("gate"), guard_state: p("guard"), guard_blocked: p("blocked"),
            fail_file: p("fail"), since_file: p("since"), cred_files: p("no-creds"), cn_fail_file: p("cnfail"),
        };
        let out_short = health_json_paths(&h);
        assert!(out_short.contains("\"cnnote\":\"\""));
        fs::write(p("cnfail"), "1798896285 3\n").unwrap();
        let out_long = health_json_paths(&h);
        assert!(out_long.contains("国内地址清单更新已连续 3 天全部更新源不可达"));
        let _ = fs::remove_dir_all(&d);
    }

    #[test]
    fn assoclist_parses_tx_rx_rates_and_skips_mac() {
        let sample = "\
aa:bb:cc:dd:ee:01  -60 dBm / unknown (SNR -60)  0 ms ago
\tRX: 1080.0 MBit/s, HE-MCS 10, 80MHz, HE-NSS 2, HE-GI 0, HE-DCM 0         0 Pkts.
\tTX: 1201.0 MBit/s, HE-MCS 11, 80MHz, HE-NSS 2, HE-GI 0, HE-DCM 0         0 Pkts.
\texpected throughput: unknown

aa:bb:cc:dd:ee:02  -65 dBm / unknown (SNR -65)  0 ms ago
\tRX: 906.0 MBit/s, HE-MCS 9, 80MHz, HE-NSS 2, HE-GI 1, HE-DCM 0         0 Pkts.
\tTX: 1201.0 MBit/s, HE-MCS 11, 80MHz, HE-NSS 2, HE-GI 0, HE-DCM 0         0 Pkts.
";
        assert_eq!(parse_assoclist(sample), "[{\"tx\":1201,\"rx\":1080},{\"tx\":1201,\"rx\":906}]");
    }

    #[test]
    fn assoclist_without_rate_lines_reports_unknown() {
        let sample = "aa:bb:cc:dd:ee:03  -45 dBm / unknown (SNR -45)  13000 ms ago\n";
        assert_eq!(parse_assoclist(sample), "[{\"tx\":-1,\"rx\":-1}]");
        assert_eq!(parse_assoclist(""), "[]");
    }

    #[test]
    fn swconfig_vlan_and_mib_parse() {
        let vlan = "VLAN 1:\n\tvid: 1\n\tports: 1 2 3 4 6t\n";
        assert_eq!(parse_vlan_ports(vlan), vec!["1", "2", "3", "4"]);
        let mib = "\
Port 0:
\tTxByte     : 100
\tRxByte     : 200
Port 1:
\tTxByte     : 10
\tRxByte     : 20
Port 2:
\tTxByte     : 5
\tRxByte     : 7
Port 6:
\tTxByte     : 1000
\tRxByte     : 2000
";
        let wanted_ports: Vec<String> = vec!["1".into(), "2".into(), "3".into(), "4".into()];
        assert_eq!(parse_port_mib(mib, &wanted_ports), Some((27, 15)));
        assert_eq!(parse_port_mib("", &wanted_ports), None);
    }
}
