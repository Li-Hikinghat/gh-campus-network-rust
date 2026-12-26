use std::fs;
use crate::util::*;

pub(crate) const AUTH_SET: &str = "LAN_GATE_AUTH";
pub(crate) const READY_SET: &str = "LAN_GATE_READY";
pub(crate) const PANEL_SET: &str = "LAN_GATE_PANEL";
pub(crate) const GATE_PORT: i32 = 18081;
pub(crate) const HOLD_FILE: &str = "/tmp/lan-gate-installing";
pub(crate) const EPOCH_FILE: &str = "/tmp/lan-gate-revoked";
pub(crate) const UPLINK_FILE: &str = "/tmp/lan-gate-uplink";
pub(crate) const MONITOR_STOPPED: &str = "/tmp/monitor-stopped";
pub(crate) const MONITOR_INDEX: &str = "/www/monitor/index.html";
pub(crate) const MONITOR_CGI: &str = "/www/cgi-bin/monitor";
pub(crate) const MONITOR_JSON: &str = "/tmp/monitor.json";
pub(crate) const MONITOR_JUMP: &str = "/usr/libexec/monitor-jump/jump";

// 路径统一从环境变量取默认值：写入方与读取方共用同一组覆盖名，测试与排障可整体改道。
pub(crate) fn hold_file() -> String { env_or("LAN_GATE_HOLD_FILE", HOLD_FILE) }
pub(crate) fn epoch_file() -> String { env_or("LAN_GATE_EPOCH_FILE", EPOCH_FILE) }
pub(crate) fn uplink_file() -> String { env_or("LAN_GATE_UPLINK_FILE", UPLINK_FILE) }
pub(crate) fn monitor_stopped() -> String { env_or("MONITOR_STOPPED", MONITOR_STOPPED) }
pub(crate) fn drcom_lock() -> String { env_or("CAMPUS_DRCOM_LOCK", "/tmp/campus-drcom.lock") }

#[derive(Clone, Default)]
pub(crate) struct Gate { pub iface: String, pub net: String, pub ip: String }

pub(crate) fn device(name: &str) -> String { uci_l3_device(name) }

impl Gate {
    pub(crate) fn lan(&mut self) -> bool {
        let mut dev = device("lan");
        if dev.is_empty() { dev = "br-lan".into(); }
        self.iface = dev;
        self.net.clear(); self.ip.clear();
        let (out, _) = run_stdout("ip", &["-4", "addr", "show", "dev", &self.iface]);
        if let Some((ip, net)) = iface_ipv4_net(&out) { self.ip = ip; self.net = net; }
        !self.ip.is_empty() && self.net != format!("{}/0", self.ip)
    }
    pub(crate) fn uplink(&self) -> Option<String> {
        let dev = device("campus");
        if dev.is_empty() { return None; }
        let out = run_stdout("ip", &["-4", "route", "show", "default"]).0;
        let mut route_dev = String::new();
        for line in out.lines() {
            let f: Vec<&str> = line.split_whitespace().collect();
            if !f.contains(&"default") { continue; }
            for i in 0..f.len().saturating_sub(1) {
                if f[i] == "dev" { route_dev = f[i + 1].to_string(); break; }
            }
            break;
        }
        if dev != route_dev { return None; }
        let addr = iface_ipv4(&dev);
        if addr.is_empty() { return None; }
        Some(format!("{} {}", dev, addr))
    }
    pub(crate) fn revoke(&self) -> bool {
        let raw = uptime_raw().unwrap_or_default();
        let first = raw.split(' ').next().unwrap_or("").to_string();
        let _ = write_file(&epoch_file(), &format!("{} {}\n", std::process::id(), first));
        let (_, ok) = run_stdout("ipset", &["flush", AUTH_SET]);
        let _ = run_stdout("ipset", &["flush", READY_SET]);
        ok
    }
    /// 认证被阻止的原因：ok / install-hold / auth-lock / disabled / offload。
    pub(crate) fn auth_block_reason(&self) -> &'static str {
        if exists(&hold_file()) { return "install-hold"; }
        if is_dir(&drcom_lock()) { return "auth-lock"; }
        if !uci_enabled("campus-drcom.main.enabled").unwrap_or(true) { return "disabled"; }
        if !check_offload() { return "offload"; }
        "ok"
    }
    pub(crate) fn can_auth(&self) -> bool { self.auth_block_reason() == "ok" }
    pub(crate) fn publish(&self, code: &str, uplink: &str, epoch: &str) -> bool {
        if code != "204" || uplink.is_empty() || epoch.is_empty() { let _ = self.revoke(); return false; }
        let mut g = Gate::default(); if !g.lan() { let _ = self.revoke(); return false; }
        if !self.can_auth() { let _ = self.revoke(); return false; }
        let Some(up) = self.uplink() else { let _ = self.revoke(); return false; };
        if up != uplink { let _ = self.revoke(); return false; }
        if epoch != read_epoch() { let _ = self.revoke(); return false; }
        if write_file(&uplink_file(), &format!("{}\n", uplink)).is_err() { let _ = self.revoke(); return false; }
        if !run_stdout("ipset", &["add", AUTH_SET, &g.net, "timeout", "40", "-exist"]).1 { let _ = self.revoke(); return false; }
        if epoch != read_epoch() || !self.can_auth() { let _ = self.revoke(); return false; }
        true
    }
    pub(crate) fn authorized(&self) -> bool {
        if !self.can_auth() || self.ip.is_empty() { return false; }
        let Some(current) = self.uplink() else { return false; };
        let saved = read_trim(&uplink_file()).unwrap_or_default().trim().to_string();
        if current != saved { return false; }
        run_stdout("ipset", &["test", AUTH_SET, &self.ip]).1
    }
    fn hold_rule(&self, action: &str, table: &str, hook: &str) -> bool {
        let mut args: Vec<String> = vec!["-t".into(), table.into(), action.into(), hook.into()];
        if action == "-I" && table == "raw" { /* kept for parity below */ }
        if action == "-I" { args.push("1".into()); }
        args.extend(["-i".into(), self.iface.clone()]);
        if table == "raw" { args.extend(["-m".into(), "addrtype".into(), "!".into(), "--dst-type".into(), "LOCAL,BROADCAST".into()]); }
        args.extend(["-m".into(), "comment".into(), "--comment".into(), "LAN_GATE_HOLD".into(), "-j".into(), "DROP".into()]);
        let av: Vec<&str> = args.iter().map(|s| s.as_str()).collect();
        iptables(&av).1
    }
    fn insert(cmd: &str, table: &str, hook: &str, args: &[&str]) -> bool {
        let run = |a: &[&str]| if cmd == "ip6tables" { ip6tables(a) } else { iptables(a) };
        let mut chk = vec!["-t", table, "-C", hook]; chk.extend_from_slice(args);
        if run(&chk).1 { return true; }
        let mut ins = vec!["-t", table, "-I", hook, "1"]; ins.extend_from_slice(args);
        run(&ins).1
    }
    pub(crate) fn block(&self) -> bool {
        if !self.hold_rule("-C", "filter", "FORWARD") && !self.hold_rule("-I", "filter", "FORWARD") { return false; }
        if !self.hold_rule("-C", "raw", "PREROUTING") && !self.hold_rule("-I", "raw", "PREROUTING") { return false; }
        true
    }
    pub(crate) fn ipv6(&self) -> bool {
        if !is_dir("/proc/sys/net/ipv6") { return true; }
        if !Gate::insert("ip6tables", "filter", "FORWARD", &["-i", &self.iface, "-j", "DROP"]) { return false; }
        Gate::insert("ip6tables", "raw", "PREROUTING", &["-i", &self.iface, "!", "-d", "ff02::/16", "-m", "addrtype", "!", "--dst-type", "LOCAL", "-j", "DROP"])
    }
    fn chain(&self, table: &str, chain: &str) -> bool {
        if !iptables(&["-t", table, "-N", chain]).1
            && !iptables(&["-t", table, "-F", chain]).1 { return false; }
        if table == "raw" {
            if !iptables(&["-t", "raw", "-A", chain, "-m", "addrtype", "--dst-type", "LOCAL,BROADCAST", "-j", "RETURN"]).1 { return false; }
            if !iptables(&["-t", "raw", "-A", chain, "-p", "tcp", "--dport", "80", "-m", "set", "!", "--match-set", AUTH_SET, "src", "-m", "set", "--match-set", PANEL_SET, "src", "-j", "RETURN"]).1 { return false; }
        }
        if !iptables(&["-t", table, "-A", chain, "-m", "set", "--match-set", AUTH_SET, "src", "-m", "set", "--match-set", READY_SET, "src", "-j", "RETURN"]).1 { return false; }
        iptables(&["-t", table, "-A", chain, "-j", "DROP"]).1
    }
    fn first(&self, table: &str, hook: &str, tag: &str, args: &[&str]) -> bool {
        let mut chk = vec!["-t", table, "-C", hook]; chk.extend_from_slice(args);
        if iptables(&chk).1 {
            let out = iptables(&["-t", table, "-S", hook, "1"]).0;
            if out.contains(tag) { return true; }
            let mut del = vec!["-t", table, "-D", hook]; del.extend_from_slice(args);
            if !iptables(&del).1 { return false; }
        }
        let mut ins = vec!["-t", table, "-I", hook, "1"]; ins.extend_from_slice(args);
        iptables(&ins).1
    }
    pub(crate) fn redirect(&self) -> bool {
        let base = ["-i", &self.iface, "-p", "tcp", "--dport", "80", "-m", "addrtype", "!", "--dst-type", "LOCAL,BROADCAST", "-m", "set", "!", "--match-set", AUTH_SET, "src", "-m", "set", "--match-set", PANEL_SET, "src"];
        let mut nat: Vec<&str> = base.to_vec(); nat.extend(["-j", "REDIRECT", "--to-ports", "18081"]);
        if !self.first("nat", "PREROUTING", PANEL_SET, &nat) { return false; }
        let mut man: Vec<&str> = base.to_vec(); man.extend(["-j", "ACCEPT"]);
        self.first("mangle", "PREROUTING", PANEL_SET, &man)
    }
    pub(crate) fn check(&self) -> bool {
        if is_dir("/proc/sys/net/ipv6") {
            if !ip6tables(&["-C", "FORWARD", "-i", &self.iface, "-j", "DROP"]).1 { return false; }
            if !ip6tables(&["-t", "raw", "-C", "PREROUTING", "-i", &self.iface, "!", "-d", "ff02::/16", "-m", "addrtype", "!", "--dst-type", "LOCAL", "-j", "DROP"]).1 { return false; }
        }
        if !iptables(&["-t", "raw", "-C", "PREROUTING", "-i", &self.iface, "-j", "LAN_GATE_IN"]).1 { return false; }
        if !iptables(&["-t", "raw", "-C", "LAN_GATE_IN", "-j", "DROP"]).1 { return false; }
        if !iptables(&["-C", "FORWARD", "-i", &self.iface, "-j", "LAN_GATE_FWD"]).1 { return false; }
        if !iptables(&["-C", "INPUT", "-i", &self.iface, "-m", "addrtype", "!", "--dst-type", "LOCAL,BROADCAST", "-j", "LAN_GATE_FWD"]).1 { return false; }
        if !iptables(&["-C", "LAN_GATE_FWD", "-j", "DROP"]).1 { return false; }
        if self.hold_rule("-C", "filter", "FORWARD") { return false; }
        if self.hold_rule("-C", "raw", "PREROUTING") { return false; }
        true
    }
    pub(crate) fn arm(&mut self) -> bool {
        if !self.lan() { return false; }
        let _ = self.revoke();
        if !self.block() { return false; }
        if !self.ipv6() { return false; }
        for setname in [AUTH_SET, READY_SET, PANEL_SET] {
            if !run_stdout("ipset", &["create", setname, "hash:net", "family", "inet", "timeout", "40", "-exist"]).1 { return false; }
            if !run_stdout("ipset", &["flush", setname]).1 { return false; }
        }
        if !self.chain("raw", "LAN_GATE_IN") { return false; }
        if !self.chain("filter", "LAN_GATE_FWD") { return false; }
        if !self.first("filter", "FORWARD", "LAN_GATE_FWD", &["-i", &self.iface, "-j", "LAN_GATE_FWD"]) { return false; }
        if !self.first("filter", "INPUT", "LAN_GATE_FWD", &["-i", &self.iface, "-m", "addrtype", "!", "--dst-type", "LOCAL,BROADCAST", "-j", "LAN_GATE_FWD"]) { return false; }
        if !self.first("raw", "PREROUTING", "LAN_GATE_IN", &["-i", &self.iface, "-j", "LAN_GATE_IN"]) { return false; }
        if !self.hold_rule("-D", "raw", "PREROUTING") { return false; }
        if !self.hold_rule("-D", "filter", "FORWARD") { return false; }
        self.check()
    }
    pub(crate) fn update_panel(&mut self) {
        if self.panel_ok() && self.redirect()
            && run_stdout("ipset", &["add", PANEL_SET, &self.net, "timeout", "25", "-exist"]).1 && !exists(&monitor_stopped()) { return; }
        let _ = run_stdout("ipset", &["flush", PANEL_SET]);
    }
    pub(crate) fn panel_ok(&self) -> bool {
        if exists(&monitor_stopped()) || self.ip.is_empty() { return false; }
        if !non_empty_file(MONITOR_INDEX) || !is_executable(MONITOR_CGI) || !non_empty_file(MONITOR_JSON) || !is_executable(MONITOR_JUMP) { return false; }
        let target = format!("http://{}/monitor/", self.ip);
        match http_probe(&self.iface, &format!("http://{}/monitor/", self.ip)) {
            Some((_, 200, _)) => {}
            _ => return false,
        }
        let body = match http_probe(&self.iface, &format!("http://{}/cgi-bin/monitor", self.ip)) { Some((b, code, _)) if code < 400 => b, _ => return false };
        let sample = match body.find("{\"t\":") { Some(pos) => {
            let rest = &body[pos..];
            let up_pos = match rest.find("\"up\":") { Some(p) => p + 5, None => return false };
            let digits: String = rest[up_pos..].chars().take_while(|c| c.is_ascii_digit()).collect();
            match digits.parse::<i64>() { Ok(v) => v, Err(_) => return false }
        }, None => return false };
        let now = match uptime_seconds() { Ok(v) => v, Err(_) => return false };
        let age = now - sample;
        if !(-1..=10).contains(&age) { return false; }
        for path in ["/", "/generate_204"] {
            let url = format!("http://{}:{}{}", self.ip, GATE_PORT, path);
            match http_probe(&self.iface, &url) {
                Some((_, 302, Some(redir))) if redir == target => {}
                _ => return false,
            }
        }
        true
    }
}

pub(crate) fn check_offload() -> bool {
    for opt in ["flow_offloading", "flow_offloading_hw"] {
        if let Some(v) = uci_get(&format!("firewall.@defaults[0].{}", opt)) {
            match v.trim() { "1" | "on" | "yes" | "true" | "enabled" => return false, _ => {} }
        }
    }
    if let Ok(data) = fs::read_to_string("/sys/kernel/debug/hnat/hook_toggle")
        && data.to_lowercase().contains("enabled") { return false; }
    true
}
fn read_epoch() -> String { read_trim(&epoch_file()).unwrap_or_default().trim().to_string() }

pub(crate) fn iptables(args: &[&str]) -> (String, bool) {
    let mut v = vec!["-w", "2"];
    v.extend_from_slice(args);
    run_stdout("iptables", &v)
}
pub(crate) fn ip6tables(args: &[&str]) -> (String, bool) {
    let mut v = vec!["-w", "2"];
    v.extend_from_slice(args);
    run_stdout("ip6tables", &v)
}

fn http_probe(iface: &str, target: &str) -> Option<(String, i32, Option<String>)> {
    let out = run_stdout("curl", &["-q", "-4", "--interface", iface, "--noproxy", "*", "-s", "-m", "2", "-i", target]).0;
    let (head, body) = match out.find("\r\n\r\n") { Some(i) => (&out[..i], &out[i+4..]), None => match out.find("\n\n") { Some(i) => (&out[..i], &out[i+2..]), None => (&out[..], "") } };
    let mut lines = head.lines();
    let first = lines.next().unwrap_or("");
    let status = first.split_whitespace().nth(1).and_then(|s| s.parse::<i32>().ok()).unwrap_or(0);
    let mut redirect = None;
    for line in lines {
        let low = line.to_lowercase();
        if let Some(pos) = low.find("location:") {
            let loc = line[pos + 9..].trim().to_string();
            if loc.starts_with("http://") || loc.starts_with("https://") { redirect = Some(loc); }
            else if loc.starts_with('/') && let Some(scheme_end) = target.find("://").and_then(|p| target[p+3..].find('/').map(|x| p+3+x)) { redirect = Some(format!("{}{}", &target[..scheme_end], loc)); }
        }
    }
    if status == 0 || status >= 400 { return None; }
    Some((body.to_string(), status, redirect))
}

pub(crate) fn revoke() -> i32 { let mut g = Gate::default(); g.lan(); if g.revoke() { 0 } else { 1 } }
pub(crate) fn flush() -> i32 { let _ = run_stdout("ipset", &["flush", READY_SET]); let _ = run_stdout("ipset", &["flush", PANEL_SET]); 0 }

pub(crate) fn check(args: &[String]) -> i32 {
    let mut g = Gate::default();
    let no_restart = args.iter().any(|a| a == "--no-restart");
    g.lan();
    let mut ok = true;
    println!("== LAN 状态 ==");
    println!("接口: {}  地址: {}  网段: {}", g.iface, if g.ip.is_empty() { "-" } else { &g.ip }, if g.net.is_empty() { "-" } else { &g.net });
    let rules = g.check();
    println!("防火墙规则: {}", if rules { "present" } else { "MISSING" });
    let auth = run_stdout("ipset", &["test", AUTH_SET, &g.ip]).1;
    let ready = run_stdout("ipset", &["test", READY_SET, &g.ip]).1;
    let panel = run_stdout("ipset", &["test", PANEL_SET, &g.net]).1;
    println!("ipset: AUTH={} READY={} PANEL={}", if auth {1}else{0}, if ready {1}else{0}, if panel {1}else{0});
    let enabled = uci_get("campus-drcom.main.enabled").map(|s| s.trim().to_string()).unwrap_or_default();
    println!("campus-drcom enabled: {}", if enabled.is_empty() { "-" } else { &enabled });
    println!("flow_offloading: {}", if check_offload() { "off" } else { "ON" });
    if g.uplink().is_none() {
        println!("! 默认路由不在校园口上（若刚断开，guardian-guard 会在探测失败时关闭本机登录）");
    }
    if !no_restart && !rules {
        println!("请运行: lan-gate arm 重建 LAN 阻断规则");
        ok = false;
    }
    if !ok { 1 } else { 0 }
}
