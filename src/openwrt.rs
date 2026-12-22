use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::Path;
use std::thread;
use std::time::Duration;
use crate::util::*;
use crate::{disguise, langate};

pub struct Asset { pub path: &'static str, pub mode: u32, pub content: String }

const INIT_CAMPUS_DRCOM: &str = r#"#!/bin/sh /etc/rc.common
# procd wrapper for the Dr.COM webauth keeper
START=96
STOP=10
USE_PROCD=1
start_service() {
    local enabled
    config_load campus-drcom
    config_get_bool enabled main enabled 1
    [ "$enabled" = "1" ] || return 0
    procd_open_instance
    procd_set_param command /usr/bin/campusnet campus-drcom run
    procd_set_param respawn 3600 5 5
    procd_set_param stdout 1
    procd_set_param stderr 1
    procd_close_instance
}"#;

const INIT_CAMPUS_GUARD: &str = r#"#!/bin/sh /etc/rc.common
START=95
STOP=10
USE_PROCD=1
stop_service() {
    /usr/bin/campusnet lan-gate revoke >/dev/null 2>&1 || :
}
start_service() {
    procd_open_instance
    procd_set_param command /usr/bin/campusnet campus-guard
    procd_set_param respawn 3600 5 5
    procd_set_param stdout 1
    procd_set_param stderr 1
    procd_close_instance
}"#;

const INIT_DISGUISE_GATE: &str = r#"#!/bin/sh /etc/rc.common
START=40
STOP=05
USE_PROCD=1
start_service() {
    procd_open_instance main
    procd_set_param command /usr/bin/campusnet disguise-gate run
    procd_set_param respawn 3600 5 5
    procd_set_param stdout 1
    procd_set_param stderr 1
    procd_close_instance

    [ -x /usr/sbin/uhttpd ] && [ -x /usr/libexec/monitor-jump/jump ] &&
        [ -s /www/monitor/index.html ] && [ -x /www/cgi-bin/monitor ] || return 0
    LG_IP=$(/usr/bin/campusnet lan-gate ip 2>/dev/null)
    [ -n "$LG_IP" ] || return 0
    procd_open_instance jump
    procd_set_param command /usr/sbin/uhttpd -f -c /dev/null -D -S \
        -p "$LG_IP:18081" -h /usr/libexec/monitor-jump -I jump -x /jump -E /jump
    procd_set_param respawn 3600 5 5
    procd_close_instance
}
service_triggers() {
    procd_add_reload_interface_trigger lan
}
stop_service() {
    /usr/bin/campusnet lan-gate flush >/dev/null 2>&1 || :
}"#;

const INIT_WB_BLACKBOX: &str = r#"#!/bin/sh /etc/rc.common
START=99
STOP=10
USE_PROCD=1
start_service() {
    procd_open_instance
    procd_set_param command /usr/bin/campusnet wb-blackbox
    procd_set_param respawn 3600 5 0
    procd_set_param stdout 1
    procd_set_param stderr 1
    procd_close_instance
}"#;

const INIT_PROBE_WATCHDOG: &str = r#"#!/bin/sh /etc/rc.common
START=94
STOP=01
start() {
    (
        sleep 75
        logger -t probe-watchdog "boot check (75s after boot)"
        /usr/bin/campusnet probe-watchdog
    ) &
}
stop() { :; }"#;

const INIT_DIAG_LOG: &str = r#"#!/bin/sh /etc/rc.common
USE_PROCD=1
START=93
start_service() {
    procd_open_instance
    procd_set_param command /usr/bin/campusnet diag-log
    procd_set_param respawn
    procd_set_param stdout 1
    procd_set_param stderr 1
    procd_close_instance
}"#;

const DSH_DISGUISE: &str = r#"#!/bin/sh
exec /usr/bin/campusnet disguise-gate-dsh "$@"
"#;
const DSH_FIREWALL: &str = r#"#!/bin/sh
exec /usr/bin/campusnet firewall-dsh "$@"
"#;
const DSH_PORTAL: &str = r#"#!/bin/sh
exec /usr/bin/campusnet portal-block-dsh "$@"
"#;

pub fn init_scripts() -> Vec<Asset> {
    vec![
        Asset { path: "/etc/init.d/monitor", mode: 0o755, content: r#"#!/bin/sh /etc/rc.common
START=95
STOP=10
USE_PROCD=1
stop_service() {
    : > /tmp/monitor-stopped
    /usr/bin/campusnet lan-gate flush >/dev/null 2>&1 || :
}
start_service() {
    if [ -e /tmp/monitor-stopped ]; then rm -f /tmp/monitor.json /tmp/monitor-stopped || return 1; fi
    procd_open_instance
    procd_set_param command /usr/sbin/monitor-daemon
    procd_set_param respawn 3600 5 5
    procd_set_param stdout 0
    procd_set_param stderr 0
    procd_close_instance
}"#.into() },
        Asset { path: "/etc/init.d/apbridge", mode: 0o755, content: r#"#!/bin/sh /etc/rc.common
START=99
STOP=01
start() { /usr/bin/campusnet apbridge >/dev/null 2>&1 & }
stop() { :; }"#.into() },
        Asset { path: "/etc/init.d/wifi24off", mode: 0o755, content: r#"#!/bin/sh /etc/rc.common
START=99
STOP=01
USE_PROCD=1
start_service() {
    procd_open_instance
    procd_set_param command /usr/bin/campusnet wifi24off
    procd_close_instance
}"#.into() },
        Asset { path: "/etc/init.d/campus-drcom", mode: 0o755, content: INIT_CAMPUS_DRCOM.into() },
        Asset { path: "/etc/init.d/campus-guard", mode: 0o755, content: INIT_CAMPUS_GUARD.into() },
        Asset { path: "/etc/init.d/disguise-gate", mode: 0o755, content: INIT_DISGUISE_GATE.into() },
        Asset { path: "/etc/init.d/wb-blackbox", mode: 0o755, content: INIT_WB_BLACKBOX.into() },
        Asset { path: "/etc/init.d/probe-watchdog", mode: 0o755, content: INIT_PROBE_WATCHDOG.into() },
        Asset { path: "/etc/init.d/diag-log", mode: 0o755, content: INIT_DIAG_LOG.into() },
        Asset { path: "/etc/firewall.dsh", mode: 0o755, content: DSH_FIREWALL.into() },
        Asset { path: "/etc/portal-block.dsh", mode: 0o755, content: DSH_PORTAL.into() },
        Asset { path: "/etc/disguise-gate.dsh", mode: 0o755, content: DSH_DISGUISE.into() },
    ]
}

pub fn compat_wrappers() -> Vec<Asset> {
    vec![
        Asset { path: "/usr/libexec/monitor-health.sh", mode: 0o755, content: "#!/bin/sh\nexec /usr/bin/campusnet monitor-health \"$@\"\n".into() },
        Asset { path: "/usr/libexec/wan-probe.sh", mode: 0o755, content: "#!/bin/sh\nexec /usr/bin/campusnet wan-probe \"$@\"\n".into() },
        Asset { path: "/usr/libexec/urandom.sh", mode: 0o755, content: "#!/bin/sh\nexec /usr/bin/campusnet urandom \"$@\"\n".into() },
        Asset { path: "/usr/libexec/net-state.sh", mode: 0o755, content: "#!/bin/sh\nexec /usr/bin/campusnet net-state \"$@\"\n".into() },
        Asset { path: "/usr/libexec/campus-drcom.sh", mode: 0o755, content: "#!/bin/sh\nexec /usr/bin/campusnet campus-drcom \"$@\"\n".into() },
        Asset { path: "/usr/libexec/campus-guard.sh", mode: 0o755, content: "#!/bin/sh\nexec /usr/bin/campusnet campus-guard \"$@\"\n".into() },
        Asset { path: "/usr/libexec/disguise-gate.sh", mode: 0o755, content: "#!/bin/sh\nexec /usr/bin/campusnet disguise-gate \"$@\"\n".into() },
        Asset { path: "/usr/libexec/edge-dns.sh", mode: 0o755, content: "#!/bin/sh\nexec /usr/bin/campusnet edge-dns \"$@\"\n".into() },
        Asset { path: "/usr/libexec/wb-blackbox.sh", mode: 0o755, content: "#!/bin/sh\nexec /usr/bin/campusnet wb-blackbox \"$@\"\n".into() },
        Asset { path: "/usr/libexec/probe-watchdog.sh", mode: 0o755, content: "#!/bin/sh\nexec /usr/bin/campusnet probe-watchdog \"$@\"\n".into() },
        Asset { path: "/usr/libexec/diag-log.sh", mode: 0o755, content: "#!/bin/sh\nexec /usr/bin/campusnet diag-log \"$@\"\n".into() },
        Asset { path: "/usr/libexec/boot-order.sh", mode: 0o755, content: "#!/bin/sh\nexec /usr/bin/campusnet boot-order \"$@\"\n".into() },
        Asset { path: "/usr/libexec/lan-gate.sh", mode: 0o755, content: "#!/bin/sh\nexec /usr/bin/campusnet lan-gate \"$@\"\n".into() },
        Asset { path: "/usr/libexec/monitor-daemon", mode: 0o755, content: "#!/bin/sh\nexec /usr/bin/campusnet monitor-daemon \"$@\"\n".into() },
        Asset { path: "/usr/sbin/monitor-daemon", mode: 0o755, content: "#!/bin/sh\nexec /usr/bin/campusnet monitor-daemon \"$@\"\n".into() },
        Asset { path: "/www/cgi-bin/monitor", mode: 0o755, content: "#!/bin/sh\nexec /usr/bin/campusnet monitor-cgi \"$@\"\n".into() },
        Asset { path: "/www/cgi-bin/monitor-jump", mode: 0o755, content: "#!/bin/sh\nexec /usr/bin/campusnet monitor-jump \"$@\"\n".into() },
        Asset { path: "/usr/libexec/monitor-jump/jump", mode: 0o755, content: "#!/bin/sh\nexec /usr/bin/campusnet monitor-jump \"$@\"\n".into() },
        Asset { path: "/usr/libexec/privacy-audit.py", mode: 0o755, content: "#!/bin/sh\nexec /usr/bin/campusnet privacy-audit \"$@\"\n".into() },
        Asset { path: "/usr/libexec/privacy-check.sh", mode: 0o755, content: "#!/bin/sh\nexec /usr/bin/campusnet privacy-check \"$@\"\n".into() },
        Asset { path: "/usr/libexec/distrust-ca.sh", mode: 0o755, content: "#!/bin/sh\nexec /usr/bin/campusnet distrust-ca \"$@\"\n".into() },
    ]
}
pub fn install_assets(assets: &[Asset], backup: bool, dry: bool) -> i32 {
    let mut rc = 0;
    for a in assets {
        let exists_flag = Path::new(a.path).exists();
        if dry { println!("  {}", a.path); continue; }
        if let Some(parent) = Path::new(a.path).parent() { let _ = fs::create_dir_all(parent); }
        if backup && exists_flag {
            let ts = now_unix();
            let old = fs::read_to_string(a.path).unwrap_or_default();
            let bak = format!("{}.bak.{}", a.path, ts);
            let _ = fs::write(&bak, &old);
            let _ = fs::set_permissions(&bak, fs::Permissions::from_mode(fs::metadata(a.path).map(|m| m.permissions().mode()).unwrap_or(0o755)));
        }
        if let Err(e) = write_atomic(a.path, a.content.as_str(), a.mode) {
            println!("FAIL {}: {}", a.path, e); rc = 1; continue;
        }
        if a.mode == 0o755 { let _ = fs::set_permissions(a.path, fs::Permissions::from_mode(0o755)); }
        println!("  ok {}", a.path);
    }
    rc
}

pub fn firewall_dsh() -> i32 {
    for (chain, args) in [("FORWARD", vec!["-p","udp","--dport","3544","-j","DROP"]), ("FORWARD", vec!["-p","udp","--sport","3544","-j","DROP"]), ("OUTPUT", vec!["-p","udp","--dport","3544","-j","DROP"])] {
        let mut chk = vec![chain]; chk.extend(args.iter().cloned());
        if !run_stdout("iptables", &{ let mut v = vec!["-C"]; v.extend(chk); v }).1 {
            let mut ins = vec!["-I", chain]; ins.extend(args);
            let _ = run_stdout("iptables", &ins);
        }
    }
    0
}
pub fn portal_block_dsh() -> i32 {
    if !look_path("iptables") { log_syslog("portal-block", "iptables not found (fw4?); portal bypass skipped"); return 0; }
    let acip = uci_get("campus-drcom.main.acip").unwrap_or_default().trim().to_string();
    let acip = if acip.is_empty() { "1.1.1.1".to_string() } else { acip };
    let portal = uci_get("campus-drcom.main.portal").unwrap_or_default().trim().to_string();
    let portal = if portal.is_empty() { "http://1.1.1.1:8888".to_string() } else { portal };
    let mut pport = String::new();
    if let Some(scheme) = portal.find("://") {
        let rest = &portal[scheme+3..];
        if let Some(colon) = rest.find(':') {
            let p: String = rest[colon+1..].chars().take_while(|c| c.is_ascii_digit()).collect();
            if !p.is_empty() { pport = p; }
        }
    }
    if pport.is_empty() { pport = "8888".into(); }
    let svc = run_stdout("ubus", &["call", "network.interface.lan", "status"]).0;
    let mut landev = interface_status_field(&svc, "l3_device");
    if landev.is_empty() { landev = "br-lan".into(); }
    let en = uci_get("firewall.block_portal_lan.enabled").map(|s| s.trim().to_string()).unwrap_or_default();
    let en = if en.is_empty() { "1".to_string() } else { en };
    if en != "1" {
        let _ = run_stdout("iptables", &["-t", "mangle", "-D", "PREROUTING", "-i", &landev, "-d", &acip, "-p", "tcp", "--dport", &pport, "-j", "RETURN"]);
        return 0;
    }
    let rule = ["-t", "mangle", "-C", "PREROUTING", "-i", &landev, "-d", &acip, "-p", "tcp", "--dport", &pport, "-j", "RETURN"];
    if !run_stdout("iptables", &rule).1 {
        let _ = run_stdout("iptables", &["-t", "mangle", "-I", "PREROUTING", "1", "-i", &landev, "-d", &acip, "-p", "tcp", "--dport", &pport, "-j", "RETURN"]);
    }
    0
}
pub fn disguise_gate_dsh(args: &[String]) -> i32 { disguise::arm_dsh(args) }

pub fn lan_gate_ip() -> i32 {
    let mut g = langate::Gate::default();
    if g.lan() { println!("{}", g.ip); 0 } else { 1 }
}
pub fn lan_gate_revoke() -> i32 { langate::revoke() }
pub fn lan_gate_flush() -> i32 { langate::flush(); 0 }
pub fn lan_gate_check(args: &[String]) -> i32 { langate::check(args) }

fn is_master_mode(info: &str) -> bool {
    info.lines().any(|l| l.contains("Mode: Master") || l.contains("Mode:Master"))
}

fn apbridge_attach() -> bool {
    if !Path::new("/sys/class/net/br-campus/bridge").is_dir() { return false; }
    let (info, _) = run_stdout("iwinfo", &["ra0", "info"]);
    if !is_master_mode(&info) { return false; }
    if Path::new("/sys/class/net/br-campus/brif/ra0").is_dir() { return true; }

    let mut detached = false;
    if Path::new("/sys/class/net/br-lan/brif/ra0").is_dir() {
        if !run_stdout("brctl", &["delif", "br-lan", "ra0"]).1
            && !run_stdout("ip", &["link", "set", "ra0", "nomaster"]).1 {
            return false;
        }
        detached = true;
    } else {
        let has_master = fs::symlink_metadata("/sys/class/net/ra0/master").is_ok()
            || Path::new("/sys/class/net/ra0/brport").is_dir();
        if has_master { return false; }
    }

    if run_stdout("brctl", &["addif", "br-campus", "ra0"]).1
        || run_stdout("ip", &["link", "set", "ra0", "master", "br-campus"]).1 {
        return true;
    }
    if detached && !run_stdout("brctl", &["addif", "br-lan", "ra0"]).1 {
        let _ = run_stdout("ip", &["link", "set", "ra0", "master", "br-lan"]);
        if !Path::new("/sys/class/net/br-lan/brif/ra0").is_dir() {
            log_syslog("apbridge", "failed to restore ra0 to br-lan");
        }
    }
    false
}

pub fn apbridge_start() -> i32 {
    for attempt in 0..40 {
        if apbridge_attach() && run_stdout("ifconfig", &["ra0", "up"]).1 {
            log_syslog("apbridge", "ra0 -> br-campus ok");
            return 0;
        }
        if attempt < 39 { thread::sleep(Duration::from_secs(3)); }
    }
    log_syslog("apbridge", "ra0 -> br-campus failed after 120s");
    1
}

pub fn wifi24off_start() -> i32 {
    for attempt in 0..30 {
        let (info, _) = run_stdout("iwinfo", &["ra0", "info"]);
        if is_master_mode(&info) && run_stdout("ifconfig", &["ra0", "down"]).1 {
            log_syslog("wifi24off", "2.4G AP ra0 brought down");
            return 0;
        }
        if attempt < 29 { thread::sleep(Duration::from_secs(2)); }
    }
    log_syslog("wifi24off", "failed to bring down ra0 after 60s");
    1
}