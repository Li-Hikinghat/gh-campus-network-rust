mod util; mod netstate; mod monitor; mod watchdog; mod diag; mod bootorder; mod privacy; mod ca;
mod openwrt; mod langate; mod disguise; mod drcom; mod guard; mod edgedns; mod blackbox; mod installer; mod webui;

use std::env;
use std::path::Path;
use util::*;

fn argv0_map(name: &str) -> Option<&'static str> {
    Some(match name {
        "wan-probe.sh" => "wan-probe", "urandom.sh" => "urandom", "net-state.sh" => "net-state", "ns-state" => "net-state",
        "campus-drcom.sh" => "campus-drcom", "net-guardian.sh" => "net-guardian",
        "campus-guard.sh" => "campus-guard", "disguise-gate.sh" => "disguise-gate",
        "edge-dns.sh" => "edge-dns", "wb-blackbox.sh" => "wb-blackbox", "probe-watchdog.sh" => "probe-watchdog",
        "diag-log.sh" => "diag-log", "boot-order.sh" => "boot-order", "lan-gate.sh" => "lan-gate",
        "monitor-daemon" => "monitor-daemon", "monitor-health.sh" => "monitor-health", "cgi-monitor" => "monitor-cgi",
        "jump" => "monitor-jump", "install.sh" => "install", "privacy-audit.py" => "privacy-audit",
        "privacy-check.sh" => "privacy-check", "distrust-ca.sh" => "distrust-ca", _ => return None,
    })
}
fn usage() {
    eprintln!("usage: campusnet <command> [args]");
    eprintln!("commands:");
    for c in ["net-state", "wan-probe", "urandom", "campus-drcom", "net-guardian", "edge-dns", "diag-log", "boot-order", "lan-gate", "monitor-daemon", "monitor-health", "monitor-cgi", "monitor-jump", "privacy-audit", "privacy-check", "distrust-ca", "install", "install-monitor", "apbridge", "wifi24off", "firewall-dsh", "portal-block-dsh", "guardian-gate-dsh", "webui"] { eprintln!("  {}", c); }
}
fn main() {
    let args_all: Vec<String> = env::args().collect();
    let base = Path::new(&args_all[0]).file_name().map(|s| s.to_string_lossy().into_owned()).unwrap_or_default();
    let mut sub = argv0_map(&base).map(|s| s.to_string());
    let mut args: Vec<String> = args_all[1..].to_vec();
    if sub.is_none() {
        if args.is_empty() { usage(); std::process::exit(64); }
        sub = Some(args.remove(0));
    }
    std::process::exit(run(&sub.unwrap(), &args));
}
fn cmd_net_state(args: &[String]) -> i32 {
    let mut mode = "get"; let mut want = "online".to_string(); let mut timeout = 60i64; let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "-g" | "--get" => mode = "get",
            "-r" | "--raw" => mode = "raw",
            "-j" | "--json" => mode = "json",
            "-w" | "--wait" => { mode = "wait"; if i + 1 < args.len() { i += 1; want = args[i].clone(); } }
            "-t" | "--timeout" => { if i + 1 < args.len() { i += 1; timeout = num(&args[i], 60); } }
            "-h" | "--help" => { println!("usage: net-state.sh [-g|-r|-j|-w STATE [-t SEC]]"); return 0; }
            _ => { eprintln!("usage: net-state.sh [-g|-r|-j|-w STATE [-t SEC]]"); return 64; }
        }
        i += 1;
    }
    match mode {
        "raw" => { let st = netstate::state(-1); let code = if st.code.is_empty() { "unknown".to_string() } else { st.code }; println!("{}", code); 0 }
        "json" => { println!("{}", netstate::state(-1).json()); 0 }
        "wait" => { let (res, ok) = netstate::wait(&want, timeout, 2); println!("{}", res.state); if ok { 0 } else { 124 } }
        _ => { let res = netstate::state(-1); println!("{}", res.state); netstate::exit_code(&res.state) }
    }
}
fn cmd_wan_probe(args: &[String]) -> i32 {
    if args.is_empty() { println!("{}", netstate::urls().join(" ")); return 0; }
    match args[0].as_str() {
        "urls" => { println!("{}", netstate::urls().join(" ")); 0 }
        "age" => { if let Some(a) = netstate::cache_age(&netstate::cache_path()) { println!("{}", a); 0 } else { 1 } }
        "shared" => {
            if args.len() < 2 { return 1; }
            let timeout = if args.len() > 2 { num(&args[2], 6) } else { 6 };
            let ttl = if args.len() > 3 { num(&args[3], 25) } else { 25 };
            let urls: Vec<String> = args[1].split_whitespace().map(|s| s.to_string()).collect();
            println!("{}", netstate::shared(&netstate::cache_path(), &urls, timeout, ttl)); 0
        }
        "run" => {
            if args.len() < 2 { return 1; }
            let timeout = if args.len() > 2 { num(&args[2], 6) } else { 6 };
            let urls: Vec<String> = args[1].split_whitespace().map(|s| s.to_string()).collect();
            let code = netstate::run_fallback(&netstate::cache_path(), &urls, timeout, "").unwrap_or_else(|| "000".into());
            println!("{}", code); 0
        }
        _ => { println!("{}", netstate::urls().join(" ")); 0 }
    }
}
fn cmd_urandom(args: &[String]) -> i32 {
    let k = args.first().map(|a| num(a, 6)).unwrap_or(6);
    let n = args.get(1).map(|a| num(a, 600)).unwrap_or(600);
    let dev = env_or("URANDOM_DEV", "/dev/urandom");
    if std::fs::File::open(&dev).is_err() { println!("no {}", dev); return 1; }
    if k < 1 { return 1; }
    let mut counts = vec![0i64; (k + 1) as usize];
    for _ in 0..n { match rand_range(1, k) { Some(v) => counts[v as usize] += 1, None => { println!("urandom_range failed"); return 1; } } }
    let expect = n / k;
    for i in 1..=k { println!("  value {}: {}  (expect ~{})", i, counts[i as usize], expect); }
    println!("  samples={} buckets={} source={}", n, k, dev);
    0
}
fn cmd_lan_gate(args: &[String]) -> i32 {
    if args.is_empty() { println!("usage: lan-gate [ip|revoke|flush|check|arm|authorized]"); return 0; }
    match args[0].as_str() {
        "ip" => openwrt::lan_gate_ip(),
        "revoke" => openwrt::lan_gate_revoke(),
        "flush" => openwrt::lan_gate_flush(),
        "check" => openwrt::lan_gate_check(&args[1..]),
        "arm" => { let mut g = langate::Gate::default(); if g.arm() { 0 } else { 1 } }
        "authorized" => { let mut g = langate::Gate::default(); g.lan(); if g.authorized() { 0 } else { 1 } }
        _ => { eprintln!("usage: lan-gate [ip|revoke|flush|check|arm|authorized]"); 1 }
    }
}
fn cmd_check(args: &[String]) -> i32 {
    let mut r = watchdog::Runner::new();
    // 兼容早期 init 传入的 "run"；进程看门狗是一次性任务，不是常驻服务。
    let a0 = args.first().map(|s| s.as_str()).filter(|s| *s != "run");
    if let Some(a) = a0 {
        match a {
            "--check" => { r.check = true; r.verbose = true; }
            "-v" => r.verbose = true,
            _ => { eprintln!("usage: net-guardian.sh check [-v|--check]"); return 2; }
        }
    }
    r.run()
}
fn cmd_net_guardian(args: &[String]) -> i32 {
    let role = args.first().map(|s| s.as_str()).unwrap_or("");
    let rest = if args.is_empty() { &args[..] } else { &args[1..] };
    match role {
        "guard" => { let mut g = guard::Guard::new(guard::Options::load()); g.run() }
        "gate" => disguise::run(rest),
        "box" => blackbox::main_entry(rest),
        "check" => cmd_check(rest),
        _ => { eprintln!("usage: net-guardian.sh {{guard|gate|box|check}} [args]"); 2 }
    }
}
fn run(sub: &str, args: &[String]) -> i32 {
    match sub {
        "net-state" => cmd_net_state(args),
        "wan-probe" => cmd_wan_probe(args),
        "urandom" => cmd_urandom(args),
        "campus-drcom" => match args.first().map(|s| s.as_str()) { Some("once") => drcom::run_once(), Some("force") => drcom::run(true), _ => drcom::run(false) },
        "net-guardian" => cmd_net_guardian(args),
        "campus-guard" => { let mut g = guard::Guard::new(guard::Options::load()); g.run() }
        "disguise-gate" => disguise::run(args),
        "edge-dns" => edgedns::main_entry(),
        "wb-blackbox" => blackbox::main_entry(args),
        "probe-watchdog" => cmd_check(args),
        "diag-log" => diag::loop_run(),
        "boot-order" => { let dry = args.first().map(|s| s == "--dry-run").unwrap_or(false); bootorder::run(dry) }
        "lan-gate" => cmd_lan_gate(args),
        "monitor-daemon" => monitor::monitor_daemon(),
        "monitor-health" => { print!("{}", monitor::health_json()); 0 }
        "monitor-cgi" => monitor::cgi_monitor(),
        "monitor-jump" => monitor::jump(),
        "privacy-audit" => privacy::run_audit(args),
        "privacy-check" => privacy::run_check("", args),
        "distrust-ca" => ca::run(args),
        "install" => installer::install(args),
        "install-monitor" => installer::monitor_install(),
        "apbridge" => openwrt::apbridge_start(),
        "wifi24off" => openwrt::wifi24off_start(),
        "firewall-dsh" => openwrt::firewall_dsh(),
        "portal-block-dsh" => openwrt::portal_block_dsh(),
        "guardian-gate-dsh" => openwrt::guardian_gate_dsh(args),
        "disguise-gate-dsh" => openwrt::disguise_gate_dsh(args),
        "webui" => {
            let which = args.first().map(|s| s.as_str()).unwrap_or("index");
            match which { "index" => print!("{}", webui::index()), "detail" => print!("{}", webui::detail()), "toolbox" => print!("{}", webui::toolbox()), _ => return 2 }
            0
        }
        "help" | "-h" | "--help" => { usage(); 0 }
        _ => { eprintln!("unknown command: {}", sub); usage(); 64 }
    }
}
