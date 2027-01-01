mod util; mod netstate; mod monitor; mod watchdog; mod diag; mod bootorder; mod privacy; mod ca;
mod openwrt; mod langate; mod disguise; mod drcom; mod guard; mod edgedns; mod blackbox; mod installer; mod webui; mod netscope;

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
        "netscope.sh" => "netscope",
        "jump" => "monitor-jump", "install.sh" => "install", "privacy-audit.py" => "privacy-audit",
        "privacy-check.sh" => "privacy-check", "distrust-ca.sh" => "distrust-ca", _ => return None,
    })
}
const COMMANDS: &[&str] = &[
    "net-state", "wan-probe", "urandom", "campus-drcom", "net-guardian", "edge-dns", "diag-log", "boot-order",
    "lan-gate", "monitor-daemon", "monitor-health", "monitor-cgi", "monitor-jump", "privacy-audit",
    "privacy-check", "distrust-ca", "install", "install-monitor", "apbridge", "wifi24off", "firewall-dsh",
    "portal-block-dsh", "guardian-gate-dsh", "webui", "netscope",
];
fn usage_text() -> String {
    let mut s = String::new();
    s.push_str("usage: campusnet <command> [args]\n");
    s.push_str("       campusnet --version | -h | --help\n");
    s.push_str("commands:\n");
    for c in COMMANDS { s.push_str(&format!("  {}\n", c)); }
    s
}
fn usage() { eprint!("{}", usage_text()); }
fn print_help() { print!("{}", usage_text()); }
fn version() -> i32 {
    println!("campusnet v{}", env!("CARGO_PKG_VERSION"));
    0
}
fn is_help_flag(a: &str) -> bool { a == "-h" || a == "--help" }
fn main() {
    let args_all: Vec<String> = env::args().collect();
    let base = Path::new(&args_all[0]).file_name().map(|s| s.to_string_lossy().into_owned()).unwrap_or_default();
    let mut sub = argv0_map(&base).map(|s| s.to_string());
    let mut args: Vec<String> = args_all[1..].to_vec();
    if sub.is_none() {
        if args.is_empty() { usage(); std::process::exit(64); }
        let first = args[0].as_str();
        if first == "--version" || first == "-V" { std::process::exit(version()); }
        if is_help_flag(first) || first == "help" { print_help(); std::process::exit(0); }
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
            "-w" | "--wait" => {
                if i + 1 >= args.len() { eprintln!("net-state: {} requires STATE", args[i]); return 64; }
                mode = "wait"; i += 1; want = args[i].clone();
            }
            "-t" | "--timeout" => {
                if i + 1 >= args.len() { eprintln!("net-state: {} requires SECONDS", args[i]); return 64; }
                i += 1;
                let raw = args[i].trim();
                if raw.is_empty() || !raw.bytes().all(|b| b.is_ascii_digit()) {
                    eprintln!("net-state: invalid timeout: {}", args[i]); return 64;
                }
                timeout = raw.parse::<i64>().unwrap_or(60);
            }
            a if is_help_flag(a) => { println!("usage: net-state.sh [-g|-r|-j|-w STATE [-t SEC]]"); return 0; }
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
    if is_help_flag(&args[0]) {
        println!("usage: wan-probe.sh [urls|age|shared <urls> [timeout] [ttl]|run <urls> [timeout]]");
        return 0;
    }
    match args[0].as_str() {
        "urls" => { println!("{}", netstate::urls().join(" ")); 0 }
        "age" => { if let Some(a) = netstate::cache_age(&netstate::cache_path()) { println!("{}", a); 0 } else { 1 } }
        "shared" => {
            if args.len() < 2 { eprintln!("wan-probe: shared requires URLS"); return 64; }
            let timeout = if args.len() > 2 { num(&args[2], 6) } else { 6 };
            let ttl = if args.len() > 3 { num(&args[3], 25) } else { 25 };
            let urls: Vec<String> = args[1].split_whitespace().map(|s| s.to_string()).collect();
            println!("{}", netstate::shared(&netstate::cache_path(), &urls, timeout, ttl)); 0
        }
        "run" => {
            if args.len() < 2 { eprintln!("wan-probe: run requires URLS"); return 64; }
            let timeout = if args.len() > 2 { num(&args[2], 6) } else { 6 };
            let urls: Vec<String> = args[1].split_whitespace().map(|s| s.to_string()).collect();
            let code = netstate::run_fallback(&netstate::cache_path(), &urls, timeout, "").unwrap_or_else(|| "000".into());
            println!("{}", code); 0
        }
        other => { eprintln!("wan-probe: unknown command: {}", other); 64 }
    }
}
fn cmd_urandom(args: &[String]) -> i32 {
    if args.iter().any(|a| is_help_flag(a)) {
        println!("usage: urandom.sh [buckets [samples]]");
        return 0;
    }
    for a in args { if !a.bytes().all(|b| b.is_ascii_digit()) { eprintln!("urandom: invalid argument: {}", a); return 64; } }
    let k = args.first().map(|a| num(a, 6)).unwrap_or(6);
    let n = args.get(1).map(|a| num(a, 600)).unwrap_or(600);
    let dev = env_or("URANDOM_DEV", "/dev/urandom");
    if std::fs::File::open(&dev).is_err() { println!("no {}", dev); return 1; }
    if k < 1 { eprintln!("urandom: buckets must be >= 1"); return 64; }
    let mut counts = vec![0i64; (k + 1) as usize];
    for _ in 0..n { match rand_range(1, k) { Some(v) => counts[v as usize] += 1, None => { eprintln!("urandom_range failed"); return 1; } } }
    let expect = n / k;
    for i in 1..=k { println!("  value {}: {}  (expect ~{})", i, counts[i as usize], expect); }
    println!("  samples={} buckets={} source={}", n, k, dev);
    0
}
fn cmd_lan_gate(args: &[String]) -> i32 {
    if args.iter().any(|a| is_help_flag(a)) { println!("usage: lan-gate [ip|revoke|flush|check|arm|authorized]"); return 0; }
    if args.is_empty() { eprintln!("usage: lan-gate [ip|revoke|flush|check|arm|authorized]"); return 64; }
    match args[0].as_str() {
        "ip" => openwrt::lan_gate_ip(),
        "revoke" => openwrt::lan_gate_revoke(),
        "flush" => openwrt::lan_gate_flush(),
        "check" => openwrt::lan_gate_check(&args[1..]),
        "arm" => { let mut g = langate::Gate::default(); if g.arm() { 0 } else { 1 } }
        "authorized" => { let mut g = langate::Gate::default(); g.lan(); if g.authorized() { 0 } else { 1 } }
        other => { eprintln!("lan-gate: unknown command: {}", other); eprintln!("usage: lan-gate [ip|revoke|flush|check|arm|authorized]"); 64 }
    }
}
fn cmd_check(args: &[String]) -> i32 {
    if args.iter().any(|a| is_help_flag(a)) { println!("usage: net-guardian.sh check [-v|--check]"); return 0; }
    let mut r = watchdog::Runner::new();
    // 兼容早期 init 传入的 "run"；进程看门狗是一次性任务，不是常驻服务。
    let a0 = args.first().map(|s| s.as_str()).filter(|s| *s != "run");
    if let Some(a) = a0 {
        match a {
            "--check" => { r.check = true; r.verbose = true; }
            "-v" => r.verbose = true,
            _ => { eprintln!("usage: net-guardian.sh check [-v|--check]"); return 64; }
        }
    }
    r.run()
}
fn cmd_net_guardian(args: &[String]) -> i32 {
    if args.first().map(|s| is_help_flag(s)).unwrap_or(false) || args.is_empty() {
        let out = "usage: net-guardian.sh {guard|gate|box|check} [args]\n";
        if args.is_empty() { eprint!("{}", out); return 64; }
        print!("{}", out); return 0;
    }
    let role = args[0].as_str();
    let rest = &args[1..];
    match role {
        "guard" => {
            if rest.iter().any(|a| is_help_flag(a)) { println!("usage: net-guardian.sh guard [run]"); return 0; }
            if let Some(a) = rest.first().filter(|a| a.as_str() != "run") { eprintln!("guard: unknown argument: {}", a); return 64; }
            let mut g = guard::Guard::new(guard::Options::load()); g.run()
        }
        "gate" => disguise::run(rest),
        "box" => blackbox::main_entry(rest),
        "check" => cmd_check(rest),
        other => { eprintln!("net-guardian: unknown role: {}", other); eprintln!("usage: net-guardian.sh {{guard|gate|box|check}} [args]"); 64 }
    }
}
fn cmd_drcom(args: &[String]) -> i32 {
    if args.iter().any(|a| is_help_flag(a)) { println!("usage: campus-drcom.sh [run|once|force]"); return 0; }
    match args.first().map(|s| s.as_str()) {
        None | Some("run") => drcom::run(false),
        Some("once") => drcom::run_once(),
        Some("force") => drcom::run(true),
        Some(other) => { eprintln!("campus-drcom: unknown argument: {}", other); eprintln!("usage: campus-drcom.sh [run|once|force]"); 64 }
    }
}
fn cmd_boot_order(args: &[String]) -> i32 {
    if args.iter().any(|a| is_help_flag(a)) { println!("usage: boot-order.sh [--dry-run]"); return 0; }
    if args.is_empty() { return bootorder::run(false); }
    if args.len() == 1 && args[0] == "--dry-run" { return bootorder::run(true); }
    eprintln!("usage: boot-order.sh [--dry-run]");
    64
}
fn cmd_webui(args: &[String]) -> i32 {
    if args.iter().any(|a| is_help_flag(a)) { println!("usage: webui [index|detail|toolbox]"); return 0; }
    let which = args.first().map(|s| s.as_str()).unwrap_or("index");
    match which {
        "index" => print!("{}", webui::index()),
        "detail" => print!("{}", webui::detail()),
        "toolbox" => print!("{}", webui::toolbox()),
        other => { eprintln!("webui: unknown page: {}", other); eprintln!("usage: webui [index|detail|toolbox]"); return 64; }
    }
    0
}
fn run(sub: &str, args: &[String]) -> i32 {
    // 子命令级 -h/--help 统一到 stdout、退出 0（除需要与业务参数一起解析的命令外，都在各处理函数内先判断）。
    if args.iter().any(|a| is_help_flag(a))
        && !matches!(sub, "install" | "net-state" | "edge-dns" | "privacy-audit" | "privacy-check" | "distrust-ca" | "monitor-jump" | "monitor-cgi" | "netscope") {
        print!("{}", usage_text());
        return 0;
    }
    match sub {
        "net-state" => cmd_net_state(args),
        "wan-probe" => cmd_wan_probe(args),
        "urandom" => cmd_urandom(args),
        "campus-drcom" => cmd_drcom(args),
        "net-guardian" => cmd_net_guardian(args),
        "campus-guard" => { let mut g = guard::Guard::new(guard::Options::load()); g.run() }
        "disguise-gate" => disguise::run(args),
        "edge-dns" => edgedns::main_entry(args),
        "wb-blackbox" => blackbox::main_entry(args),
        "probe-watchdog" => cmd_check(args),
        "diag-log" => diag::loop_run(),
        "boot-order" => cmd_boot_order(args),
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
        "netscope" => netscope::main_entry(args),
        "webui" => cmd_webui(args),
        "help" | "-h" | "--help" => { print_help(); 0 }
        "--version" | "-V" => version(),
        _ => { eprintln!("unknown command: {}", sub); usage(); 64 }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn version_constant_comes_from_cargo() {
        assert_eq!(env!("CARGO_PKG_VERSION"), "1.0.2");
    }

    #[test]
    fn argv0_aliases_stay_hidden_from_help() {
        for hidden in ["campus-guard", "disguise-gate", "wb-blackbox", "probe-watchdog"] {
            assert!(!COMMANDS.contains(&hidden), "兼容别名不应出现在帮助中");
        }
        for visible in ["net-state", "edge-dns", "install", "net-guardian"] {
            assert!(COMMANDS.contains(&visible));
        }
    }
}