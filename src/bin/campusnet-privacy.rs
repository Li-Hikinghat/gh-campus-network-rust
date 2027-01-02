#[path = "../privacy.rs"]
mod privacy;

use std::env;

fn usage() -> &'static str {
    "usage: campusnet-privacy <privacy-audit|privacy-check> [args]\n  privacy-audit [--verbose] [--quiet] [--history] [ROOT]\n  privacy-check [--staged] [--verbose]\n  独立跨平台隐私检查程序，与 campusnet 共用同一份 privacy.rs 规则\n  环境变量：PRIVACY_ROOT、PRIVACY_REQUIRE_TERMS"
}

fn main() {
    let mut args: Vec<String> = env::args().skip(1).collect();
    if args.is_empty() {
        eprint!("{}", usage());
        std::process::exit(64);
    }
    let command = args.remove(0);
    let rc = match command.as_str() {
        "privacy-audit" | "audit" => privacy::run_audit(&args),
        "privacy-check" | "check" => privacy::run_check("", &args),
        "-h" | "--help" | "help" => {
            print!("{}", usage());
            0
        }
        "-V" | "--version" => {
            println!("campusnet-privacy v{}", env!("CARGO_PKG_VERSION"));
            0
        }
        other => {
            eprintln!("campusnet-privacy: 未知命令: {}", other);
            eprint!("{}", usage());
            64
        }
    };
    std::process::exit(rc);
}
