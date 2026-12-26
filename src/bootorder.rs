use std::fs;
use crate::util::*;

const STEPS: [(&str, i32); 6] = [
    ("guardian-gate", 40), ("diag-log", 93), ("guardian-check", 94),
    ("guardian-guard", 95), ("campus-drcom", 96), ("ua3f", 99),
];

fn read_start(content: &str) -> Option<String> {
    for line in content.lines() {
        if let Some(rest) = line.strip_prefix("START=") {
            return Some(rest.trim().to_string());
        }
    }
    None
}
fn set_start(name: &str, n: i32, dry: bool) -> i32 {
    let file = format!("/etc/init.d/{}", name);
    let content = match fs::read_to_string(&file) { Ok(c) => c, Err(_) => { println!("skip  {}（未安装）", name); return 0; } };
    let cur = read_start(&content).unwrap_or_default();
    let enabled = has_rc_link(name);
    let sname = format!("S{:02}{}", n, name);
    if dry {
        println!("would {}  START={} -> {}（enabled={}，目标链接 {}）", name, if cur.is_empty() { "?" } else { &cur }, n, if enabled {1} else {0}, sname);
        return 0;
    }
    let mut changed = false;
    if cur != n.to_string() {
        let new_data: String = content.lines().map(|l| {
            if l.starts_with("START=") { format!("START={}", n) } else { l.to_string() }
        }).collect::<Vec<_>>().join("\n") + if content.ends_with('\n') { "\n" } else { "" };
        if write_atomic(&file, &new_data, 0o755).is_err() { println!("FAIL  {} 改写失败", name); return 1; }
        changed = true;
    }
    if let Ok(rd) = fs::read_dir("/etc/rc.d") {
        for e in rd.flatten() {
            let en = e.file_name().to_string_lossy().into_owned();
            if let Some(rest) = en.strip_prefix('S') {
                let digits = rest.bytes().take_while(|b| b.is_ascii_digit()).count();
                if digits > 0 && &rest[digits..] == name && en != sname {
                    let p = e.path();
                    if fs::symlink_metadata(&p).map(|m| m.file_type().is_symlink()).unwrap_or(false) {
                        let _ = fs::remove_file(&p);
                        println!("rm    /etc/rc.d/{}（重复/错位的 S 链接）", en);
                    }
                }
            }
        }
    }
    if enabled { let _ = run_stdout(&format!("/etc/init.d/{}", name), &["enable"]); }
    if changed { println!("set   {}  START={} -> {}（enabled={}）", name, if cur.is_empty() { "?" } else { &cur }, n, if enabled {1} else {0}); }
    else { println!("ok    {}  START={}", name, n); }
    0
}
fn has_rc_link(name: &str) -> bool {
    if let Ok(rd) = fs::read_dir("/etc/rc.d") {
        for e in rd.flatten() {
            let en = e.file_name().to_string_lossy().into_owned();
            if let Some(rest) = en.strip_prefix('S') {
                let digits = rest.bytes().take_while(|b| b.is_ascii_digit()).count();
                if digits > 0 && &rest[digits..] == name { return true; }
            }
        }
    }
    false
}
pub(crate) fn run(dry: bool) -> i32 {
    println!("== 开机顺序 ==");
    let mut rc = 0;
    for (name, n) in STEPS { if set_start(name, n, dry) != 0 { rc = 1; } }
    if !dry {
        println!();
        println!("== /etc/rc.d 现状 ==");
        if let Ok(rd) = fs::read_dir("/etc/rc.d") {
            let names = ["ua3f", "guardian-gate", "diag-log", "guardian-check", "guardian-guard", "campus-drcom"];
            for e in rd.flatten() {
                let n = e.file_name().to_string_lossy().into_owned();
                if names.iter().any(|x| n.ends_with(x)) && n.starts_with('S') { println!("  {}", n); }
            }
        }
        println!();
        println!("新增的顺序要下次开机才生效；本次想生效见 README「伪装闸门」一节的切换步骤。");
    }
    rc
}
