use std::env;
use std::fs;
use std::thread;
use std::time::Duration;
use crate::util::*;
use crate::netstate;


pub(crate) fn sample() -> String {
    let now = now_unix();
    let _ = write_file("/tmp/diag-log.hb", &format!("{}\n", now));
    let mut dev = uci_l3_device("campus");
    if dev.is_empty() { dev = "br-campus".into(); }
    let gw = uci_nexthop("campus");
    let ip4 = iface_ipv4(&dev);
    let (defdev, defgw) = default_route();
    let urls = netstate::urls();
    let ttl = num(&env::var("DIAG_INTERVAL").unwrap_or_default(), 30) + num(&env::var("DIAG_JITTER").unwrap_or_default(), 10) + 5;
    let p_def = netstate::shared(&netstate::cache_path(), &urls, 6, ttl);
    let pcage = netstate::cache_age(&netstate::cache_path()).map(|a| a.to_string()).unwrap_or_else(|| "none".into());
    let (_, dns_ok) = run_stdout("nslookup", &["www.baidu.com", "223.5.5.5"]);
    let dns = if dns_ok { "ok" } else { "fail" };
    let mut ua3f = "DOWN".to_string();
    let pids = pidof("ua3f");
    if let Some(pid) = pids.first() {
        let fds = fs::read_dir(format!("/proc/{}/fd", pid)).map(|r| r.count()).unwrap_or(0);
        ua3f = format!("up/{}", fds);
    }
    let conns = fs::read_to_string("/proc/net/nf_conntrack").map(|s| if s.is_empty() { 0 } else { s.trim_end_matches('\n').split('\n').count() }).unwrap_or(0);
    let mut st = "normal".to_string();
    if let Ok(data) = fs::read_to_string("/tmp/guardian-guard.state") {
        let v = data.replace(['\r','\n'], "");
        if !v.is_empty() { st = v; }
    }
    let mut arp = "none".to_string();
    if !gw.is_empty() {
        let (out, ok) = run_stdout("ip", &["neigh", "show", &gw]);
        if ok && let Some(last) = out.split_whitespace().last() { arp = last.to_string(); }
    }
    let mut ppe = "na".to_string();
    if let Ok(data) = fs::read_to_string("/sys/kernel/debug/hnat/hnat_stats") {
        for line in data.lines() {
            if let Some(v) = line.strip_prefix("BIND_PPE0=") { ppe = v.trim_end_matches(['\r','\n']).to_string(); break; }
        }
    }
    let mut wmac = 0;
    let (out, ok) = run_stdout("brctl", &["showmacs", "br-campus"]);
    if ok {
        for line in out.lines() {
            let f: Vec<&str> = line.split_whitespace().collect();
            if f.len() >= 3 && f[0] == "2" && f[2] == "no" { wmac += 1; }
        }
    }
    let mut gwmac = "none".to_string();
    if !gw.is_empty() {
        let (out, ok) = run_stdout("ip", &["neigh", "show", &gw]);
        if ok {
            let f: Vec<&str> = out.split_whitespace().collect();
            if f.len() >= 5 { gwmac = f[4].to_string(); }
        }
    }
    let or = |s: &str, d: &str| if s.is_empty() { d.to_string() } else { s.to_string() };
    let msg = format!("wmac={} gwmac={} dev={} ip={} def={} gw={} arp={} p_def={} pcage={} dns={} ua3f={} ct={} st={} ppe={}",
        wmac, gwmac, dev, or(&ip4, "none"), or(&defdev, "none"), or(&defgw, "none"), arp, or(&p_def, "xxx"),
        pcage, dns, ua3f, conns, st, ppe);
    log_msg("diag", "debug", "diag.sample", &msg);
    msg
}

pub(crate) fn loop_run() -> i32 {
    loop {
        let _ = sample();
        let interval = num(&env::var("DIAG_INTERVAL").unwrap_or_default(), 30);
        let jitter = num(&env::var("DIAG_JITTER").unwrap_or_default(), 10);
        let gap = match rand_range((interval - jitter).max(0), interval + jitter) {
            Some(v) => v,
            None => {
                if log_gate("/tmp/diag-log.rnd-gate", "fallback", 3600) {
                    log_msg("diag", "warn", "diag.random_fallback", "熵源不可用，退化为固定采样节拍");
                }
                interval
            }
        };
        thread::sleep(Duration::from_secs(gap.max(0) as u64));
    }
}
