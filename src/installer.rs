use std::fs::{self, File, OpenOptions};
use std::os::unix::fs::PermissionsExt;
use std::path::Path;
use std::process::{Command, Stdio};
use std::thread;
use std::time::Duration;
use crate::util::*;
use crate::{bootorder, langate, openwrt, webui};

const SUMMARY_FILE: &str = "/tmp/campusnet-install-summary";
fn summary_write(step: &str, status: &str) {
    if let Ok(mut f) = OpenOptions::new().create(true).append(true).open(SUMMARY_FILE) {
        use std::io::Write;
        let _ = writeln!(f, "step={} status={} ts={}", step, status, now_unix());
    }
}
struct Opt { userid: String, passwd: String, iface: String, acname: String, acip: String, vlan: String, portal: String, acip_set: bool, switch_x: bool, dry_run: bool }
enum Parsed { Ok(Opt), Help, Error(String) }

fn usage() -> &'static str {
"用法:
  campusnet install <账号> <密码> --vlan <楼栋VLAN> [--switch] [--iface eth0.2]
                    [--acname hhxy] [--acip 1.1.1.1] [--portal http://1.1.1.1:8888]
                    [--dry-run]

  --vlan     必填。从门户跳转的 302 Location 里取（vlan= 后面那串四位数字）
  --switch   启动看门狗后试切校园口，验证失败则恢复切换前的路由设置
  --acip     AC（网关）地址；不给就取 --portal 里的 IP，再退回 1.1.1.1
  --dry-run  只读演练：打印计划，不写任何文件/配置、不执行 uci 或服务操作
  退出码: 0 成功/帮助；1 执行失败；64 参数错误"
}
fn die(msg: &str) -> i32 { summary_write("failed", "failed"); eprintln!("\n!! {}", msg); 1 }
fn say(msg: &str) { println!("\n\x1b[1m== {}\x1b[0m", msg); }
fn step_done(step: &str) { summary_write(step, "ok"); }

fn parse(args: &[String]) -> Parsed {
    let mut o = Opt { userid: String::new(), passwd: String::new(), iface: String::new(), acname: "hhxy".into(), acip: "1.1.1.1".into(), vlan: String::new(), portal: "http://1.1.1.1:8888".into(), acip_set: false, switch_x: false, dry_run: false };
    let mut i = 0;
    while i < args.len() {
        let a = args[i].as_str();
        if a == "-h" || a == "--help" { return Parsed::Help; }
        if a == "--switch" { o.switch_x = true; i += 1; continue; }
        if a == "--dry-run" { o.dry_run = true; i += 1; continue; }
        if matches!(a, "--iface" | "--acname" | "--acip" | "--vlan" | "--portal") {
            if i + 1 >= args.len() { return Parsed::Error(format!("{} 缺少参数值", a)); }
            i += 1;
            let v = args[i].clone();
            match a {
                "--iface" => o.iface = v,
                "--acname" => o.acname = v,
                "--acip" => { o.acip = v; o.acip_set = true; }
                "--vlan" => o.vlan = v,
                "--portal" => o.portal = v,
                _ => {}
            }
            i += 1;
            continue;
        }
        if a.starts_with('-') { return Parsed::Error(format!("未知选项: {}", a)); }
        if o.userid.is_empty() { o.userid = a.to_string(); }
        else if o.passwd.is_empty() { o.passwd = a.to_string(); }
        else { return Parsed::Error(format!("多余的位置参数: {}", a)); }
        i += 1;
    }
    if o.userid.is_empty() || o.passwd.is_empty() { return Parsed::Error("缺少账号或密码（位置参数: <账号> <密码>）".into()); }
    Parsed::Ok(o)
}
fn portal_ip(portal: &str) -> String {
    if let Some(p) = portal.find("://") { let rest = &portal[p+3..]; let ip: String = rest.chars().take_while(|c| c.is_ascii_digit() || *c == '.').collect(); if !ip.is_empty() { return ip; } }
    String::new()
}
fn portal_port(portal: &str) -> String {
    if let Some(p) = portal.find("://") { let rest = &portal[p+3..]; if let Some(c) = rest.find(':') { let s: String = rest[c+1..].chars().take_while(|x| x.is_ascii_digit()).collect(); if !s.is_empty() { return s; } } }
    "8888".into()
}
fn read_shell_vars(path: &str) -> Vec<(String, String)> {
    let mut out = Vec::new();
    for line in fs::read_to_string(path).unwrap_or_default().lines() {
        let l = line.trim();
        if let Some(eq) = l.find('=') {
            let k = l[..eq].trim().to_string(); let v = l[eq+1..].trim().trim_matches('"').trim_matches('\'').to_string();
            if !k.is_empty() && k.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_') { out.push((k, v)); }
        }
    }
    out
}
fn uci_set_ok(kv: &str) -> bool { run_stdout("uci", &["-q", "set", kv]).1 }
fn uci_commit_ok(pkg: &str) -> bool { run_stdout("uci", &["-q", "commit", pkg]).1 }
fn uci_changes(pkg: &str) -> Result<String, ()> {
    let (out, ok) = run_stdout("uci", &["-q", "changes", pkg]);
    if ok { Ok(out.trim().to_string()) } else { Err(()) }
}
fn run_to_log(program: &str, args: &[&str], log: &str) -> bool {
    let f = File::create(log).ok();
    let mut cmd = Command::new(program);
    cmd.args(args);
    if let Some(f) = f {
        if let Ok(f2) = f.try_clone() { cmd.stdout(Stdio::from(f2)); }
        cmd.stderr(Stdio::from(f));
    }
    cmd.status().map(|s| s.success()).unwrap_or(false)
}
fn install_binary() -> Result<(), String> {
    let exe = std::env::current_exe().map_err(|e| format!("无法定位自身: {}", e))?;
    let src = fs::read(&exe).map_err(|e| format!("读取自身失败: {}", e))?;
    let _ = fs::create_dir_all("/usr/bin");
    let tmp = format!("/usr/bin/.campusnet.new.{}", std::process::id());
    fs::write(&tmp, &src).map_err(|e| format!("写入失败: {}", e))?;
    fs::set_permissions(&tmp, fs::Permissions::from_mode(0o755)).map_err(|e| format!("chmod 失败: {}", e))?;
    if let Ok(cur) = fs::read("/usr/bin/campusnet") && cur == src { let _ = fs::remove_file(&tmp); return Ok(()); }
    fs::rename(&tmp, "/usr/bin/campusnet").map_err(|e| format!("替换 /usr/bin/campusnet 失败: {}", e))?;
    Ok(())
}
fn guard_running() -> bool {
    let out = run_stdout("ubus", &["call", "service", "list", "{\"name\":\"guardian-guard\"}"]).0;
    out.contains("\"running\": true") || out.contains("\"running\":true")
}

fn move_once(src: &str, dst: &str) {
    if Path::new(src).is_file() && !Path::new(dst).exists()
        && fs::rename(src, dst).is_ok() { println!("  已迁移 {} -> {}", src, dst); }
}

// 旧看护服务与数据迁移：四个看门狗合并改名后，升级时停旧服务、搬数据、改配置键、删旧文件。
fn migrate_legacy() {
    say("迁移旧看护服务（四个看门狗已合并改名）");
    for old in ["disguise-gate", "campus-guard", "wb-blackbox", "probe-watchdog"] {
        let init = format!("/etc/init.d/{}", old);
        if is_executable(&init) {
            let _ = run_stdout(&init, &["stop"]);
            let _ = run_stdout(&init, &["disable"]);
            let _ = fs::remove_file(&init);
            println!("  已停用并删除 {}", init);
        }
        let _ = fs::remove_file(format!("/usr/libexec/{}.sh", old));
        if let Ok(rd) = fs::read_dir("/etc/rc.d") {
            for e in rd.flatten() {
                let n = e.file_name().to_string_lossy().into_owned();
                if n.contains(old) { let _ = fs::remove_file(e.path()); }
            }
        }
    }
    if uci_get("firewall.disguise_gate").is_some()
        && run_stdout("uci", &["-q", "delete", "firewall.disguise_gate"]).1 && uci_commit_ok("firewall") {
            println!("  已删除旧的 firewall.disguise_gate include");
        }
    let _ = fs::remove_file("/etc/disguise-gate.dsh");

    // 数据与配置改名：只在新名字不存在时搬，避免覆盖已有内容
    if is_dir("/overlay/wb-blackbox") && !exists("/overlay/guardian-box")
        && fs::rename("/overlay/wb-blackbox", "/overlay/guardian-box").is_ok() {
            println!("  已迁移 /overlay/wb-blackbox -> /overlay/guardian-box");
        }
    move_once("/etc/wb-blackbox.conf", "/etc/guardian-box.conf");
    move_once("/etc/wb-blackbox.heal", "/etc/guardian-box.heal");
    move_once("/etc/probe-watchdog.conf", "/etc/guardian-check.conf");
    // 旧配置键没有角色前缀，改名后会被新程序忽略，这里一并改成 BOX_*
    if Path::new("/etc/guardian-box.conf").is_file()
        && let Ok(old) = fs::read_to_string("/etc/guardian-box.conf") {
            let mut new_lines: Vec<String> = Vec::new();
            for line in old.lines() {
                let mut l = line.to_string();
                for (k, nk) in [("ARCHIVE_BASE=", "BOX_ARCHIVE_BASE="), ("INTERVAL=", "BOX_INTERVAL="), ("TAIL_LINES=", "BOX_TAIL_LINES="), ("WARMUP=", "BOX_WARMUP="), ("SNAP_COOLDOWN=", "BOX_SNAP_COOLDOWN="), ("MIN_DISK_KB=", "BOX_MIN_DISK_KB="), ("QUOTA_PCT=", "BOX_QUOTA_PCT=")] {
                    if l.starts_with(k) { l = format!("{}{}", nk, &l[k.len()..]); break; }
                }
                if l == "HEAL_FLAG=/etc/wb-blackbox.heal" { l = "BOX_HEAL_FLAG=/etc/guardian-box.heal".into(); }
                else if l.starts_with("HEAL_FLAG=") { l = format!("BOX_HEAL_FLAG={}", &l["HEAL_FLAG=".len()..]); }
                new_lines.push(l);
            }
            let mut text = new_lines.join("\n");
            if old.ends_with('\n') { text.push('\n'); }
            let _ = fs::write("/etc/guardian-box.conf", text.as_bytes());
        }
    if uci_get("campus-drcom.main.auth_dir").map(|s| s.trim().to_string()).unwrap_or_default() == "/overlay/wb-blackbox/auth"
        && uci_set_ok("campus-drcom.main.auth_dir=/overlay/guardian-box/auth") && uci_commit_ok("campus-drcom") {
            println!("  已更新 campus-drcom 的留档目录");
        }
    // 归档目录与归档文件名跟着改名（电脑上看到的名字也一起换）
    let mut archive_base = String::new();
    if let Ok(data) = fs::read_to_string("/etc/guardian-box.conf") {
        for line in data.lines() {
            if let Some(v) = line.strip_prefix("BOX_ARCHIVE_BASE=") { archive_base = v.trim().trim_matches(|c| c == '"' || c == '\'').to_string(); }
        }
    }
    if !archive_base.is_empty() {
        let old_dir = format!("{}/wb-blackbox", archive_base);
        let new_dir = format!("{}/guardian-box", archive_base);
        if is_dir(&old_dir) && !is_dir(&new_dir)
            && fs::rename(&old_dir, &new_dir).is_ok() { println!("  已迁移归档目录 {} -> {}", old_dir, new_dir); }
        if is_dir(&new_dir) {
            if let Ok(rd) = fs::read_dir(&new_dir) {
                for e in rd.flatten() {
                    let name = e.file_name().to_string_lossy().into_owned();
                    if let Some(rest) = name.strip_prefix("wb-blackbox-") {
                        let dst = format!("{}/guardian-box-{}", new_dir, rest);
                        if !Path::new(&dst).exists() { let _ = fs::rename(e.path(), dst); }
                    }
                }
            }
            let latest = format!("{}/latest.txt", new_dir);
            if let Ok(t) = fs::read_to_string(&latest) {
                let _ = fs::write(&latest, t.replace("wb-blackbox-", "guardian-box-").as_bytes());
            }
            println!("  已改名归档文件");
        }
    }
    // /tmp 里的旧心跳、旧状态、旧锁：改名后没人再读，留着只会误导排查
    if let Ok(rd) = fs::read_dir("/tmp") {
        for e in rd.flatten() {
            let n = e.file_name().to_string_lossy().into_owned();
            if n.starts_with("campus-guard.") || n.starts_with("wb-blackbox.") || n.starts_with("disguise-gate.") || n.starts_with("probe-watchdog.") {
                let p = e.path();
                if p.is_dir() { let _ = fs::remove_dir_all(&p); } else { let _ = fs::remove_file(&p); }
            }
        }
    }
}
fn gate_ready(lg: &mut langate::Gate) -> bool {
    lg.lan() && lg.check()
}
fn restore_option(key: &str, old: &Option<String>) -> bool {
    match old {
        Some(v) if !v.is_empty() => uci_set_ok(&format!("{}={}", key, v)),
        _ => {
            if uci_get(key).is_some() { run_stdout("uci", &["-q", "delete", key]).1 } else { true }
        }
    }
}
fn rollback_switch(old_metric: &Option<String>, old_default: &Option<String>, route_changed: bool, guard_was_running: bool, ts: i64) {
    if route_changed {
        if restore_option("network.campus.metric", old_metric)
            && restore_option("network.campus.defaultroute", old_default)
            && uci_commit_ok("network")
            && run_to_log("/etc/init.d/network", &["reload"], "/tmp/install_rollback.log") {
            eprintln!("  已恢复切换前的 campus 路由设置，请确认原线路可用。");
        } else {
            eprintln!("  !! 自动回滚失败，请从 LAN 核对当前路由和 /etc/config/network.bak.{}", ts);
        }
    }
    if !guard_was_running
        && !run_stdout("/etc/init.d/guardian-guard", &["stop"]).1 {
            eprintln!("  !! 停止看门狗失败");
        }
}

pub(crate) fn install(args: &[String]) -> i32 {
    let o = match parse(args) {
        Parsed::Ok(o) => o,
        Parsed::Help => { println!("{}", usage()); return 0; }
        Parsed::Error(e) => { eprintln!("install: {}", e); eprintln!("{}", usage()); return 64; }
    };
    if o.vlan.is_empty() { eprintln!("\n!! 缺少 --vlan：从门户跳转的 302 Location 里取（vlan= 后面那串数字），每栋楼不同"); eprintln!("{}", usage()); return 64; }
    let mut o = o;
    if !o.acip_set { let ip = portal_ip(&o.portal); if !ip.is_empty() { o.acip = ip; } }
    let pport = portal_port(&o.portal);
    if o.dry_run {
        println!("== 安装演练（--dry-run，只读，不改任何文件/配置/服务）==");
        println!("  账号: {}（首字符+***）  密码: ***", mask_id(&o.userid));
        println!("  门户: {}  acip: {}  acname: {}  vlan: {}", o.portal, o.acip, o.acname, o.vlan);
        println!("  校园接口: {}  试切默认出口: {}", if o.iface.is_empty() { "eth0.2（或已有 campus）" } else { &o.iface }, if o.switch_x { "是" } else { "否" });
        println!("  摘要文件: /dev/null（演练不写 /tmp/campusnet-install-summary）");
        println!("计划步骤: start -> env-check -> backup(/etc/config/network.bak.<ts>) -> install-scripts -> gate-arm -> credentials -> wan-probe -> campus-interface -> firewall-zone -> portal-block -> disable-idle -> firewall-reload -> campus-drcom -> box -> watchdog -> route-switch -> complete");
        println!("手工步骤: firewall.dsh 不会被本安装程序自动安装或执行；需要时请手工启用（campusnet firewall-dsh 或加入启动脚本）");
        return 0;
    }
    let _ = fs::remove_file(SUMMARY_FILE);
    summary_write("start", "ok");
    println!("  确认安装: 账号 {}  密码 ***  门户 {}  acip {}  acname {}  vlan {}", mask_id(&o.userid), o.portal, o.acip, o.acname, o.vlan);

    say("环境检查");
    if !exists("/etc/openwrt_release") { return die("这不是 OpenWrt 系统"); }
    let vars = read_shell_vars("/etc/openwrt_release");
    let get = |k: &str| vars.iter().find(|(a, _)| a == k).map(|(_, b)| b.clone()).unwrap_or_default();
    println!("  {} ({} / {})", get("DISTRIB_DESCRIPTION"), get("DISTRIB_TARGET"), get("DISTRIB_ARCH"));
    for cmd in ["uci", "ubus", "ip", "curl", "fw3", "iptables", "ipset"] {
        if !look_path(cmd) { return die(&format!("缺少 {}，无法建立 LAN 阻断规则", cmd)); }
    }
    if is_dir("/proc/sys/net/ipv6") && !look_path("ip6tables") {
        return die("IPv6 已启用，但缺少 ip6tables");
    }
    if !langate::check_offload() { return die("检测到流量分载或 HNAT，已有连接可能绕开阻断。请先核对加速设置"); }
    let mut lg = langate::Gate::default();
    if !lg.lan() || lg.iface != langate::device("lan") {
        return die("无法确认当前 LAN 接口和 IPv4 地址");
    }
    match uci_changes("firewall") {
        Err(_) => return die("无法读取 firewall 配置"),
        Ok(p) if !p.is_empty() => return die("firewall 有待应用的改动，请先处理后再安装"),
        _ => {}
    }
    match uci_changes("network") {
        Err(_) => return die("无法读取 network 配置"),
        Ok(p) if !p.is_empty() => return die("network 有待应用的改动，请先处理后再安装"),
        _ => {}
    }
    let campus_section = uci_get("network.campus");
    let (iface, new_campus) = match campus_section.as_deref().map(|s| s.trim()) {
        Some("interface") => {
            let device = uci_get("network.campus.device").filter(|s| !s.trim().is_empty())
                .or_else(|| uci_get("network.campus.ifname").filter(|s| !s.trim().is_empty()))
                .map(|s| s.trim().to_string())
                .unwrap_or_default();
            if device.is_empty() { return die("已有 campus 未指定设备"); }
            if !o.iface.is_empty() && o.iface != device {
                return die(&format!("campus 已使用 {}，拒绝改为 {}", device, o.iface));
            }
            (device, false)
        }
        Some(_) => return die("network.campus 已被其他类型的配置占用"),
        None => {
            let iface = if o.iface.is_empty() { "eth0.2".to_string() } else { o.iface.clone() };
            (iface, true)
        }
    };
    if !is_dir(&format!("/sys/class/net/{}", iface)) {
        return die(&format!("接口 {} 不存在，请核对校园口设备", iface));
    }
    step_done("env-check");

    let ts = now_unix();
    say("备份 /etc/config/network");
    let bak = format!("/etc/config/network.bak.{}", ts);
    if let Err(e) = fs::copy("/etc/config/network", &bak) { return die(&format!("备份 network 失败: {}", e)); }
    if let Err(e) = fs::set_permissions(&bak, fs::Permissions::from_mode(0o600)) { return die(&format!("无法限制备份文件权限: {}", e)); }
    println!("  -> {}（600，确认无误后删除）", bak);
    step_done("backup");

    say("安装脚本");
    if let Err(e) = install_binary() { return die(&format!("安装二进制失败: {}", e)); }
    let mut assets = openwrt::compat_wrappers();
    assets.extend(openwrt::init_scripts());
    if openwrt::install_assets(&assets, true, false) != 0 { return die("安装脚本失败"); }

    migrate_legacy();
    step_done("install-scripts");

    say("先阻断 LAN 外发，保留路由器认证和 LAN 管理");
    if let Err(e) = write_file(&langate::hold_file(), "") { return die(&format!("无法暂停放行: {}", e)); }
    if !lg.arm() { return die("无法建立 LAN 阻断规则，请先断开校园出口并检查防火墙依赖"); }
    let mut fw_ok = true;
    for (k, v) in [("firewall.guardian_gate", "include"), ("firewall.guardian_gate.type", "script"), ("firewall.guardian_gate.path", "/etc/guardian-gate.dsh"), ("firewall.guardian_gate.enabled", "1"), ("firewall.guardian_gate.reload", "1")] {
        if !uci_set_ok(&format!("{}={}", k, v)) { fw_ok = false; break; }
    }
    if !fw_ok || !uci_commit_ok("firewall") { return die("无法保存 LAN 阻断规则"); }
    step_done("gate-arm");

    say("写入凭据（0600，明文）");
    if let Err(e) = OpenOptions::new().create(true).append(true).open("/etc/config/campus-drcom") {
        return die(&format!("无法创建 campus-drcom 配置: {}", e));
    }
    let _ = fs::set_permissions("/etc/config/campus-drcom", fs::Permissions::from_mode(0o600));
    let mut c_ok = uci_set_ok("campus-drcom.main=settings");
    for (k, v) in [("enabled", "1"), ("iface", iface.as_str()), ("portal", o.portal.as_str()), ("acip", o.acip.as_str()), ("acname", o.acname.as_str()), ("vlan", o.vlan.as_str()), ("user", o.userid.as_str()), ("password", o.passwd.as_str())] {
        if c_ok && !uci_set_ok(&format!("campus-drcom.main.{}={}", k, v)) { c_ok = false; }
    }
    if !c_ok || !uci_commit_ok("campus-drcom") { return die("无法保存 campus-drcom 配置"); }
    let _ = fs::set_permissions("/etc/config/campus-drcom", fs::Permissions::from_mode(0o600));
    println!("  user={}  password=***  acip={}  acname={}  vlan={}", mask_id(&o.userid), o.acip, o.acname, o.vlan);
    step_done("credentials");

    say("写探测地址（/etc/config/wan-probe，主 + 备）");
    if !exists("/etc/config/wan-probe") {
        let _ = OpenOptions::new().create(true).append(true).open("/etc/config/wan-probe");
        let mut ok = uci_set_ok("wan-probe.main=settings");
        if ok && !uci_set_ok("wan-probe.main.check_url=http://connect.rom.miui.com/generate_204") { ok = false; }
        if ok && !uci_set_ok("wan-probe.main.check_url_fallback=http://connectivitycheck.platform.hicloud.com/generate_204") { ok = false; }
        if ok { let _ = uci_commit_ok("wan-probe"); }
        println!("  已写入默认：主 miui / 备 hicloud");
    } else {
        println!("  已存在，保留原值：");
        let show = run_stdout("uci", &["-q", "show", "wan-probe"]).0;
        for l in show.lines() { println!("    {}", l); }
    }
    println!("  改地址：uci set wan-probe.main.check_url='http://…/generate_204'; uci commit wan-probe");
    println!("  改完要 /etc/init.d/guardian-guard restart（长驻脚本启动时只读一次）");
    step_done("wan-probe");

    if new_campus {
        say("新建 campus 接口（不接收默认路由）");
        let mut ok = uci_set_ok("network.campus=interface");
        if ok && !uci_set_ok("network.campus.proto=dhcp") { ok = false; }
        if ok && !uci_set_ok(&format!("network.campus.device={}", iface)) { ok = false; }
        if ok && !uci_set_ok("network.campus.defaultroute=0") { ok = false; }
        if !ok || !uci_commit_ok("network") {
            let _ = run_stdout("uci", &["-q", "revert", "network.campus"]);
            return die("创建 campus 失败，未应用网络");
        }
    } else {
        say(&format!("保留现有 campus 接口配置（{}）", iface));
    }
    step_done("campus-interface");

    say("并入 wan 防火墙区");
    let zones = uci_get("firewall.@zone[1].network").unwrap_or_default();
    if zones.split_whitespace().any(|x| x == "campus") {
        println!("  已在 wan 区");
    } else {
        if !run_stdout("uci", &["add_list", "firewall.@zone[1].network=campus"]).1 || !uci_commit_ok("firewall") {
            return die("保存防火墙配置失败");
        }
        println!("  已加入");
    }

    say("屏蔽内网设备访问门户登录页");
    let mut p_ok = true;
    for (k, v) in [
        ("firewall.block_portal_lan", "rule"), ("firewall.block_portal_lan.name", "block-portal-from-lan"),
        ("firewall.block_portal_lan.src", "lan"), ("firewall.block_portal_lan.dest", "wan"),
        ("firewall.block_portal_lan.proto", "tcp"), ("firewall.block_portal_lan.dest_ip", o.acip.as_str()),
        ("firewall.block_portal_lan.dest_port", pport.as_str()), ("firewall.block_portal_lan.target", "REJECT"),
        ("firewall.block_portal_lan.enabled", "1"),
        ("firewall.portal_block", "include"), ("firewall.portal_block.type", "script"),
        ("firewall.portal_block.path", "/etc/portal-block.dsh"), ("firewall.portal_block.reload", "1"),
    ] {
        if !uci_set_ok(&format!("{}={}", k, v)) { p_ok = false; break; }
    }
    if !p_ok || !uci_commit_ok("firewall") { return die("保存防火墙配置失败"); }
    println!("  LAN -> {}:{}  REJECT（独立于未认证时的全出口阻断）", o.acip, pport);
    step_done("portal-block");

    say("关闭空转服务的开机自启");
    let idle = ["mosdns", "tailscale", "zerotier", "shadowsocks-libev", "miniupnpd", "msd_lite", "p910nd", "wechatpush", "nettest"];
    let mut disabled: Vec<String> = Vec::new();
    for s in idle {
        let init = format!("/etc/init.d/{}", s);
        if !is_executable(&init) { continue; }
        let mut has_link = false;
        if let Ok(rd) = fs::read_dir("/etc/rc.d") {
            for e in rd.flatten() {
                let en = e.file_name().to_string_lossy().into_owned();
                if en.starts_with('S') && en[1..].bytes().next().map(|b| b.is_ascii_digit()).unwrap_or(false) && en.ends_with(s) {
                    has_link = true; break;
                }
            }
        }
        if has_link {
            if run_stdout(&init, &["disable"]).1 {
                println!("  disabled {}", s);
                disabled.push(s.to_string());
            } else {
                println!("  !! 停用 {} 失败", s);
            }
        } else {
            println!("  skip     {}（本来就没启用）", s);
        }
    }
    if !disabled.is_empty() {
        println!("  要恢复其中某个：/etc/init.d/<名字> enable");
        println!("  本次停用：{}", disabled.join(" "));
    }
    step_done("disable-idle");

    if new_campus {
        say("应用新接口");
        if !run_to_log("/etc/init.d/network", &["reload"], "/tmp/install_net.log") {
            return die("网络重载失败，见 /tmp/install_net.log");
        }
        thread::sleep(Duration::from_secs(12));
    }

    say("应用防火墙并检查 LAN 阻断规则");
    let fw_reload_ok = run_stdout("/etc/init.d/firewall", &["reload"]).1;
    if !fw_reload_ok {
        if !gate_ready(&mut lg) {
            if !lg.arm() { return die("LAN 阻断规则缺失，请断开校园出口并检查防火墙"); }
            return die("重载后阻断规则缺失，已重新阻断，请检查 fw3 include");
        }
        return die("防火墙重载失败");
    }
    if !gate_ready(&mut lg) {
        if !lg.arm() { return die("LAN 阻断规则缺失，请断开校园出口并检查防火墙"); }
        return die("重载后阻断规则缺失，已重新阻断，请检查 fw3 include");
    }
    if !run_stdout("/etc/init.d/guardian-gate", &["enable"]).1 || !run_stdout("/etc/init.d/guardian-gate", &["restart"]).1 {
        return die("启动闸门失败");
    }
    println!("  LAN 外发暂停，等待安装完成后重新确认校园口认证和本机处理状态");
    step_done("firewall-reload");

    say("启动认证保活");
    let _ = run_stdout("/etc/init.d/campus-drcom", &["enable"]);
    let _ = run_stdout("/etc/init.d/campus-drcom", &["restart"]);
    thread::sleep(Duration::from_secs(8));
    let (_, dr_running) = run_stdout("pgrep", &["-f", "campusnet campus-drcom"]);
    if dr_running { println!("  campus-drcom: running"); } else { println!("  campus-drcom: NOT running"); }
    step_done("campus-drcom");

    say("启动黑匣子（只读采样，不动网络）");
    let _ = run_stdout("/etc/init.d/guardian-box", &["enable"]);
    let _ = run_stdout("/etc/init.d/guardian-box", &["restart"]);
    thread::sleep(Duration::from_secs(2));
    let (_, bb_running) = run_stdout("pgrep", &["-f", "campusnet net-guardian box"]);
    if bb_running { println!("  guardian-box: running"); } else { println!("  guardian-box: NOT running"); }
    println!("  看现场: sh /usr/libexec/net-guardian.sh box report");
    step_done("box");

    say("装探针看门狗（cron 每 5 分钟 + 开机 75s 补一轮）");
    let cron_wd = "*/5 * * * * /usr/libexec/net-guardian.sh check";
    let cur = run_stdout("crontab", &["-l"]).0;
    let mut lines: Vec<String> = cur.lines().filter(|l| !l.contains("probe-watchdog.sh") && !l.contains("disguise-gate.sh") && !l.contains("net-guardian.sh")).map(|s| s.to_string()).collect();
    lines.push(cron_wd.to_string());
    let tmp_cron = format!("/tmp/campusnet-cron.{}", std::process::id());
    if fs::write(&tmp_cron, lines.join("\n") + "\n").is_ok() { let _ = run_stdout("crontab", &[&tmp_cron]); }
    let _ = fs::remove_file(&tmp_cron);
    let cron_now = run_stdout("crontab", &["-l"]).0;
    if cron_now.contains("net-guardian.sh check") {
        println!("  已写入 crontab（看门狗 5min）");
    } else {
        println!("  !! crontab 写入失败，看门狗不会自动跑");
    }
    let _ = run_stdout("/etc/init.d/guardian-check", &["enable"]);
    println!("  看管对象：guardian-guard / diag-log / guardian-box / campus-drcom / guardian-gate");
    println!("  手工查一轮: sh /usr/libexec/net-guardian.sh check -v");
    step_done("watchdog");

    say("认证结果");
    let logs = run_stdout("logread", &[]).0;
    let last: Vec<&str> = logs.lines().filter(|l| l.contains("campus-drcom")).collect();
    for l in last.iter().rev().take(5).rev() { println!("  {}", l); }

    let cip = iface_ipv4(&iface);
    if cip.is_empty() {
        return die(&format!("{} 还没拿到地址，检查网线/端口；先不继续", iface));
    }
    println!("  校园口地址: {}", cip);

    if o.switch_x {
        say("试切默认出口（带看门狗）");
        match uci_changes("network") {
            Err(_) => return die("无法读取 network 配置"),
            Ok(p) if !p.is_empty() => return die("有新的 network 改动，取消切换"),
            _ => {}
        }
        let old_metric = uci_get("network.campus.metric").filter(|s| !s.is_empty());
        let old_default = uci_get("network.campus.defaultroute").filter(|s| !s.is_empty());
        let guard_was_running = guard_running();
        let mut route_changed = false;
        let attempt = (|| -> Result<(), String> {
            if !run_stdout("/etc/init.d/guardian-guard", &["restart"]).1 { return Err("看门狗启动失败，取消切换".into()); }
            thread::sleep(Duration::from_secs(3));
            if !guard_running() { return Err("看门狗未运行，取消切换".into()); }
            if !gate_ready(&mut lg) { return Err("LAN 阻断规则缺失，取消切换".into()); }
            route_changed = true;
            if !uci_set_ok("network.campus.metric=0") || !uci_set_ok("network.campus.defaultroute=1") || !uci_commit_ok("network") {
                return Err("写入路由设置失败".into());
            }
            if !run_to_log("/etc/init.d/network", &["reload"], "/tmp/install_switch.log") {
                return Err("网络重载失败，见 /tmp/install_switch.log".into());
            }
            thread::sleep(Duration::from_secs(14));
            let (_, default_dev) = default_route();
            if default_dev != iface {
                return Err(format!("当前默认出口为 {}，预期为 {}", if default_dev.is_empty() { "无" } else { &default_dev }, iface));
            }
            let curl = run_stdout("curl", &["-4", "--interface", &iface, "--noproxy", "*", "-s", "-m", "8", "-o", "/dev/null", "-w", "%{http_code}", "https://www.baidu.com"]).0.trim().to_string();
            if curl != "200" {
                return Err(format!("校园口联网检查失败（HTTP {}）", if curl.is_empty() { "000" } else { &curl }));
            }
            if !guard_running() { return Err("看门狗已退出".into()); }
            if !gate_ready(&mut lg) { return Err("LAN 阻断规则缺失，取消切换".into()); }
            if !run_stdout("/etc/init.d/guardian-guard", &["enable"]).1 { return Err("看门狗自启设置失败".into()); }
            Ok(())
        })();
        if let Err(e) = attempt {
            rollback_switch(&old_metric, &old_default, route_changed, guard_was_running, ts);
            return die(&e);
        }
        println!("  切换成功，默认出口为 {}", iface);
    } else {
        if !run_stdout("/etc/init.d/guardian-guard", &["enable"]).1 || !run_stdout("/etc/init.d/guardian-guard", &["restart"]).1 {
            return die("看门狗启动失败");
        }
        thread::sleep(Duration::from_secs(3));
        if !guard_running() { return die("看门狗未运行"); }
        if !gate_ready(&mut lg) { return die("LAN 阻断规则缺失，请检查防火墙"); }
        println!("  未切换出口。若校园口不是默认出口，LAN 将保持阻断。");
    }

    let rev_ok = { let mut g = langate::Gate::default(); g.lan(); g.revoke() };
    if !rev_ok || fs::remove_file(langate::hold_file()).is_err() {
        return die("无法结束安装暂停，请检查 ipset 和临时目录");
    }
    step_done("route-switch");

    say("统一开机顺序");
    let _ = bootorder::run(false);

    say("完成");
    println!("  日志: logread | grep -E 'campus-drcom|guardian-guard|guardian-gate'");
    println!("  安装摘要: {}", SUMMARY_FILE);
    println!("  网络配置备份: /etc/config/network.bak.{}（手动回滚前请确认原线路仍可用）", ts);
    println!("  查看认证和转发状态: sh /usr/libexec/net-guardian.sh gate status");
    println!("  未认证时只在面板可用时引导普通 HTTP 到 /monitor/，否则丢弃 LAN 外发。");
    say("手工步骤：firewall.dsh");
    println!("  firewall.dsh 不由 install.sh 自动安装或执行；需要时手工启用（campusnet firewall-dsh 或加入启动脚本）。");
    step_done("complete");
    0
}

pub(crate) fn monitor_install() -> i32 {
    if !exists("/usr/libexec/wan-probe.sh") || !exists("/usr/libexec/net-state.sh") {
        let assets = vec![
            openwrt::Asset { path: "/usr/libexec/wan-probe.sh", mode: 0o755, content: "#!/bin/sh\nexec /usr/bin/campusnet wan-probe \"$@\"\n".into() },
            openwrt::Asset { path: "/usr/libexec/net-state.sh", mode: 0o755, content: "#!/bin/sh\nexec /usr/bin/campusnet net-state \"$@\"\n".into() },
        ];
        if openwrt::install_assets(&assets, false, false) != 0 { eprintln!("缺少 wan-probe.sh / net-state.sh，请一并上传"); return 1; }
    }
    println!("== 安装文件 ==");
    let assets = vec![
        openwrt::Asset { path: "/usr/sbin/monitor-daemon", mode: 0o755, content: "#!/bin/sh\nexec /usr/bin/campusnet monitor-daemon \"$@\"\n".into() },
        openwrt::Asset { path: "/usr/libexec/monitor-health.sh", mode: 0o755, content: "#!/bin/sh\nexec /usr/bin/campusnet monitor-health \"$@\"\n".into() },
        openwrt::Asset { path: "/www/cgi-bin/monitor", mode: 0o755, content: "#!/bin/sh\nexec /usr/bin/campusnet monitor-cgi \"$@\"\n".into() },
        openwrt::Asset { path: "/usr/libexec/monitor-jump/jump", mode: 0o755, content: "#!/bin/sh\nexec /usr/bin/campusnet monitor-jump \"$@\"\n".into() },
        openwrt::Asset { path: "/www/monitor/index.html", mode: 0o644, content: webui::index().to_string() },
        openwrt::Asset { path: "/www/monitor/detail.html", mode: 0o644, content: webui::detail().to_string() },
    ];
    let mut all = assets;
    for a in openwrt::init_scripts() { if a.path == "/etc/init.d/monitor" { all.push(a); } }
    if openwrt::install_assets(&all, true, false) != 0 { eprintln!("安装文件失败"); return 1; }
    println!("== 启动并开机自启 ==");
    let _ = run_stdout("/etc/init.d/monitor", &["enable"]); let _ = run_stdout("/etc/init.d/monitor", &["restart"]); thread::sleep(Duration::from_secs(3));
    let svc = run_stdout("ubus", &["call", "service", "list", "{\"name\":\"guardian-gate\"}"]).0;
    let running = svc.contains("\"running\": true") || svc.contains("\"running\":true");
    if is_executable("/usr/libexec/monitor-jump/jump") && is_executable("/etc/init.d/guardian-gate") && running {
        let _ = run_stdout("/etc/init.d/guardian-gate", &["reload"]);
    }
    println!("== 自检 ==");
    let pg = run_stdout("pgrep", &["-f", "monitor-daemon"]).0; let first = pg.split_whitespace().next().unwrap_or("");
    println!("  采集进程: {}", first);
    let sz = fs::metadata("/tmp/monitor.json").map(|m| m.len()).unwrap_or(0);
    println!("  JSON 大小: {} 字节", sz);
    let h = crate::monitor::health_json(); let hshort: String = h.chars().take(60).collect();
    println!("  断网判定: {}…", hshort);
    let ip = uci_get_def("network.lan.ipaddr", "127.0.0.1");
    let cgi = run_stdout("curl", &["-s", "-m", "5", "-o", "/dev/null", "-w", "%{http_code}", &format!("http://{}/cgi-bin/monitor", ip)]).0.trim().to_string();
    let page = run_stdout("curl", &["-s", "-m", "5", "-o", "/dev/null", "-w", "%{http_code}", &format!("http://{}/monitor/", ip)]).0.trim().to_string();
    println!("  CGI 状态: {}", cgi); println!("  页面状态: {}", page); println!(); println!("打开：http://{}/monitor/", ip);
    0
}

#[cfg(test)]
mod tests {
    use super::*;

    fn s(v: &[&str]) -> Vec<String> { v.iter().map(|x| x.to_string()).collect() }

    #[test]
    fn parse_help_and_errors_exit_paths() {
        assert!(matches!(parse(&s(&["-h"])), Parsed::Help));
        assert!(matches!(parse(&s(&["--help"])), Parsed::Help));
        assert!(matches!(parse(&s(&["u"])), Parsed::Error(_)));
        assert!(matches!(parse(&s(&["u", "p", "--vlan"])), Parsed::Error(_)));
        assert!(matches!(parse(&s(&["u", "p", "--vlan", "100", "--bogus"])), Parsed::Error(_)));
        assert!(matches!(parse(&s(&["u", "p", "--vlan", "100", "extra"])), Parsed::Error(_)));
    }

    #[test]
    fn parse_accepts_dry_run_and_masks_account() {
        match parse(&s(&["demo-user", "demo-pass", "--vlan", "100", "--dry-run", "--switch"])) {
            Parsed::Ok(o) => {
                assert!(o.dry_run && o.switch_x);
                assert_eq!(o.vlan, "100");
                assert_eq!(mask_id(&o.userid), "d***");
                assert_eq!(mask_id(""), "");
            }
            _ => panic!("应解析成功"),
        }
    }

    #[test]
    fn parse_does_not_depend_on_password_like_option() {
        // 密码位置参数若看起来像选项会被拒绝为未知选项，符合“参数错 64”
        assert!(matches!(parse(&s(&["u", "--weird", "--vlan", "1"])), Parsed::Error(_)));
    }
}