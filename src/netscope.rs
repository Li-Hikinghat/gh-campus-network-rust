use std::collections::{BTreeMap, BTreeSet};
use std::env;
use std::fs;
use std::io::{Read, Write};
use std::os::unix::io::AsRawFd;
use std::path::Path;
use std::process::{Command, Stdio};
use std::thread;
use std::time::Duration;

use crate::netstate;
use crate::util::{look_path, now_unix, run_stdout};

unsafe extern "C" {
    fn flock(fd: i32, operation: i32) -> i32;
}

const LOCK_EX: i32 = 2;
const LOCK_NB: i32 = 4;
const LOCK_UN: i32 = 8;

const SET_NAMES: &[&str] = &["NS_CN", "NS_LOCAL", "NS_BIG3", "NS_EDGE", "NS_WL", "NS_DEV_OUT", "NS_DEV_IN"];
const CHANNELS: &[&str] = &["pre", "out", "in", "rep"];
const BUCKETS: &[&str] = &["wl", "edge", "big3", "cn", "local", "dev", "other"];

#[derive(Clone)]
struct Config {
    lan_if: String,
    wan_if: String,
    ua3f_chain: String,
    wl_ips: Vec<String>,
    wl_hostnames: Vec<String>,
    big3_cidrs: Vec<String>,
    local_cidrs: Vec<String>,
    edge_hosts: String,
    edge_pool: String,
    cn_url: String,
    cn_backup_urls: Vec<String>,
    cn6_url: String,
    cn6_backup_urls: Vec<String>,
    base: String,
    cn_file: String,
    cn6_file: String,
    cn_fail_file: String,
    cn_min_entries: usize,
    cn6_min_entries: usize,
    daily_jitter_max: i64,
    cn_cooldown_min: i64,
    cn_cooldown_max: i64,
    cn_deadline_hour: i64,
    cn_deadline_minute: i64,
    inet6_file: String,
    v6_if: String,
    data_dir: String,
    state_dir: String,
    csv: String,
    dev_csv: String,
    events: String,
    phase_file: String,
    lock: String,
    limit_rate: String,
    limit_burst: String,
    limit_mode: String,
    htable_size: String,
    htable_max: String,
    htable_expire: String,
    csv_max_bytes: u64,
    events_max_bytes: u64,
}

fn parse_env_file(content: &str) -> BTreeMap<String, String> {
    let mut values = BTreeMap::new();
    for line in content.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        let Some((key, raw_value)) = trimmed.split_once('=') else { continue };
        let key = key.trim();
        if key.is_empty() || !key.chars().all(|character| character.is_ascii_alphanumeric() || character == '_') {
            continue;
        }
        let raw_value = raw_value.trim();
        let value = if let Some(rest) = raw_value.strip_prefix('"') {
            rest.split('"').next().unwrap_or("").to_string()
        } else if let Some(rest) = raw_value.strip_prefix('\'') {
            rest.split('\'').next().unwrap_or("").to_string()
        } else {
            let cut = raw_value.find(" #").unwrap_or(raw_value.len());
            raw_value[..cut].trim().to_string()
        };
        values.insert(key.to_string(), value);
    }
    values
}

fn load_config() -> Config {
    let env_path = env::var("NS_ENV").ok().filter(|value| !value.is_empty()).unwrap_or_else(|| "/etc/netscope.env".to_string());
    let file_values = fs::read_to_string(&env_path).map(|content| parse_env_file(&content)).unwrap_or_default();
    let lookup = |key: &str| -> Option<String> {
        if let Some(value) = file_values.get(key) {
            return Some(value.clone());
        }
        env::var(key).ok()
    };
    let get = |key: &str, default: &str| -> String {
        match lookup(key) {
            Some(value) if !value.is_empty() => value,
            _ => default.to_string(),
        }
    };
    Config {
        lan_if: get("NS_LAN_IF", "br-lan"),
        wan_if: get("NS_WAN_IF", "br-campus"),
        ua3f_chain: get("NS_UA3F_CHAIN", "UA3F"),
        wl_ips: get("NS_WL_IPS", "").split_whitespace().map(|value| value.to_string()).collect(),
        wl_hostnames: get("NS_WL_HOSTNAMES", "").split_whitespace().map(|value| value.to_string()).collect(),
        big3_cidrs: get("NS_BIG3_CIDRS", "17.0.0.0/8 13.107.0.0/16").split_whitespace().map(|value| value.to_string()).collect(),
        local_cidrs: get("NS_LOCAL_CIDRS", "0.0.0.0/8 10.0.0.0/8 100.64.0.0/10 127.0.0.0/8 169.254.0.0/16 172.16.0.0/12 192.168.0.0/16 224.0.0.0/4 240.0.0.0/4 255.255.255.255/32")
            .split_whitespace().map(|value| value.to_string()).collect(),
        edge_hosts: get("NS_EDGE_HOSTS", "/etc/wb-pin.hosts"),
        edge_pool: get("NS_EDGE_POOL", "/etc/wb-pin.pool"),
        cn_url: get("NS_CN_URL", "https://ispip.clang.cn/all_cn.txt"),
        cn_backup_urls: get("NS_CN_BACKUP_URLS", "https://china-operator-ip.yfgao.com/china.txt https://gaoyifan.github.io/china-operator-ip/china.txt")
            .split_whitespace().map(|value| value.to_string()).collect(),
        cn6_url: get("NS_CN6_URL", "https://ispip.clang.cn/all_cn_ipv6.txt"),
        cn6_backup_urls: get("NS_CN6_BACKUP_URLS", "https://china-operator-ip.yfgao.com/china6.txt https://gaoyifan.github.io/china-operator-ip/china6.txt")
            .split_whitespace().map(|value| value.to_string()).collect(),
        base: get("NS_BASE", "/etc/netscope"),
        cn_file: get("NS_CN_FILE", "/etc/netscope/cn.txt"),
        cn6_file: get("NS_CN6_FILE", "/etc/netscope/cn6.txt"),
        cn_fail_file: get("NS_CN_FAIL_FILE", "/etc/netscope/state/cn.fail_days"),
        cn_min_entries: get("NS_CN_MIN_ENTRIES", "1000").parse::<usize>().unwrap_or(1000),
        cn6_min_entries: get("NS_CN6_MIN_ENTRIES", "500").parse::<usize>().unwrap_or(500),
        daily_jitter_max: get("NS_DAILY_JITTER_MAX", "3600").parse::<i64>().unwrap_or(3600),
        cn_cooldown_min: get("NS_CN_COOLDOWN_MIN", "60").parse::<i64>().unwrap_or(60),
        cn_cooldown_max: get("NS_CN_COOLDOWN_MAX", "120").parse::<i64>().unwrap_or(120),
        cn_deadline_hour: get("NS_CN_DEADLINE_HOUR", "12").parse::<i64>().unwrap_or(12),
        cn_deadline_minute: get("NS_CN_DEADLINE_MINUTE", "0").parse::<i64>().unwrap_or(0),
        inet6_file: get("NS_INET6_FILE", "/proc/net/if_inet6"),
        v6_if: get("NS_V6_IF", ""),
        data_dir: get("NS_DATA_DIR", "/etc/netscope/data"),
        state_dir: get("NS_STATE_DIR", "/etc/netscope/state"),
        csv: get("NS_CSV", "/etc/netscope/data/observe.csv"),
        dev_csv: get("NS_DEV_CSV", "/etc/netscope/data/devices.csv"),
        events: get("NS_EVENTS", "/etc/netscope/data/events.log"),
        phase_file: get("NS_PHASE_FILE", "/etc/netscope/phase"),
        lock: get("NS_LOCK", "/tmp/netscope.lock"),
        limit_rate: get("NS_LIMIT_RATE", "10kb/s"),
        limit_burst: get("NS_LIMIT_BURST", "20kb"),
        limit_mode: get("NS_LIMIT_MODE", "perdevice"),
        htable_size: get("NS_LIMIT_HTABLE_SIZE", "256"),
        htable_max: get("NS_LIMIT_HTABLE_MAX", "512"),
        htable_expire: get("NS_LIMIT_HTABLE_EXPIRE", "60000"),
        csv_max_bytes: get("NS_CSV_MAX_BYTES", "5242880").parse::<u64>().unwrap_or(5_242_880),
        events_max_bytes: get("NS_EVENTS_MAX_BYTES", "1048576").parse::<u64>().unwrap_or(1_048_576),
    }
}

struct LockGuard {
    file: fs::File,
}

impl LockGuard {
    fn acquire(path: &str, wait_seconds: i64) -> Option<Self> {
        if let Some(parent) = Path::new(path).parent() {
            let _ = fs::create_dir_all(parent);
        }
        let file = fs::OpenOptions::new().create(true).truncate(false).read(true).write(true).open(path).ok()?;
        let descriptor = file.as_raw_fd();
        let mut attempts = 0i64;
        loop {
            // SAFETY: descriptor 来自身份有效的 File，flock 只操作该文件描述符。
            let result = unsafe { flock(descriptor, LOCK_EX | LOCK_NB) };
            if result == 0 {
                return Some(Self { file });
            }
            if attempts >= wait_seconds {
                return None;
            }
            thread::sleep(Duration::from_secs(1));
            attempts += 1;
        }
    }
}

impl Drop for LockGuard {
    fn drop(&mut self) {
        // SAFETY: 与加锁时使用同一个有效文件描述符。
        unsafe {
            flock(self.file.as_raw_fd(), LOCK_UN);
        }
    }
}

fn ensure_dirs(config: &Config) {
    let _ = fs::create_dir_all(&config.base);
    let _ = fs::create_dir_all(&config.data_dir);
    let _ = fs::create_dir_all(&config.state_dir);
}

fn log_event(config: &Config, message: &str) {
    ensure_dirs(config);
    if let Ok(metadata) = fs::metadata(&config.events)
        && metadata.len() > config.events_max_bytes
    {
        let _ = fs::rename(&config.events, format!("{}.1", config.events));
    }
    let timestamp = run_stdout("date", &["+%Y-%m-%d %H:%M:%S"]).0.trim().to_string();
    let line = format!("{} {}\n", timestamp, message);
    if let Ok(mut file) = fs::OpenOptions::new().create(true).append(true).open(&config.events) {
        let _ = file.write_all(line.as_bytes());
    }
}

fn run_quiet(program: &str, args: &[&str]) -> bool {
    Command::new(program)
        .args(args)
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .map(|status| status.success())
        .unwrap_or(false)
}

fn append_text(path: &str, text: &str) {
    if let Some(parent) = Path::new(path).parent() {
        let _ = fs::create_dir_all(parent);
    }
    if let Ok(mut file) = fs::OpenOptions::new().create(true).append(true).open(path) {
        let _ = file.write_all(text.as_bytes());
    }
}

fn is_ipv4(value: &str) -> bool {
    let parts: Vec<&str> = value.split('.').collect();
    if parts.len() != 4 {
        return false;
    }
    parts.iter().all(|part| {
        !part.is_empty()
            && part.bytes().all(|byte| byte.is_ascii_digit())
            && part.parse::<u16>().map(|number| number <= 255).unwrap_or(false)
    })
}

fn is_ipv4_or_cidr(value: &str) -> bool {
    if let Some((address, prefix)) = value.split_once('/') {
        if !is_ipv4(address) {
            return false;
        }
        !prefix.is_empty()
            && prefix.bytes().all(|byte| byte.is_ascii_digit())
            && prefix.parse::<u8>().map(|number| number <= 32).unwrap_or(false)
    } else {
        is_ipv4(value)
    }
}

fn valid_entries_from_text(content: &str) -> Vec<String> {
    let mut unique_entries = BTreeSet::new();
    for line in content.lines() {
        let cleaned = line.trim_matches(|character: char| character == '\r' || character == '\t' || character == ' ');
        let cleaned = cleaned.trim();
        if is_ipv4_or_cidr(cleaned) {
            unique_entries.insert(cleaned.to_string());
        }
    }
    unique_entries.into_iter().collect()
}

fn count_valid_entries(path: &str) -> usize {
    fs::read_to_string(path).map(|content| {
        content.lines().filter(|line| is_ipv4_or_cidr(line.trim())).count()
    }).unwrap_or(0)
}

fn is_ipv6_or_cidr(value: &str) -> bool {
    let (address, prefix) = if let Some((address, prefix)) = value.split_once('/') {
        (address, Some(prefix))
    } else {
        (value, None)
    };
    if !address.contains(':') || !address.chars().all(|character| character.is_ascii_hexdigit() || character == ':') {
        return false;
    }
    match prefix {
        None => true,
        Some(prefix_text) => {
            !prefix_text.is_empty()
                && prefix_text.bytes().all(|byte| byte.is_ascii_digit())
                && prefix_text.parse::<u16>().map(|number| (1..=128).contains(&number)).unwrap_or(false)
        }
    }
}

fn valid_ipv6_entries_from_text(content: &str) -> Vec<String> {
    let mut unique_entries = BTreeSet::new();
    for line in content.lines() {
        let cleaned = line.trim();
        if is_ipv6_or_cidr(cleaned) {
            unique_entries.insert(cleaned.to_string());
        }
    }
    unique_entries.into_iter().collect()
}

fn count_valid_ipv6_entries(path: &str) -> usize {
    fs::read_to_string(path).map(|content| {
        valid_ipv6_entries_from_text(&content).len()
    }).unwrap_or(0)
}

fn public_ipv6_present(content: &str, device_name: &str) -> bool {
    for line in content.lines() {
        let fields: Vec<&str> = line.split_whitespace().collect();
        if fields.len() < 6 {
            continue;
        }
        let address = fields[0];
        let scope = fields[3];
        let device = fields[5];
        if device != "lo"
            && (device_name.is_empty() || device == device_name)
            && scope == "00"
            && (address.starts_with('2') || address.starts_with('3'))
        {
            return true;
        }
    }
    false
}

fn has_public_ipv6(config: &Config) -> bool {
    let Ok(content) = fs::read_to_string(&config.inet6_file) else { return false; };
    public_ipv6_present(&content, &config.v6_if)
}

fn random_between(low: i64, high: i64) -> Option<i64> {
    if high < low {
        return None;
    }
    let span = (high - low + 1) as u64;
    let mut file = fs::File::open("/dev/urandom").ok()?;
    let mut buffer = [0u8; 8];
    for _ in 0..16 {
        file.read_exact(&mut buffer).ok()?;
        let value = u64::from_le_bytes(buffer);
        let limit = (u64::MAX / span) * span;
        if value < limit {
            return Some(low + (value % span) as i64);
        }
    }
    None
}

fn seconds_since_midnight() -> i64 {
    let (output, _) = run_stdout("date", &["+%H %M %S"]);
    let fields: Vec<&str> = output.split_whitespace().collect();
    if fields.len() < 3 {
        return 0;
    }
    let hour = fields[0].parse::<i64>().unwrap_or(0);
    let minute = fields[1].parse::<i64>().unwrap_or(0);
    let second = fields[2].parse::<i64>().unwrap_or(0);
    hour * 3600 + minute * 60 + second
}

fn fnv_hash(entries: &[String]) -> String {
    let mut hash_value: u64 = 0xcbf2_9ce4_8422_2325;
    for entry in entries {
        for byte in entry.as_bytes() {
            hash_value ^= u64::from(*byte);
            hash_value = hash_value.wrapping_mul(0x0000_0100_0000_01b3);
        }
        hash_value ^= 0xff;
        hash_value = hash_value.wrapping_mul(0x0000_0100_0000_01b3);
    }
    format!("{:016x}", hash_value)
}

fn ipset_exists(set_name: &str) -> bool {
    let (output, ok) = run_stdout("ipset", &["list", "-n"]);
    ok && output.lines().any(|line| line.trim() == set_name)
}

fn set_entries(set_name: &str) -> u64 {
    let (output, _) = run_stdout("ipset", &["list", "-t", set_name]);
    for line in output.lines() {
        if let Some(value) = line.strip_prefix("Number of entries:") {
            return value.trim().parse::<u64>().unwrap_or(0);
        }
    }
    0
}

fn set_mem(set_name: &str) -> u64 {
    let (output, _) = run_stdout("ipset", &["list", "-t", set_name]);
    for line in output.lines() {
        if let Some(value) = line.strip_prefix("Size in memory:") {
            return value.trim().parse::<u64>().unwrap_or(0);
        }
    }
    0
}

fn ensure_sets() {
    let _ = run_quiet("modprobe", &["xt_set"]);
    let _ = run_quiet("modprobe", &["xt_hashlimit"]);
    let _ = run_quiet("modprobe", &["xt_comment"]);
    let _ = run_quiet("ipset", &["create", "NS_CN", "hash:net", "hashsize", "4096", "maxelem", "65536", "-exist"]);
    let _ = run_quiet("ipset", &["create", "NS_LOCAL", "hash:net", "hashsize", "64", "maxelem", "64", "-exist"]);
    let _ = run_quiet("ipset", &["create", "NS_BIG3", "hash:net", "hashsize", "64", "maxelem", "64", "-exist"]);
    let _ = run_quiet("ipset", &["create", "NS_EDGE", "hash:ip", "hashsize", "256", "maxelem", "4096", "-exist"]);
    let _ = run_quiet("ipset", &["create", "NS_WL", "hash:ip", "hashsize", "64", "maxelem", "256", "-exist"]);
    let _ = run_quiet("ipset", &["create", "NS_DEV_OUT", "hash:ip", "hashsize", "256", "maxelem", "512", "counters", "-exist"]);
    let _ = run_quiet("ipset", &["create", "NS_DEV_IN", "hash:ip", "hashsize", "256", "maxelem", "512", "counters", "-exist"]);
}

fn rebuild_from_entries(config: &Config, set_name: &str, set_type: &str, options: &[&str], entries: &[String]) -> bool {
    if entries.is_empty() {
        log_event(config, &format!("rebuild {}: no valid entries", set_name));
        return false;
    }
    if !ipset_exists(set_name) {
        let mut create_args = vec!["create", set_name, set_type];
        create_args.extend_from_slice(options);
        create_args.push("-exist");
        if !run_quiet("ipset", &create_args) {
            log_event(config, &format!("rebuild {}: create failed", set_name));
            return false;
        }
    }
    let temp_set = format!("{}_tmp", set_name);
    let _ = run_quiet("ipset", &["destroy", &temp_set]);
    let mut create_args = vec!["create", temp_set.as_str(), set_type];
    create_args.extend_from_slice(options);
    if !run_quiet("ipset", &create_args) {
        log_event(config, &format!("rebuild {}: create tmp failed", set_name));
        return false;
    }
    let mut restore_input = String::new();
    for entry in entries {
        restore_input.push_str(&format!("add {} {} -exist\n", temp_set, entry));
    }
    if let Ok(mut child) = Command::new("ipset")
        .args(["restore", "-!"])
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
    {
        if let Some(mut stdin) = child.stdin.take() {
            let _ = stdin.write_all(restore_input.as_bytes());
        }
        let _ = child.wait();
    }
    let loaded_count = set_entries(&temp_set);
    if loaded_count == entries.len() as u64 && run_quiet("ipset", &["swap", &temp_set, set_name]) {
        let _ = run_quiet("ipset", &["destroy", &temp_set]);
        return true;
    }
    log_event(config, &format!("rebuild {}: failed entries={} want={}", set_name, loaded_count, entries.len()));
    let _ = run_quiet("ipset", &["destroy", &temp_set]);
    false
}

fn rebuild_from_file(config: &Config, set_name: &str, set_type: &str, options: &[&str], path: &str) -> bool {
    let Ok(content) = fs::read_to_string(path) else { return false };
    let entries = valid_entries_from_text(&content);
    rebuild_from_entries(config, set_name, set_type, options, &entries)
}

fn load_cn_file(config: &Config) -> bool {
    let Ok(metadata) = fs::metadata(&config.cn_file) else {
        log_event(config, &format!("cn: file missing {}", config.cn_file));
        return false;
    };
    if metadata.len() == 0 {
        log_event(config, &format!("cn: file missing {}", config.cn_file));
        return false;
    }
    let valid_count = count_valid_entries(&config.cn_file);
    if valid_count < 1000 {
        log_event(config, &format!("cn: invalid file entries={}", valid_count));
        return false;
    }
    if rebuild_from_file(config, "NS_CN", "hash:net", &["hashsize", "4096", "maxelem", "65536"], &config.cn_file) {
        log_event(config, &format!("cn set loaded entries={}", valid_count));
        return true;
    }
    false
}

fn build_simple_set(config: &Config, set_name: &str, words: &[String], set_type: &str, options: &[&str]) {
    let entries = valid_entries_from_text(&words.join("\n"));
    let _ = rebuild_from_entries(config, set_name, set_type, options, &entries);
}

fn sync_static_sets(config: &Config) {
    build_simple_set(config, "NS_LOCAL", &config.local_cidrs, "hash:net", &["hashsize", "64", "maxelem", "64"]);
    build_simple_set(config, "NS_BIG3", &config.big3_cidrs, "hash:net", &["hashsize", "64", "maxelem", "64"]);
}

fn sync_edge(config: &Config) {
    let mut entries = BTreeSet::new();
    if let Ok(content) = fs::read_to_string(&config.edge_hosts) {
        for line in content.lines() {
            if let Some(first_field) = line.split_whitespace().next()
                && is_ipv4(first_field)
            {
                entries.insert(first_field.to_string());
            }
        }
    }
    if let Ok(content) = fs::read_to_string(&config.edge_pool) {
        for line in content.lines() {
            for field in line.split_whitespace().skip(1) {
                if is_ipv4(field) {
                    entries.insert(field.to_string());
                }
            }
        }
    }
    if entries.is_empty() {
        return;
    }
    let entry_list: Vec<String> = entries.into_iter().collect();
    let digest = fnv_hash(&entry_list);
    let digest_path = format!("{}/edge.md5", config.state_dir);
    let old_digest = fs::read_to_string(&digest_path).unwrap_or_default().trim().to_string();
    let current_count = set_entries("NS_EDGE");
    if (digest != old_digest || current_count != entry_list.len() as u64)
        && rebuild_from_entries(config, "NS_EDGE", "hash:ip", &["hashsize", "256", "maxelem", "4096"], &entry_list)
    {
        let _ = fs::write(&digest_path, format!("{}\n", digest));
        log_event(config, &format!("edge updated entries={}", entry_list.len()));
    }
}

fn lease_host_map() -> BTreeMap<String, String> {
    let mut hosts = BTreeMap::new();
    if let Ok(content) = fs::read_to_string("/tmp/dhcp.leases") {
        for line in content.lines() {
            let fields: Vec<&str> = line.split_whitespace().collect();
            if fields.len() >= 4 {
                hosts.insert(fields[2].to_string(), fields[3].to_string());
            }
        }
    }
    hosts
}

fn sync_wl(config: &Config) {
    let now_epoch = now_unix();
    let mut entries = BTreeSet::new();
    for whitelist_ip in &config.wl_ips {
        entries.insert(whitelist_ip.clone());
    }
    if let Ok(content) = fs::read_to_string("/tmp/dhcp.leases") {
        for line in content.lines() {
            let fields: Vec<&str> = line.split_whitespace().collect();
            if fields.len() < 4 {
                continue;
            }
            let expiry = fields[0].parse::<i64>().unwrap_or(0);
            let lease_ip = fields[2];
            let lease_hostname = fields[3];
            if expiry > now_epoch
                && config.wl_hostnames.iter().any(|hostname| hostname == lease_hostname)
                && is_ipv4(lease_ip)
            {
                entries.insert(lease_ip.to_string());
            }
        }
    }
    let valid: Vec<String> = entries.into_iter().filter(|entry| is_ipv4(entry)).collect();
    if valid.is_empty() {
        log_event(config, "wl: empty, skipped");
        return;
    }
    let digest = fnv_hash(&valid);
    let digest_path = format!("{}/wl.md5", config.state_dir);
    let old_digest = fs::read_to_string(&digest_path).unwrap_or_default().trim().to_string();
    let current_count = set_entries("NS_WL");
    if (digest != old_digest || current_count != valid.len() as u64)
        && rebuild_from_entries(config, "NS_WL", "hash:ip", &["hashsize", "64", "maxelem", "256"], &valid)
    {
        let _ = fs::write(&digest_path, format!("{}\n", digest));
        log_event(config, &format!("wl updated entries={} ips={} ", valid.len(), valid.join(" ")));
    }
}

fn sync_dev(config: &Config) {
    let now_epoch = now_unix();
    let mut entries = BTreeSet::new();
    if let Ok(content) = fs::read_to_string("/tmp/dhcp.leases") {
        for line in content.lines() {
            let fields: Vec<&str> = line.split_whitespace().collect();
            if fields.len() >= 3 {
                let expiry = fields[0].parse::<i64>().unwrap_or(0);
                if expiry > now_epoch && is_ipv4(fields[2]) {
                    entries.insert(fields[2].to_string());
                }
            }
        }
    }
    for whitelist_ip in &config.wl_ips {
        if is_ipv4(whitelist_ip) {
            entries.insert(whitelist_ip.to_string());
        }
    }
    let (wl_output, _) = run_stdout("ipset", &["list", "NS_WL"]);
    let mut in_members = false;
    for line in wl_output.lines() {
        if line.starts_with("Members:") {
            in_members = true;
            continue;
        }
        if in_members
            && let Some(first_field) = line.split_whitespace().next()
            && is_ipv4(first_field)
        {
            entries.insert(first_field.to_string());
        }
    }
    for device_ip in entries {
        let _ = run_quiet("ipset", &["add", "NS_DEV_OUT", &device_ip, "-exist"]);
        let _ = run_quiet("ipset", &["add", "NS_DEV_IN", &device_ip, "-exist"]);
    }
}

fn get_phase(config: &Config) -> String {
    if let Ok(content) = fs::read_to_string(&config.phase_file) {
        let phase_name = content.lines().next().unwrap_or("").trim().trim_matches('\r').to_string();
        if matches!(phase_name.as_str(), "observe" | "enforce" | "off") {
            return phase_name;
        }
    }
    "observe".to_string()
}

fn ensure_chains() {
    for chain in ["NS_OBS_PRE", "NS_ENF_SKIP"] {
        let _ = run_quiet("iptables", &["-t", "mangle", "-N", chain]);
        let _ = run_quiet("iptables", &["-t", "mangle", "-F", chain]);
    }
    for chain in ["NS_OBS_OUT", "NS_OBS_IN", "NS_OBS_REP", "NS_ENF_OUT", "NS_ENF_IN"] {
        let _ = run_quiet("iptables", &["-N", chain]);
        let _ = run_quiet("iptables", &["-F", chain]);
    }
}

fn del_jumps_all(config: &Config) {
    while run_quiet("iptables", &["-t", "mangle", "-D", "PREROUTING", "-i", &config.lan_if, "-p", "tcp", "-j", "NS_OBS_PRE"]) {}
    while run_quiet("iptables", &["-t", "mangle", "-D", "PREROUTING", "-i", &config.lan_if, "-p", "tcp", "-j", "NS_ENF_SKIP"]) {}
    while run_quiet("iptables", &["-D", "FORWARD", "-i", &config.lan_if, "-j", "NS_OBS_OUT"]) {}
    while run_quiet("iptables", &["-D", "FORWARD", "-o", &config.lan_if, "-j", "NS_OBS_IN"]) {}
    while run_quiet("iptables", &["-D", "OUTPUT", "-o", &config.lan_if, "-p", "tcp", "-j", "NS_OBS_REP"]) {}
    while run_quiet("iptables", &["-D", "FORWARD", "-i", &config.lan_if, "-j", "NS_ENF_OUT"]) {}
    while run_quiet("iptables", &["-D", "FORWARD", "-o", &config.lan_if, "-j", "NS_ENF_IN"]) {}
}

fn find_ua3f_pos(config: &Config) -> Option<usize> {
    let (output, _) = run_stdout("iptables", &["-t", "mangle", "-S", "PREROUTING"]);
    let mut rule_index = 0usize;
    for line in output.lines() {
        if !line.starts_with("-A ") {
            continue;
        }
        rule_index += 1;
        let fields: Vec<&str> = line.split_whitespace().collect();
        for field_index in 0..fields.len() {
            if fields[field_index] == "-j" && fields.get(field_index + 1) == Some(&config.ua3f_chain.as_str()) {
                return Some(rule_index);
            }
        }
    }
    None
}

fn insert_pre_jump(config: &Config, chain_name: &str) {
    if let Some(position) = find_ua3f_pos(config) {
        let position_string = position.to_string();
        let _ = run_quiet(
            "iptables",
            &["-t", "mangle", "-I", "PREROUTING", &position_string, "-i", &config.lan_if, "-p", "tcp", "-j", chain_name],
        );
    } else {
        let _ = run_quiet("iptables", &["-t", "mangle", "-A", "PREROUTING", "-i", &config.lan_if, "-p", "tcp", "-j", chain_name]);
    }
}

fn fill_obs_pre() {
    let _ = run_quiet("iptables", &["-t", "mangle", "-A", "NS_OBS_PRE", "-m", "set", "--match-set", "NS_WL", "src", "-m", "comment", "--comment", "ns_pre_wl", "-j", "RETURN"]);
    let _ = run_quiet("iptables", &["-t", "mangle", "-A", "NS_OBS_PRE", "-m", "set", "--match-set", "NS_EDGE", "dst", "-m", "comment", "--comment", "ns_pre_edge", "-j", "RETURN"]);
    let _ = run_quiet("iptables", &["-t", "mangle", "-A", "NS_OBS_PRE", "-m", "set", "--match-set", "NS_BIG3", "dst", "-m", "comment", "--comment", "ns_pre_big3", "-j", "RETURN"]);
    let _ = run_quiet("iptables", &["-t", "mangle", "-A", "NS_OBS_PRE", "-m", "set", "--match-set", "NS_CN", "dst", "-m", "comment", "--comment", "ns_pre_cn", "-j", "RETURN"]);
    let _ = run_quiet("iptables", &["-t", "mangle", "-A", "NS_OBS_PRE", "-m", "set", "--match-set", "NS_LOCAL", "dst", "-m", "comment", "--comment", "ns_pre_local", "-j", "RETURN"]);
    let _ = run_quiet("iptables", &["-t", "mangle", "-A", "NS_OBS_PRE", "-m", "set", "--match-set", "NS_DEV_OUT", "src", "-m", "comment", "--comment", "ns_pre_dev", "-j", "RETURN"]);
    let _ = run_quiet("iptables", &["-t", "mangle", "-A", "NS_OBS_PRE", "-m", "comment", "--comment", "ns_pre_other", "-j", "RETURN"]);
}

fn fill_obs_out() {
    let _ = run_quiet("iptables", &["-A", "NS_OBS_OUT", "-m", "set", "--match-set", "NS_WL", "src", "-m", "comment", "--comment", "ns_out_wl", "-j", "RETURN"]);
    let _ = run_quiet("iptables", &["-A", "NS_OBS_OUT", "-m", "set", "--match-set", "NS_EDGE", "dst", "-m", "comment", "--comment", "ns_out_edge", "-j", "RETURN"]);
    let _ = run_quiet("iptables", &["-A", "NS_OBS_OUT", "-m", "set", "--match-set", "NS_BIG3", "dst", "-m", "comment", "--comment", "ns_out_big3", "-j", "RETURN"]);
    let _ = run_quiet("iptables", &["-A", "NS_OBS_OUT", "-m", "set", "--match-set", "NS_CN", "dst", "-m", "comment", "--comment", "ns_out_cn", "-j", "RETURN"]);
    let _ = run_quiet("iptables", &["-A", "NS_OBS_OUT", "-m", "set", "--match-set", "NS_LOCAL", "dst", "-m", "comment", "--comment", "ns_out_local", "-j", "RETURN"]);
    let _ = run_quiet("iptables", &["-A", "NS_OBS_OUT", "-m", "set", "--match-set", "NS_DEV_OUT", "src", "-m", "comment", "--comment", "ns_out_dev", "-j", "RETURN"]);
    let _ = run_quiet("iptables", &["-A", "NS_OBS_OUT", "-m", "comment", "--comment", "ns_out_other", "-j", "RETURN"]);
}

fn fill_obs_in() {
    let _ = run_quiet("iptables", &["-A", "NS_OBS_IN", "-m", "set", "--match-set", "NS_WL", "dst", "-m", "comment", "--comment", "ns_in_wl", "-j", "RETURN"]);
    let _ = run_quiet("iptables", &["-A", "NS_OBS_IN", "-m", "set", "--match-set", "NS_EDGE", "src", "-m", "comment", "--comment", "ns_in_edge", "-j", "RETURN"]);
    let _ = run_quiet("iptables", &["-A", "NS_OBS_IN", "-m", "set", "--match-set", "NS_BIG3", "src", "-m", "comment", "--comment", "ns_in_big3", "-j", "RETURN"]);
    let _ = run_quiet("iptables", &["-A", "NS_OBS_IN", "-m", "set", "--match-set", "NS_CN", "src", "-m", "comment", "--comment", "ns_in_cn", "-j", "RETURN"]);
    let _ = run_quiet("iptables", &["-A", "NS_OBS_IN", "-m", "set", "--match-set", "NS_LOCAL", "src", "-m", "comment", "--comment", "ns_in_local", "-j", "RETURN"]);
    let _ = run_quiet("iptables", &["-A", "NS_OBS_IN", "-m", "set", "--match-set", "NS_DEV_IN", "dst", "-m", "comment", "--comment", "ns_in_dev", "-j", "RETURN"]);
    let _ = run_quiet("iptables", &["-A", "NS_OBS_IN", "-m", "comment", "--comment", "ns_in_other", "-j", "RETURN"]);
}

fn fill_obs_rep() {
    let _ = run_quiet("iptables", &["-A", "NS_OBS_REP", "-m", "set", "--match-set", "NS_WL", "dst", "-m", "comment", "--comment", "ns_rep_wl", "-j", "RETURN"]);
    let _ = run_quiet("iptables", &["-A", "NS_OBS_REP", "-m", "set", "--match-set", "NS_EDGE", "src", "-m", "comment", "--comment", "ns_rep_edge", "-j", "RETURN"]);
    let _ = run_quiet("iptables", &["-A", "NS_OBS_REP", "-m", "set", "--match-set", "NS_BIG3", "src", "-m", "comment", "--comment", "ns_rep_big3", "-j", "RETURN"]);
    let _ = run_quiet("iptables", &["-A", "NS_OBS_REP", "-m", "set", "--match-set", "NS_CN", "src", "-m", "comment", "--comment", "ns_rep_cn", "-j", "RETURN"]);
    let _ = run_quiet("iptables", &["-A", "NS_OBS_REP", "-m", "set", "--match-set", "NS_LOCAL", "src", "-m", "comment", "--comment", "ns_rep_local", "-j", "RETURN"]);
    let _ = run_quiet("iptables", &["-A", "NS_OBS_REP", "-m", "set", "--match-set", "NS_DEV_IN", "dst", "-m", "comment", "--comment", "ns_rep_dev", "-j", "RETURN"]);
    let _ = run_quiet("iptables", &["-A", "NS_OBS_REP", "-m", "comment", "--comment", "ns_rep_other", "-j", "RETURN"]);
}

fn fill_enf_skip() {
    let _ = run_quiet("iptables", &["-t", "mangle", "-A", "NS_ENF_SKIP", "-m", "set", "--match-set", "NS_WL", "src", "-m", "comment", "--comment", "ns_enf_skip_wl", "-j", "RETURN"]);
    let _ = run_quiet("iptables", &["-t", "mangle", "-A", "NS_ENF_SKIP", "-m", "set", "--match-set", "NS_EDGE", "dst", "-m", "comment", "--comment", "ns_enf_skip_edge", "-j", "RETURN"]);
    let _ = run_quiet("iptables", &["-t", "mangle", "-A", "NS_ENF_SKIP", "-m", "set", "--match-set", "NS_BIG3", "dst", "-m", "comment", "--comment", "ns_enf_skip_big3", "-j", "RETURN"]);
    let _ = run_quiet("iptables", &["-t", "mangle", "-A", "NS_ENF_SKIP", "-m", "set", "--match-set", "NS_CN", "dst", "-m", "comment", "--comment", "ns_enf_skip_cn", "-j", "RETURN"]);
    let _ = run_quiet("iptables", &["-t", "mangle", "-A", "NS_ENF_SKIP", "-m", "set", "--match-set", "NS_LOCAL", "dst", "-m", "comment", "--comment", "ns_enf_skip_local", "-j", "RETURN"]);
    let _ = run_quiet("iptables", &["-t", "mangle", "-A", "NS_ENF_SKIP", "-m", "comment", "--comment", "ns_enf_skip_other", "-j", "ACCEPT"]);
}

fn fill_enf_out(config: &Config) {
    let mode_args: &[&str] = if config.limit_mode == "global" {
        &[]
    } else {
        &["--hashlimit-mode", "srcip"]
    };
    let _ = run_quiet("iptables", &["-A", "NS_ENF_OUT", "-m", "set", "--match-set", "NS_WL", "src", "-m", "comment", "--comment", "ns_enf_out_wl", "-j", "RETURN"]);
    let _ = run_quiet("iptables", &["-A", "NS_ENF_OUT", "-m", "set", "--match-set", "NS_EDGE", "dst", "-m", "comment", "--comment", "ns_enf_out_edge", "-j", "RETURN"]);
    let _ = run_quiet("iptables", &["-A", "NS_ENF_OUT", "-m", "set", "--match-set", "NS_BIG3", "dst", "-m", "comment", "--comment", "ns_enf_out_big3", "-j", "RETURN"]);
    let _ = run_quiet("iptables", &["-A", "NS_ENF_OUT", "-m", "set", "--match-set", "NS_CN", "dst", "-m", "comment", "--comment", "ns_enf_out_cn", "-j", "RETURN"]);
    let _ = run_quiet("iptables", &["-A", "NS_ENF_OUT", "-m", "set", "--match-set", "NS_LOCAL", "dst", "-m", "comment", "--comment", "ns_enf_out_local", "-j", "RETURN"]);
    let mut args: Vec<&str> = vec![
        "-A", "NS_ENF_OUT", "-m", "hashlimit", "--hashlimit-name", "NS_OUT",
        "--hashlimit-above", &config.limit_rate, "--hashlimit-burst", &config.limit_burst,
    ];
    args.extend_from_slice(mode_args);
    args.extend_from_slice(&[
        "--hashlimit-htable-size", &config.htable_size,
        "--hashlimit-htable-max", &config.htable_max,
        "--hashlimit-htable-expire", &config.htable_expire,
        "--hashlimit-htable-gcinterval", "10000",
        "-m", "comment", "--comment", "ns_enf_out", "-j", "DROP",
    ]);
    let _ = run_quiet("iptables", &args);
    let _ = run_quiet("iptables", &["-A", "NS_ENF_OUT", "-j", "RETURN"]);
}

fn fill_enf_in(config: &Config) {
    let mode_args: &[&str] = if config.limit_mode == "global" {
        &[]
    } else {
        &["--hashlimit-mode", "dstip"]
    };
    let _ = run_quiet("iptables", &["-A", "NS_ENF_IN", "-m", "set", "--match-set", "NS_WL", "dst", "-m", "comment", "--comment", "ns_enf_in_wl", "-j", "RETURN"]);
    let _ = run_quiet("iptables", &["-A", "NS_ENF_IN", "-m", "set", "--match-set", "NS_EDGE", "src", "-m", "comment", "--comment", "ns_enf_in_edge", "-j", "RETURN"]);
    let _ = run_quiet("iptables", &["-A", "NS_ENF_IN", "-m", "set", "--match-set", "NS_BIG3", "src", "-m", "comment", "--comment", "ns_enf_in_big3", "-j", "RETURN"]);
    let _ = run_quiet("iptables", &["-A", "NS_ENF_IN", "-m", "set", "--match-set", "NS_CN", "src", "-m", "comment", "--comment", "ns_enf_in_cn", "-j", "RETURN"]);
    let _ = run_quiet("iptables", &["-A", "NS_ENF_IN", "-m", "set", "--match-set", "NS_LOCAL", "src", "-m", "comment", "--comment", "ns_enf_in_local", "-j", "RETURN"]);
    let mut args: Vec<&str> = vec![
        "-A", "NS_ENF_IN", "-m", "hashlimit", "--hashlimit-name", "NS_IN",
        "--hashlimit-above", &config.limit_rate, "--hashlimit-burst", &config.limit_burst,
    ];
    args.extend_from_slice(mode_args);
    args.extend_from_slice(&[
        "--hashlimit-htable-size", &config.htable_size,
        "--hashlimit-htable-max", &config.htable_max,
        "--hashlimit-htable-expire", &config.htable_expire,
        "--hashlimit-htable-gcinterval", "10000",
        "-m", "comment", "--comment", "ns_enf_in", "-j", "DROP",
    ]);
    let _ = run_quiet("iptables", &args);
    let _ = run_quiet("iptables", &["-A", "NS_ENF_IN", "-j", "RETURN"]);
}

fn apply_rules_for_phase(config: &Config) {
    let current_phase = get_phase(config);
    del_jumps_all(config);
    ensure_chains();
    match current_phase.as_str() {
        "enforce" => {
            fill_enf_skip();
            fill_enf_out(config);
            fill_enf_in(config);
            insert_pre_jump(config, "NS_ENF_SKIP");
            let _ = run_quiet("iptables", &["-I", "FORWARD", "1", "-i", &config.lan_if, "-j", "NS_ENF_OUT"]);
            let _ = run_quiet("iptables", &["-I", "FORWARD", "1", "-o", &config.lan_if, "-j", "NS_ENF_IN"]);
        }
        "observe" => {
            fill_obs_pre();
            fill_obs_out();
            fill_obs_in();
            fill_obs_rep();
            insert_pre_jump(config, "NS_OBS_PRE");
            let _ = run_quiet("iptables", &["-I", "FORWARD", "1", "-i", &config.lan_if, "-j", "NS_OBS_OUT"]);
            let _ = run_quiet("iptables", &["-I", "FORWARD", "1", "-o", &config.lan_if, "-j", "NS_OBS_IN"]);
            let _ = run_quiet("iptables", &["-I", "OUTPUT", "1", "-o", &config.lan_if, "-p", "tcp", "-j", "NS_OBS_REP"]);
        }
        "off" => {}
        _ => {
            log_event(config, &format!("unknown phase={}, rules not applied", current_phase));
        }
    }
}

fn do_sync(config: &Config) {
    ensure_dirs(config);
    ensure_sets();
    sync_static_sets(config);
    sync_edge(config);
    sync_wl(config);
    sync_dev(config);
    if fs::metadata(&config.cn_file).map(|metadata| metadata.len() > 0).unwrap_or(false) {
        if set_entries("NS_CN") == 0 {
            load_cn_file(config);
        }
    } else {
        log_event(config, &format!("sync: cn file missing {}", config.cn_file));
    }
    apply_rules_for_phase(config);
    let (list_output, _) = run_stdout("ipset", &["list", "-n"]);
    let set_count = list_output.lines().filter(|line| line.starts_with("NS_")).count();
    let (rules_output, _) = run_stdout("iptables", &["-t", "mangle", "-S", "PREROUTING"]);
    let rule_count = rules_output.lines().filter(|line| line.contains("NS_")).count();
    log_event(config, &format!("sync phase={} sets={} rules_mangle={}", get_phase(config), set_count, rule_count));
}

fn cmd_sync(config: &Config) -> i32 {
    let Some(_guard) = LockGuard::acquire(&config.lock, 15) else {
        log_event(config, "sync: lock timeout");
        return 1;
    };
    do_sync(config);
    0
}

fn cmd_set_phase(config: &Config, target_phase: &str) -> i32 {
    ensure_dirs(config);
    let Some(_guard) = LockGuard::acquire(&config.lock, 15) else {
        log_event(config, &format!("phase {}: lock timeout", target_phase));
        return 1;
    };
    let _ = fs::write(&config.phase_file, format!("{}\n", target_phase));
    log_event(config, &format!("phase set {}", target_phase));
    do_sync(config);
    0
}

fn cmd_down(config: &Config) -> i32 {
    let Some(_guard) = LockGuard::acquire(&config.lock, 15) else {
        return 1;
    };
    del_jumps_all(config);
    for chain_name in ["NS_OBS_PRE", "NS_ENF_SKIP"] {
        let _ = run_quiet("iptables", &["-t", "mangle", "-F", chain_name]);
    }
    for chain_name in ["NS_OBS_OUT", "NS_OBS_IN", "NS_OBS_REP", "NS_ENF_OUT", "NS_ENF_IN"] {
        let _ = run_quiet("iptables", &["-F", chain_name]);
    }
    log_event(config, "down: rules removed");
    0
}

fn download_to_file(url: &str, dest: &str) -> bool {
    let _ = fs::remove_file(dest);
    if look_path("curl") {
        return run_quiet("curl", &["-fsSL", "--connect-timeout", "10", "--max-time", "60", "--retry", "2", url, "-o", dest]);
    }
    if look_path("wget") {
        return run_quiet("wget", &["-q", "-T", "20", "-O", dest, url]);
    }
    false
}

fn download_cn_candidate(config: &Config, url: &str, downloaded_file: &str) -> Option<usize> {
    if !download_to_file(url, downloaded_file) {
        log_event(config, &format!("cn: download failed source={}", url));
        return None;
    }
    let entry_count = count_valid_entries(downloaded_file);
    if entry_count < config.cn_min_entries {
        log_event(config, &format!("cn: invalid download source={} entries={}", url, entry_count));
        return None;
    }
    Some(entry_count)
}

fn download_cn6_candidate(config: &Config, url: &str, downloaded_file: &str) -> Option<usize> {
    if !download_to_file(url, downloaded_file) {
        log_event(config, &format!("cn6: download failed source={}", url));
        return None;
    }
    let entry_count = count_valid_ipv6_entries(downloaded_file);
    if entry_count < config.cn6_min_entries {
        log_event(config, &format!("cn6: invalid download source={} entries={}", url, entry_count));
        return None;
    }
    Some(entry_count)
}

fn apply_cn_candidate(config: &Config, source_url: &str, downloaded_file: &str, entry_count: usize) -> bool {
    let temp_target = format!("{}.tmp", config.cn_file);
    if fs::copy(downloaded_file, &temp_target).is_err() || fs::rename(&temp_target, &config.cn_file).is_err() {
        log_event(config, &format!("cn: write failed source={}", source_url));
        return false;
    }
    if load_cn_file(config) {
        let _ = fs::write(format!("{}/cn.updated", config.state_dir), format!("{}\n", now_unix()));
        log_event(config, &format!("cn: ok source={} entries={}", source_url, entry_count));
        true
    } else {
        log_event(config, &format!("cn: apply failed source={}", source_url));
        false
    }
}

fn apply_cn6_candidate(config: &Config, source_url: &str, downloaded_file: &str, entry_count: usize) -> bool {
    let temp_target = format!("{}.tmp", config.cn6_file);
    if fs::copy(downloaded_file, &temp_target).is_err() || fs::rename(&temp_target, &config.cn6_file).is_err() {
        log_event(config, &format!("cn6: write failed source={}", source_url));
        return false;
    }
    let _ = fs::write(format!("{}/cn6.updated", config.state_dir), format!("{}\n", now_unix()));
    log_event(config, &format!("cn6: ok source={} entries={}", source_url, entry_count));
    true
}

enum UpdateOutcome {
    Success,
    AllSourcesFailed,
    NetworkNotOnline,
}

fn perform_cn_update(config: &Config) -> UpdateOutcome {
    let state = netstate::state(-1);
    if state.state != "online" {
        log_event(config, &format!("cn: network not online state={} code={}", state.state, state.code));
        return UpdateOutcome::NetworkNotOnline;
    }
    let want_v6 = has_public_ipv6(config);
    let v6_scope_label = if config.v6_if.is_empty() { "local interfaces" } else { config.v6_if.as_str() };
    if want_v6 {
        log_event(config, &format!("cn: public IPv6 detected on {}, will fetch IPv6 list", v6_scope_label));
    } else {
        log_event(config, &format!("cn6: no public IPv6 on {}, skipped", v6_scope_label));
    }
    let download_file = format!("/tmp/netscope.cn.new.{}", std::process::id());
    let mut v4_done = false;
    let mut v4_candidates: Vec<&str> = vec![config.cn_url.as_str()];
    v4_candidates.extend(config.cn_backup_urls.iter().map(|value| value.as_str()));
    for candidate_url in &v4_candidates {
        if let Some(entry_count) = download_cn_candidate(config, candidate_url, &download_file)
            && apply_cn_candidate(config, candidate_url, &download_file, entry_count)
        {
            v4_done = true;
            break;
        }
    }
    if !v4_done {
        let cooldown_seconds = random_between(config.cn_cooldown_min, config.cn_cooldown_max)
            .unwrap_or((config.cn_cooldown_min + config.cn_cooldown_max) / 2);
        log_event(config, &format!("cn: all sources failed, cooldown={}s then retry primary", cooldown_seconds));
        thread::sleep(Duration::from_secs(cooldown_seconds.max(0) as u64));
        let retry_state = netstate::state(-1);
        if retry_state.state != "online" {
            log_event(config, &format!("cn: network not online after cooldown state={} code={}", retry_state.state, retry_state.code));
            let _ = fs::remove_file(&download_file);
            return UpdateOutcome::NetworkNotOnline;
        }
        if let Some(entry_count) = download_cn_candidate(config, &config.cn_url, &download_file)
            && apply_cn_candidate(config, &config.cn_url, &download_file, entry_count)
        {
            v4_done = true;
        }
    }
    let _ = fs::remove_file(&download_file);
    if !v4_done {
        log_event(config, "cn: all sources unreachable, skipped today");
        return UpdateOutcome::AllSourcesFailed;
    }
    if want_v6 {
        let mut v6_done = false;
        let mut v6_candidates: Vec<&str> = vec![config.cn6_url.as_str()];
        v6_candidates.extend(config.cn6_backup_urls.iter().map(|value| value.as_str()));
        for candidate_url in &v6_candidates {
            if let Some(entry_count) = download_cn6_candidate(config, candidate_url, &download_file)
                && apply_cn6_candidate(config, candidate_url, &download_file, entry_count)
            {
                v6_done = true;
                break;
            }
        }
        let _ = fs::remove_file(&download_file);
        if !v6_done {
            log_event(config, "cn6: all sources failed, old file kept");
        }
    }
    UpdateOutcome::Success
}

fn clear_cn_fail_days(config: &Config) {
    let _ = fs::remove_file(&config.cn_fail_file);
}

fn record_cn_fail_day(config: &Config) -> i64 {
    let now = now_unix();
    let mut fail_count: i64 = 1;
    if let Ok(content) = fs::read_to_string(&config.cn_fail_file) {
        let fields: Vec<&str> = content.split_whitespace().collect();
        if fields.len() >= 2 {
            let last_epoch = fields[0].parse::<i64>().unwrap_or(0);
            let last_count = fields[1].parse::<i64>().unwrap_or(0);
            let age = now - last_epoch;
            if (43200..=129600).contains(&age) {
                fail_count = last_count + 1;
            }
        }
    }
    let _ = fs::write(&config.cn_fail_file, format!("{} {}\n", now, fail_count));
    log_event(config, &format!("daily: all sources unreachable consecutive_days={}", fail_count));
    fail_count
}

fn cmd_update_cn(config: &Config) -> i32 {
    ensure_dirs(config);
    let Some(_guard) = LockGuard::acquire(&config.lock, 15) else {
        log_event(config, "update-cn: lock timeout");
        return 1;
    };
    match perform_cn_update(config) {
        UpdateOutcome::Success => { clear_cn_fail_days(config); 0 }
        UpdateOutcome::AllSourcesFailed => 1,
        UpdateOutcome::NetworkNotOnline => 2,
    }
}

fn cmd_daily(config: &Config) -> i32 {
    ensure_dirs(config);
    let jitter_seconds = random_between(0, config.daily_jitter_max).unwrap_or(config.daily_jitter_max / 2);
    if jitter_seconds > 0 {
        log_event(config, &format!("daily: jitter={}s", jitter_seconds));
        thread::sleep(Duration::from_secs(jitter_seconds as u64));
    }
    let deadline_seconds = config.cn_deadline_hour * 3600 + config.cn_deadline_minute * 60;
    loop {
        let state = netstate::state(-1);
        if state.state == "online" {
            break;
        }
        let now_seconds = seconds_since_midnight();
        if now_seconds >= deadline_seconds {
            log_event(config, &format!("daily: skipped, network state={} code={} not online by deadline", state.state, state.code));
            return 0;
        }
        let remaining_seconds = deadline_seconds - now_seconds;
        let sleep_seconds = remaining_seconds.clamp(1, 1800);
        log_event(config, &format!("daily: waiting for network state={} code={} sleep={}s", state.state, state.code, sleep_seconds));
        thread::sleep(Duration::from_secs(sleep_seconds as u64));
    }
    let Some(_guard) = LockGuard::acquire(&config.lock, 15) else {
        log_event(config, "daily: lock timeout");
        return 1;
    };
    match perform_cn_update(config) {
        UpdateOutcome::Success => {
            clear_cn_fail_days(config);
            log_event(config, "daily: update ok");
            0
        }
        UpdateOutcome::AllSourcesFailed => {
            record_cn_fail_day(config);
            1
        }
        UpdateOutcome::NetworkNotOnline => {
            log_event(config, "daily: skipped, network went offline before update");
            0
        }
    }
}

fn csv_header() -> String {
    let mut header = String::from("ts,phase,uptime_ms,load1,memfree_kb,memavail_kb,conntrack,conntrack_max,cpu_busy_pct,softirq_pct,tick_ms,lan_rx_bytes,lan_tx_bytes,wan_rx_bytes,wan_tx_bytes,mem_cn,mem_local,mem_big3,mem_edge,mem_wl,mem_dev_out,mem_dev_in,mem_ns_total,cnt_cn,cnt_edge,cnt_big3,cnt_wl,cnt_dev_out,cnt_dev_in,cnt_local");
    for channel in CHANNELS {
        for bucket in BUCKETS {
            header.push_str(&format!(",{}_{}_p,{}_{}_b", channel, bucket, channel, bucket));
        }
    }
    header
}

fn read_uptime_ms() -> i64 {
    fs::read_to_string("/proc/uptime").ok()
        .and_then(|content| content.split_whitespace().next().and_then(|value| value.parse::<f64>().ok()))
        .map(|seconds| (seconds * 1000.0).round() as i64)
        .unwrap_or(0)
}

fn read_proc_stat_ticks() -> (i64, i64, i64) {
    let content = fs::read_to_string("/proc/stat").unwrap_or_default();
    let first_line = content.lines().next().unwrap_or("");
    let fields: Vec<i64> = first_line.split_whitespace().skip(1).take(8)
        .map(|value| value.parse::<i64>().unwrap_or(0)).collect();
    let get_field = |index: usize| fields.get(index).copied().unwrap_or(0);
    let total_ticks = fields.iter().sum::<i64>();
    let idle_all = get_field(3) + get_field(4);
    let softirq_ticks = get_field(6);
    (total_ticks, idle_all, softirq_ticks)
}

fn read_meminfo_value(key: &str) -> String {
    let content = fs::read_to_string("/proc/meminfo").unwrap_or_default();
    for line in content.lines() {
        if let Some(rest) = line.strip_prefix(key) {
            return rest.split_whitespace().next().unwrap_or("0").to_string();
        }
    }
    "0".to_string()
}

fn iface_bytes(interface: &str) -> (String, String) {
    let content = fs::read_to_string("/proc/net/dev").unwrap_or_default();
    for line in content.lines() {
        if let Some((left, right)) = line.split_once(':')
            && left.trim() == interface
        {
            let fields: Vec<&str> = right.split_whitespace().collect();
            if fields.len() >= 9 {
                return (fields[0].to_string(), fields[8].to_string());
            }
        }
    }
    ("0".to_string(), "0".to_string())
}

fn observe_counter_row() -> String {
    let (output, _) = run_stdout("iptables-save", &["-c"]);
    let mut counters: BTreeMap<String, (u64, u64)> = BTreeMap::new();
    for line in output.lines() {
        if !line.starts_with('[') {
            continue;
        }
        let Some(close_index) = line.find(']') else { continue };
        let inside = &line[1..close_index];
        let mut counter_parts = inside.split(':');
        let packet_count = counter_parts.next().unwrap_or("0").parse::<u64>().unwrap_or(0);
        let byte_count = counter_parts.next().unwrap_or("0").parse::<u64>().unwrap_or(0);
        let fields: Vec<&str> = line[close_index + 1..].split_whitespace().collect();
        for field_index in 0..fields.len() {
            if fields[field_index] == "--comment" && field_index + 1 < fields.len() {
                let comment = fields[field_index + 1];
                if comment.starts_with("ns_pre_") || comment.starts_with("ns_out_") || comment.starts_with("ns_in_") || comment.starts_with("ns_rep_") {
                    counters.insert(comment.to_string(), (packet_count, byte_count));
                }
                break;
            }
        }
    }
    let mut row_out = String::new();
    for channel in CHANNELS {
        for bucket in BUCKETS {
            let key = format!("ns_{}_{}", channel, bucket);
            let (packet_count, byte_count) = counters.get(&key).copied().unwrap_or((0, 0));
            row_out.push_str(&format!(",{},{}", packet_count, byte_count));
        }
    }
    row_out
}

fn collect_dev_rows(config: &Config, timestamp: &str) {
    let lease_hosts = lease_host_map();
    let mut rows = String::new();
    for direction in ["out", "in"] {
        let set_name = if direction == "out" { "NS_DEV_OUT" } else { "NS_DEV_IN" };
        let (output, _) = run_stdout("ipset", &["list", set_name]);
        let mut in_members = false;
        for line in output.lines() {
            if line.starts_with("Members:") {
                in_members = true;
                continue;
            }
            if !in_members {
                continue;
            }
            let fields: Vec<&str> = line.split_whitespace().collect();
            if fields.len() < 3 || !is_ipv4(fields[0]) {
                continue;
            }
            let hostname = lease_hosts.get(fields[0]).map(|value| value.as_str()).unwrap_or("-");
            let (packets, bytes) = if fields[1] == "packets" && fields.len() >= 5 && fields[3] == "bytes" {
                (fields[2], fields[4])
            } else {
                (fields[fields.len() - 2], fields[fields.len() - 1])
            };
            rows.push_str(&format!("{},{},{},{},{},{}\n", timestamp, direction, fields[0], hostname, packets, bytes));
        }
    }
    if !rows.is_empty() {
        append_text(&config.dev_csv, &rows);
    }
}

fn cmd_tick(config: &Config) -> i32 {
    ensure_dirs(config);
    let Some(_guard) = LockGuard::acquire(&config.lock, 0) else {
        return 0;
    };
    let tick_start_ms = read_uptime_ms();
    let timestamp = now_unix().to_string();
    let current_phase = get_phase(config);

    if !ipset_exists("NS_WL") {
        ensure_sets();
    }
    sync_edge(config);
    sync_wl(config);
    sync_dev(config);

    let (total_ticks, idle_all, softirq_ticks) = read_proc_stat_ticks();
    let previous_cpu_path = format!("{}/cpu.prev", config.state_dir);
    let previous_cpu = fs::read_to_string(&previous_cpu_path).unwrap_or_default();
    let (cpu_busy, soft_pct) = if previous_cpu.trim().is_empty() {
        ("0.00".to_string(), "0.00".to_string())
    } else {
        let previous_values: Vec<i64> = previous_cpu.split_whitespace()
            .map(|value| value.parse::<i64>().unwrap_or(0)).collect();
        let prev_total = previous_values.first().copied().unwrap_or(0);
        let prev_idle = previous_values.get(1).copied().unwrap_or(0);
        let prev_soft = previous_values.get(2).copied().unwrap_or(0);
        let delta = total_ticks - prev_total;
        if delta <= 0 {
            ("0.00".to_string(), "0.00".to_string())
        } else {
            let delta_float = delta as f64;
            let busy = (100.0 * (delta - (idle_all - prev_idle)) as f64 / delta_float).clamp(0.0, 100.0);
            let soft = (100.0 * (softirq_ticks - prev_soft) as f64 / delta_float).max(0.0);
            (format!("{:.2}", busy), format!("{:.2}", soft))
        }
    };
    let _ = fs::write(&previous_cpu_path, format!("{} {} {}\n", total_ticks, idle_all, softirq_ticks));

    let load1 = fs::read_to_string("/proc/loadavg").ok()
        .and_then(|content| content.split_whitespace().next().map(|value| value.to_string()))
        .filter(|value| !value.is_empty())
        .unwrap_or_else(|| "0".to_string());
    let memfree = read_meminfo_value("MemFree:");
    let memavail = read_meminfo_value("MemAvailable:");
    let conntrack_count = fs::read_to_string("/proc/sys/net/netfilter/nf_conntrack_count").ok().map(|value| value.trim().to_string())
        .filter(|value| !value.is_empty()).unwrap_or_else(|| "0".to_string());
    let conntrack_max = fs::read_to_string("/proc/sys/net/netfilter/nf_conntrack_max").ok().map(|value| value.trim().to_string())
        .filter(|value| !value.is_empty()).unwrap_or_else(|| "0".to_string());
    let (lan_rx, lan_tx) = iface_bytes(&config.lan_if);
    let (wan_rx, wan_tx) = iface_bytes(&config.wan_if);

    let mem_cn = set_mem("NS_CN");
    let mem_local = set_mem("NS_LOCAL");
    let mem_big3 = set_mem("NS_BIG3");
    let mem_edge = set_mem("NS_EDGE");
    let mem_wl = set_mem("NS_WL");
    let mem_dev_out = set_mem("NS_DEV_OUT");
    let mem_dev_in = set_mem("NS_DEV_IN");
    let mem_total = mem_cn + mem_local + mem_big3 + mem_edge + mem_wl + mem_dev_out + mem_dev_in;
    let cnt_cn = set_entries("NS_CN");
    let cnt_edge = set_entries("NS_EDGE");
    let cnt_big3 = set_entries("NS_BIG3");
    let cnt_wl = set_entries("NS_WL");
    let cnt_dev_out = set_entries("NS_DEV_OUT");
    let cnt_dev_in = set_entries("NS_DEV_IN");
    let cnt_local = set_entries("NS_LOCAL");
    let counter_row = observe_counter_row();

    let uptime_ms = read_uptime_ms();
    let tick_end_ms = read_uptime_ms();
    let tick_ms = (tick_end_ms - tick_start_ms).max(0);

    if let Ok(metadata) = fs::metadata(&config.csv)
        && metadata.len() > config.csv_max_bytes
    {
        let _ = fs::rename(&config.csv, format!("{}.1", config.csv));
    }
    if fs::metadata(&config.csv).map(|metadata| metadata.len() == 0).unwrap_or(true) {
        let _ = fs::write(&config.csv, format!("{}\n", csv_header()));
    }
    let csv_row = format!(
        "{},{},{},{},{},{},{},{},{},{},{},{},{},{},{},{},{},{},{},{},{},{},{},{},{},{},{},{},{},{}{}",
        timestamp, current_phase, uptime_ms, load1, memfree, memavail, conntrack_count, conntrack_max,
        cpu_busy, soft_pct, tick_ms, lan_rx, lan_tx, wan_rx, wan_tx,
        mem_cn, mem_local, mem_big3, mem_edge, mem_wl, mem_dev_out, mem_dev_in, mem_total,
        cnt_cn, cnt_edge, cnt_big3, cnt_wl, cnt_dev_out, cnt_dev_in, cnt_local, counter_row
    );
    append_text(&config.csv, &format!("{}\n", csv_row));

    if let Ok(metadata) = fs::metadata(&config.dev_csv)
        && metadata.len() > config.csv_max_bytes
    {
        let _ = fs::rename(&config.dev_csv, format!("{}.1", config.dev_csv));
    }
    if fs::metadata(&config.dev_csv).map(|metadata| metadata.len() == 0).unwrap_or(true) {
        let _ = fs::write(&config.dev_csv, "ts,dir,ip,hostname,packets,bytes\n");
    }
    collect_dev_rows(config, &timestamp);
    0
}

fn cmd_status(config: &Config) -> i32 {
    println!("phase={}", get_phase(config));
    println!("--- ipsets ---");
    for set_name in SET_NAMES {
        if ipset_exists(set_name) {
            println!("{} entries={} mem={}", set_name, set_entries(set_name), set_mem(set_name));
        } else {
            println!("{} missing", set_name);
        }
    }
    println!("--- mangle PREROUTING ---");
    let (mangle_output, _) = run_stdout("iptables", &["-t", "mangle", "-S", "PREROUTING"]);
    print!("{}", mangle_output);
    println!("--- filter FORWARD (NS) ---");
    let (forward_output, _) = run_stdout("iptables", &["-S", "FORWARD"]);
    for line in forward_output.lines().filter(|line| line.contains("NS_")) {
        println!("{}", line);
    }
    println!("--- filter OUTPUT (NS) ---");
    let (output_output, _) = run_stdout("iptables", &["-S", "OUTPUT"]);
    for line in output_output.lines().filter(|line| line.contains("NS_")) {
        println!("{}", line);
    }
    0
}

fn usage_text() -> &'static str {
    "usage: netscope {sync|tick|observe|enforce|off|down|daily|update-cn|status}"
}

pub(crate) fn main_entry(args: &[String]) -> i32 {
    if args.iter().any(|arg| arg == "-h" || arg == "--help") {
        println!("{}", usage_text());
        return 0;
    }
    let Some(command) = args.first().map(|value| value.as_str()) else {
        eprintln!("{}", usage_text());
        return 64;
    };
    let config = load_config();
    match command {
        "sync" => cmd_sync(&config),
        "tick" => cmd_tick(&config),
        "observe" => cmd_set_phase(&config, "observe"),
        "enforce" => cmd_set_phase(&config, "enforce"),
        "off" => cmd_set_phase(&config, "off"),
        "down" => cmd_down(&config),
        "daily" => cmd_daily(&config),
        "update-cn" => cmd_update_cn(&config),
        "status" => cmd_status(&config),
        other => {
            eprintln!("netscope: unknown command: {}", other);
            eprintln!("{}", usage_text());
            64
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_quoted_and_unquoted_env_values() {
        let parsed = parse_env_file("# comment\nNS_LIMIT_RATE=\"10kb/s\"\nNS_LIMIT_MODE='global'  # inline\nNS_WL_IPS=192.0.2.10 192.0.2.11\n");
        assert_eq!(parsed.get("NS_LIMIT_RATE").map(|value| value.as_str()), Some("10kb/s"));
        assert_eq!(parsed.get("NS_LIMIT_MODE").map(|value| value.as_str()), Some("global"));
        assert_eq!(parsed.get("NS_WL_IPS").map(|value| value.as_str()), Some("192.0.2.10 192.0.2.11"));
    }

    #[test]
    fn validates_ipv4_and_cidr_entries() {
        assert!(is_ipv4("192.0.2.10"));
        assert!(!is_ipv4("192.0.2.300"));
        assert!(is_ipv4_or_cidr("10.0.0.0/8"));
        assert!(!is_ipv4_or_cidr("10.0.0.0/33"));
        assert!(!is_ipv4_or_cidr("example.com"));
        let entries = valid_entries_from_text("1.1.1.0/24\n1.1.1.0/24\nbogus\n2.2.2.2\n");
        assert_eq!(entries, vec!["1.1.1.0/24".to_string(), "2.2.2.2".to_string()]);
    }

    #[test]
    fn csv_header_column_count_matches_writer() {
        assert_eq!(csv_header().split(',').count(), 30 + CHANNELS.len() * BUCKETS.len() * 2);
    }

    #[test]
    fn fnv_hash_is_stable() {
        let first = vec!["1.1.1.1".to_string(), "2.2.2.2".to_string()];
        let second = vec!["1.1.1.1".to_string(), "2.2.2.2".to_string()];
        assert_eq!(fnv_hash(&first), fnv_hash(&second));
        assert_ne!(fnv_hash(&first), fnv_hash(&["1.1.1.1".to_string()]));
    }

    #[test]
    fn validates_ipv6_and_cidr_entries() {
        assert!(is_ipv6_or_cidr("2001:250::/30"));
        assert!(is_ipv6_or_cidr("240e::/20"));
        assert!(!is_ipv6_or_cidr("240e::/129"));
        assert!(!is_ipv6_or_cidr("1.2.3.0/24"));
        let entries = valid_ipv6_entries_from_text("2001:250::/30\n2001:250::/30\nbad\n240e::/20\n");
        assert_eq!(entries, vec!["2001:250::/30".to_string(), "240e::/20".to_string()]);
    }

    #[test]
    fn detects_only_public_ipv6_on_configured_interface() {
        let sample = "\
fe800000000000000000000000000001 02 40 20 80 eth0
fdbdfdbdfdbdfdbdffffffff00008a48 02 80 00 82 eth0
00000000000000000000000000000001 01 80 10 80 lo
240e01230102030405060708090a0b0c 05 40 00 80 br-campus
";
        assert!(public_ipv6_present(sample, "br-campus"));
        assert!(public_ipv6_present(sample, ""));
        assert!(!public_ipv6_present(sample, "eth0"));
        assert!(!public_ipv6_present(sample, "lo"));
        assert!(!public_ipv6_present("", ""));
        let ula_only = "fdbdfdbdfdbdfdbdffffffff00008a48 02 80 00 82 br-lan\nfe800000000000000000000000000001 02 40 20 80 br-campus\n";
        assert!(!public_ipv6_present(ula_only, ""));
    }
}
