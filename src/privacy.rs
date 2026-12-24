use std::env;
use std::fs;
use std::path::{Path, PathBuf};

#[derive(Clone)]
pub struct Hit { pub file: String, pub line: usize, pub label: String, pub value: String, pub source: String }

const SKIP_DIRS: [&str; 4] = [".git", "tools", "node_modules", "target"];
const SKIP_EXT: [&str; 10] = [".png", ".jpg", ".jpeg", ".webp", ".gif", ".zip", ".pcap", ".ipk", ".apk", ".pdf"];

fn load_allowlist(root: &Path) -> Vec<String> {
    let mut set: Vec<String> = ["192.168.1.0", "192.168.1.1", "192.168.137.1", "192.168.137.2"]
        .iter().map(|s| s.to_string()).collect();
    if let Ok(data) = fs::read_to_string(root.join("tools").join("privacy-allowlist.txt")) {
        for line in data.lines() {
            let line = line.split('#').next().unwrap_or("").trim();
            if !line.is_empty() { set.push(line.to_lowercase()); }
        }
    }
    set
}
fn allowed(label: &str, value: &str, allow: &[String]) -> bool {
    let v = value.trim();
    if allow.iter().any(|a| a == &v.to_lowercase()) { return true; }
    let lv = v.to_lowercase();
    if lv.chars().all(|c| c == 'x' || c == '*') { return true; }
    if lv.starts_with('<') && lv.ends_with('>') { return true; }
    if lv.starts_with('$') || (lv.starts_with('{') && lv.ends_with('}')) { return true; }
    if matches!(lv.as_str(), "none" | "null" | "true" | "false" | "..." | "changeme" | "todo") { return true; }
    if lv.starts_with("your") { return true; }
    if label == "密钥赋值" {
        if v.len() < 3 || !v.bytes().any(|b| b.is_ascii_alphanumeric()) { return true; }
        if v.starts_with('%') && v.len() >= 2 && v.bytes().last().map(|b| b.is_ascii_alphabetic()).unwrap_or(false) { return true; }
        if v.contains("***") { return true; }
    }
    if label == "内网 IP" {
        if v.contains(".x.") || v.contains(".y.") || v.ends_with(".0.0") { return true; }
        for p in ["10.0.0.", "10.1.1.", "192.0.2.", "198.51.100."] { if v.starts_with(p) { return true; } }
    }
    label == "MAC 地址" && (lv.starts_with("aa:bb:cc") || lv.starts_with("00:00:00") || lv.starts_with("ff:ff:ff"))
}
fn is_word_col(b: u8) -> bool { b == b':' || b == b'_' || b.is_ascii_alphanumeric() }

fn replace_long_hashes(text: &str) -> String {
    // 把 \b[0-9a-fA-F]{32,}\b 换成 <hash>（仅用于扫描，保留原文件内容）
    let bytes = text.as_bytes();
    let mut out = String::with_capacity(text.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i].is_ascii_hexdigit() {
            let start = i;
            while i < bytes.len() && bytes[i].is_ascii_hexdigit() { i += 1; }
            let prev_ok = start == 0 || (!bytes[start-1].is_ascii_alphanumeric() && bytes[start-1] != b'_');
            let next_ok = i == bytes.len() || (!bytes[i].is_ascii_alphanumeric() && bytes[i] != b'_');
            if i - start >= 32 && prev_ok && next_ok { out.push_str("<hash>"); continue; }
            out.push_str(&text[start..i]); continue;
        }
        let ch = text[i..].chars().next().unwrap();
        out.push(ch);
        i += ch.len_utf8();
    }
    out
}

fn boundary_ok(bytes: &[u8], start: usize, end: usize, left_no_digit: bool, right_no_digit: bool, word_col: bool) -> bool {
    if left_no_digit && start > 0 && bytes[start-1].is_ascii_digit() { return false; }
    if right_no_digit && end < bytes.len() && bytes[end].is_ascii_digit() { return false; }
    if word_col && start > 0 && is_word_col(bytes[start-1]) { return false; }
    if word_col && end < bytes.len() && is_word_col(bytes[end]) { return false; }
    true
}

fn matching_prefixes(v: &str) -> Vec<(usize, usize)> {
    // 返回 (start,end) 候选命中区间
    let mut res = Vec::new();
    let b = v.as_bytes();
    let n = b.len();
    // 手机号 / 身份证
    let mut i = 0;
    while i < n {
        if b[i].is_ascii_digit() || (b[i] == b'X' || b[i] == b'x') {
            let st = i;
            while i < n && (b[i].is_ascii_digit() || b[i] == b'X' || b[i] == b'x') { i += 1; }
            let s = &v[st..i];
            let is_id_card = s.len() == 18
                && s[..17].bytes().all(|c| c.is_ascii_digit())
                && (s.as_bytes()[17].is_ascii_digit() || s.as_bytes()[17] == b'X' || s.as_bytes()[17] == b'x');
            let is_phone = s.len() == 11
                && (b'3'..=b'9').contains(&s.as_bytes()[1])
                && s.bytes().all(|c| c.is_ascii_digit());
            if is_id_card || is_phone {
                res.push((st, i));
            }
            continue;
        }
        i += 1;
    }
    // 内网 IPv4
    let mut i = 0;
    while i < n {
        if b[i].is_ascii_digit() {
            let st = i;
            while i < n && (b[i].is_ascii_digit() || b[i] == b'.') { i += 1; }
            let s = &v[st..i];
            let parts: Vec<&str> = s.split('.').collect();
            let valid = parts.len() == 4 && parts.iter().all(|p| !p.is_empty() && p.len() <= 3 && p.parse::<u16>().map(|x| x <= 255).unwrap_or(false));
            if valid {
                let a = parts[0].parse::<u16>().unwrap_or(0);
                let c = parts[1].parse::<u16>().unwrap_or(0);
                if a == 10 || (a == 192 && c == 168) || (a == 172 && (16..=31).contains(&c)) { res.push((st, i)); }
            }
            continue;
        }
        i += 1;
    }
    // MAC
    let mut i = 0;
    while i + 17 <= n {
        if !v.is_char_boundary(i) || !v.is_char_boundary(i + 17) { i += 1; continue; }
        let s = &v[i..i+17];
        let ok = s.bytes().enumerate().all(|(k, c)| if k % 3 == 2 { c == b':' } else { c.is_ascii_hexdigit() });
        if ok { res.push((i, i + 17)); i += 17; } else { i += 1; }
    }
    // 邮箱
    let mut i = 0;
    while i < n {
        if b[i].is_ascii_alphanumeric() || matches!(b[i], b'.' | b'_' | b'+' | b'-') || b[i] == b'@' {
            let st = i;
            while i < n && (b[i].is_ascii_alphanumeric() || matches!(b[i], b'.' | b'_' | b'+' | b'-' | b'@')) { i += 1; }
            let s = &v[st..i];
            if let Some(at) = s.find('@') {
                let domain = &s[at+1..];
                if at > 0 && domain.contains('.') && domain.split('.').next_back().map(|t| t.len() >= 2 && t.bytes().all(|c| c.is_ascii_alphabetic())).unwrap_or(false) {
                    res.push((st, i));
                }
            }
            continue;
        }
        i += 1;
    }
    // 本地用户目录（含 Windows 盘符下的用户目录）
    for pat in ["/home/", "/Users/"] {
        let mut pos = 0;
        while let Some(found) = v[pos..].find(pat) {
            let st = pos + found;
            let mut j = st + pat.len();
            while j < n && (b[j].is_ascii_alphanumeric() || matches!(b[j], b'.' | b'_' | b'-')) { j += 1; }
            if j > st + pat.len() { res.push((st, j)); }
            pos = j.max(st + 1);
        }
    }
    let win_pat = ":\\Users\\";
    let mut pos = 0;
    while let Some(found) = v[pos..].find(win_pat) {
        let colon = pos + found;
        let st = if colon > 0 && b[colon - 1].is_ascii_alphabetic() { colon - 1 } else { colon };
        let mut j = colon + win_pat.len();
        while j < n && (b[j].is_ascii_alphanumeric() || matches!(b[j], b'.' | b'_' | b'-')) { j += 1; }
        if j > colon + win_pat.len() { res.push((st, j)); }
        pos = j.max(colon + 1);
    }
    // 访问令牌与私钥头（逐次查找，不只为每个模式报告第一处）
    for pat in ["ghp_", "gho_", "ghu_", "ghs_", "ghr_", "github_pat_", "sk-", "AKIA", "-----BEGIN "] {
        let mut pos = 0;
        while let Some(found) = v[pos..].find(pat) {
            let st = pos + found;
            if pat == "-----BEGIN " {
                // 私钥头必须在同一行内闭合，避免把后文另一个串误拼成私钥。
                let line_end = v[st..].find('\n').map(|x| st + x).unwrap_or(n);
                let tail = "PRIVATE KEY-----";
                if let Some(rel) = v[st..line_end].find(tail) {
                    res.push((st, st + rel + tail.len()));
                }
                pos = line_end.max(st + 1);
                continue;
            }
            let need = if pat == "AKIA" { 16 } else { 20 };
            let mut j = st + pat.len();
            let startv = j;
            while j < n && (b[j].is_ascii_alphanumeric() || b[j] == b'_') { j += 1; }
            let left_ok = st == 0 || (!b[st - 1].is_ascii_alphanumeric() && b[st - 1] != b'_');
            let right_ok = j == n || (!b[j].is_ascii_alphanumeric() && b[j] != b'_');
            if left_ok && right_ok && j - startv >= need { res.push((st, j)); }
            pos = j.max(st + 1);
        }
    }
    res
}
fn secret_matches(v: &str) -> Vec<(usize, usize)> {
    // 返回捕获组 value 的区间（忽略大小写匹配 keyword\s*[=:]\s*value）
    let mut out = Vec::new();
    let lower = v.to_ascii_lowercase();
    let b = v.as_bytes();
    for kw in ["password", "passwd", "psk", "secret", "token", "api_key", "api-key"] {
        let mut from = 0;
        while let Some(pos) = lower[from..].find(kw) {
            let st = from + pos;
            let ed = st + kw.len();
            let left_word = st > 0 && (b[st-1].is_ascii_alphanumeric() || b[st-1] == b'_');
            let right_word = ed < b.len() && (b[ed].is_ascii_alphanumeric() || b[ed] == b'_');
            if left_word || right_word { from = ed; continue; }
            let mut j = ed;
            while j < b.len() && (b[j] == b' ' || b[j] == b'\t') { j += 1; }
            if j >= b.len() || (b[j] != b'=' && b[j] != b':') { from = ed; continue; }
            j += 1;
            while j < b.len() && (b[j] == b' ' || b[j] == b'\t') { j += 1; }
            // 允许值被引号包住，但不把引号算进值里。
            if j < b.len() && (b[j] == b'"' || b[j] == b'\'') { j += 1; }
            let vs = j;
            while j < b.len() && !b[j].is_ascii_whitespace() && !matches!(b[j], b'`' | b'\'' | b'"' | b'<' | b'>' | b'*' | b'&' | b';') { j += 1; }
            if j > vs {
                let val = &v[vs..j];
                // Rust 类型标注 / 函数调用不是凭据字面量：String, / uci_get(NAME, 等。
                let code_like = val.contains('(')
                    || (val.ends_with(',') && val.chars().next().map(|c| c.is_ascii_uppercase()).unwrap_or(false));
                if !code_like { out.push((vs, j)); }
            }
            from = j.max(ed);
        }
    }
    out
}

pub fn audit(root: &str) -> Vec<Hit> {
    let rootp = Path::new(root);
    let allow = load_allowlist(rootp);
    let mut hits = Vec::new();
    let mut stack: Vec<PathBuf> = vec![rootp.to_path_buf()];
    while let Some(dir) = stack.pop() {
        let Ok(rd) = fs::read_dir(&dir) else { continue; };
        for e in rd.flatten() {
            let path = e.path();
            let name = e.file_name().to_string_lossy().into_owned();
            if path.is_dir() {
                if path != rootp && SKIP_DIRS.contains(&name.as_str()) { continue; }
                stack.push(path); continue;
            }
            if name == ".privacy-terms" { continue; }
            let ext = Path::new(&name).extension().map(|x| format!(".{}", x.to_string_lossy().to_lowercase())).unwrap_or_default();
            if SKIP_EXT.contains(&ext.as_str()) { continue; }
            let Ok(data) = fs::read(&path) else { continue; };
            let text = String::from_utf8_lossy(&data).into_owned();
            let scan = replace_long_hashes(&text);
            let bytes = scan.as_bytes();
            let mut candidates: Vec<(String, usize, usize)> = Vec::new();
            for (st, ed) in secret_matches(&scan) { candidates.push(("密钥赋值".into(), st, ed)); }
            for (st, ed) in matching_prefixes(&scan) {
                let val = &scan[st..ed];
                let label = if val.len() == 11 && val.bytes().all(|c| c.is_ascii_digit()) { "手机号" }
                    else if val.len() == 18 && val[..17].bytes().all(|c| c.is_ascii_digit()) { "身份证号" }
                    else if val.contains(':') && val.len() == 17 { "MAC 地址" }
                    else if val.contains('@') { "邮箱" }
                    else if val.starts_with('/') || (val.len() > 2 && val.as_bytes()[1] == b':' && val.contains("\\Users\\")) { "本地用户目录" }
                    else if val.starts_with("-----BEGIN") { "私钥" }
                    else if val.starts_with("gh") || val.starts_with("sk-") || val.starts_with("AKIA") || val.starts_with("github") { "访问令牌" }
                    else { "内网 IP" };
                let (lnod, rnod, wc) = if label == "手机号" || label == "身份证号" { (true, true, false) } else if label == "MAC 地址" { (false, false, true) } else { (false, false, false) };
                if boundary_ok(bytes, st, ed, lnod, rnod, wc) { candidates.push((label.into(), st, ed)); } else { candidates.push((String::new(), st, ed)); }
            }
            for (label, st, ed) in candidates {
                if label.is_empty() { continue; }
                let value = scan[st..ed].to_string();
                if allowed(&label, &value, &allow) { continue; }
                let line_no = scan[..st].matches('\n').count() + 1;
                let src_line = text.lines().nth(line_no - 1).unwrap_or("").trim();
                let src_line: String = src_line.chars().take(110).collect();
                let rel = path.strip_prefix(rootp).map(|p| p.to_string_lossy().replace('\\', "/")).unwrap_or_else(|_| path.to_string_lossy().into_owned());
                hits.push(Hit { file: rel, line: line_no, label, value, source: src_line });
            }
        }
    }
    hits.sort_by(|a, b| (a.file.as_str(), a.line, a.label.as_str(), a.value.as_str(), a.source.as_str())
        .cmp(&(b.file.as_str(), b.line, b.label.as_str(), b.value.as_str(), b.source.as_str())));
    hits
}

pub fn run_audit(args: &[String]) -> i32 {
    let mut quiet = false; let mut pos = Vec::new();
    for a in args {
        if a == "--quiet" { quiet = true; } else if !a.starts_with("--") { pos.push(a.clone()); }
    }
    let root = if !pos.is_empty() { pos[0].clone() } else { env::current_dir().map(|p| p.to_string_lossy().into_owned()).unwrap_or_else(|_| ".".into()) };
    let hits = audit(&root);
    if hits.is_empty() { println!("CLEAN — no personal data found"); return 0; }
    if quiet {
        let mut files: Vec<&str> = hits.iter().map(|h| h.file.as_str()).collect();
        files.sort(); files.dedup();
        println!("FOUND {} hit(s) in {} file(s)（--quiet：不回显匹配值）", hits.len(), files.len());
        for h in &hits { println!("  {}:{} [{}]", h.file, h.line, h.label); }
        return 1;
    }
    println!("FOUND {} hit(s):\n", hits.len());
    let mut last = "";
    for h in &hits {
        if h.file != last { println!("--- {}", h.file); last = &h.file; }
        println!("  L{:<4} [{}] {}", h.line, h.label, h.value);
        println!("        {}", h.source);
    }
    1
}

fn git_output(root: &str, args: &[&str]) -> Result<String, String> {
    match std::process::Command::new("git").current_dir(root).args(args).output() {
        Ok(o) if o.status.success() => Ok(String::from_utf8_lossy(&o.stdout).into_owned()),
        Ok(o) => {
            let err = String::from_utf8_lossy(&o.stderr).trim().to_string();
            Err(format!("git {} 失败{}", args.join(" "), if err.is_empty() { String::new() } else { format!(": {}", err) }))
        }
        Err(e) => Err(format!("无法执行 git: {}", e)),
    }
}
pub fn run_check(root: &str, args: &[String]) -> i32 {
    let staged_only = !args.is_empty() && args[0] == "--staged";
    let root = if !root.is_empty() { root.to_string() } else if let Ok(v) = env::var("PRIVACY_ROOT") { v } else { env::current_dir().map(|p| p.to_string_lossy().into_owned()).unwrap_or_else(|_| ".".into()) };
    let terms_path = format!("{}/.privacy-terms", root);
    let data = match fs::read_to_string(&terms_path) { Ok(s) => s, Err(_) => { println!("SKIP: 没有 {}（本地黑名单），只依赖 privacy-audit.py", terms_path); return 0; } };
    let terms: Vec<String> = data.lines().map(|l| l.trim_end_matches('\r')).filter(|l| !l.trim().is_empty() && !l.trim_start().starts_with('#')).map(|l| l.to_lowercase()).collect();
    if terms.is_empty() { println!("SKIP: 黑名单为空"); return 0; }
    let has = |line: &str| { let low = line.to_lowercase(); terms.iter().any(|t| low.contains(t)) };
    let mut rc = 0;
    println!("== 暂存区 ==");
    let diff = match git_output(&root, &["diff", "--cached", "-U0"]) {
        Ok(v) => v,
        Err(e) => { println!("!! {}", e); return 1; }
    };
    let mut n = 0; let mut hit = false;
    for line in diff.lines() {
        if line.starts_with('+') && !line.starts_with("+++") {
            n += 1; let full = line.to_string();
            if has(&full) { println!("{}:{}", n, full); hit = true; }
        }
    }
    if hit { println!("!! 暂存区命中黑名单"); rc = 1; } else { println!("OK"); }
    if staged_only { return rc; }
    println!("== 全部历史 ==");
    let history = match git_output(&root, &["log", "--all", "-p"]) {
        Ok(v) => v,
        Err(e) => { println!("!! {}", e); return 1; }
    };
    let mut hits = 0; let mut hit_lines = Vec::new(); let mut line_no = 0;
    for line in history.lines() {
        line_no += 1;
        if has(line) { hits += 1; if hit_lines.len() < 5 { hit_lines.push(format!("{}:{}", line_no, line)); } }
    }
    if hits > 0 {
        println!("!! 历史命中 {} 处（改工作区没用，需要重写历史）", hits);
        for l in hit_lines { println!("{}", l); }
        rc = 1;
    } else { println!("OK"); }
    rc
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn audit_detects_core_patterns() {
        let dir = format!("/tmp/privacy-test-{}", std::process::id());
        let _ = fs::remove_dir_all(&dir); fs::create_dir_all(&dir).unwrap();
        let phone = format!("{}{}", "138001", "38000");
        let ip = ["192", "168", "1", "50"].join(".");
        let kw = ["pass", "word"].join("");
        let payload = format!("phone {}\nip {}\n{} = \"abc123\"\nhash aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\n", phone, ip, kw);
        fs::write(format!("{}/a.txt", dir), payload).unwrap();
        let hits = audit(&dir);
        let labels: Vec<&str> = hits.iter().map(|h| h.label.as_str()).collect();
        assert!(labels.contains(&"手机号"));
        assert!(labels.contains(&"内网 IP"));
        assert!(labels.contains(&"密钥赋值"));
        assert_eq!(hits.len(), 3, "hash 应被替换且不报告: {:?}", labels);
        let _ = fs::remove_dir_all(&dir);
    }
}
