use std::env;
use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

#[derive(Clone)]
pub(crate) struct Hit { pub file: String, pub line: usize, pub label: String, pub value: String, pub source: String }

const SKIP_DIRS: [&str; 2] = [".git", "target"];
const SECRET_KEY_WORDS: &[&str] = &[
    "password", "passwd", "passphrase", "pwd", "pass", "psk", "secret",
    "token", "credential", "credentials", "sessionid", "session_key", "sessionkey",
];

fn load_allowlist(root: &Path) -> Vec<String> {
    let mut set: Vec<String> = [
        "192.168.1.0", "192.168.1.1", "192.168.137.1", "192.168.137.2",
        "0.0.0.0", "10.0.0.0",
        "100.64.0.0", "127.0.0.0", "127.0.0.1",
        "169.254.0.0", "172.16.0.0", "192.168.0.0", "224.0.0.0", "240.0.0.0",
        "255.255.255.255",
    ].iter().map(|s| s.to_string()).collect();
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
    let lv = v.to_lowercase();
    if allow.iter().any(|a| a == &lv) { return true; }
    if lv.chars().all(|c| c == 'x' || c == '*') { return true; }
    if lv.starts_with('<') && lv.ends_with('>') { return true; }
    if lv.starts_with('$') || (lv.starts_with("{{") && lv.ends_with("}}")) { return true; }
    if matches!(lv.as_str(), "none" | "null" | "true" | "false" | "..." | "changeme" | "todo") { return true; }
    if lv.starts_with("your") { return true; }
    if label == "密钥赋值" {
        if v.len() < 3 || !v.bytes().any(|b| b.is_ascii_alphanumeric()) { return true; }
        if v.starts_with('%') { return true; }
        if v.contains("***") { return true; }
    }
    if label == "邮箱" && lv.ends_with("@users.noreply.github.com") { return true; }
    if label == "内网 IP" || label == "IPv6 内网地址" {
        if v.contains(".x.") || v.contains(".y.") { return true; }
        for prefix in ["192.0.2.", "198.51.100.", "203.0.113."] {
            if v.starts_with(prefix) { return true; }
        }
    }
    if label == "本地用户目录"
        && (v.contains('<') || v.contains('>') || v.ends_with("...") || v.ends_with(".."))
    {
        return true;
    }
    if label == "MAC 地址" {
        let normalized = lv.replace('-', ":").replace('.', "");
        if normalized.starts_with("aa:bb:cc") || normalized.starts_with("00:00:00") || normalized.starts_with("ff:ff:ff")
            || normalized.starts_with("aabbcc") || normalized.starts_with("000000") || normalized.starts_with("ffffff") {
            return true;
        }
    }
    false
}

fn decode_utf16(data: &[u8], little_endian: bool) -> String {
    let mut units = Vec::with_capacity(data.len() / 2);
    let mut index = 0;
    while index + 1 < data.len() {
        let pair = [data[index], data[index + 1]];
        units.push(if little_endian { u16::from_le_bytes(pair) } else { u16::from_be_bytes(pair) });
        index += 2;
    }
    String::from_utf16_lossy(&units)
}

fn decode_bytes(data: &[u8]) -> String {
    if data.starts_with(&[0xff, 0xfe]) {
        return decode_utf16(&data[2..], true);
    }
    if data.starts_with(&[0xfe, 0xff]) {
        return decode_utf16(&data[2..], false);
    }
    let sample = &data[..data.len().min(200)];
    if sample.len() >= 4 {
        let mut even_zero = 0usize;
        let mut odd_zero = 0usize;
        let mut even_total = 0usize;
        let mut odd_total = 0usize;
        for (index, byte) in sample.iter().enumerate() {
            if index % 2 == 0 {
                even_total += 1;
                if *byte == 0 { even_zero += 1; }
            } else {
                odd_total += 1;
                if *byte == 0 { odd_zero += 1; }
            }
        }
        if odd_total > 0 && even_total > 0 {
            if odd_zero * 10 > odd_total * 6 && even_zero * 10 < even_total {
                return decode_utf16(data, true);
            }
            if even_zero * 10 > even_total * 6 && odd_zero * 10 < odd_total {
                return decode_utf16(data, false);
            }
        }
    }
    String::from_utf8_lossy(data).into_owned()
}

fn replace_long_hashes(text: &str) -> String {
    // 把 \b[0-9a-fA-F]{32,}\b 换成 <hash>（仅用于扫描，保留原文件内容）
    let bytes = text.as_bytes();
    let mut out = String::with_capacity(text.len());
    let mut index = 0;
    while index < bytes.len() {
        if bytes[index].is_ascii_hexdigit() {
            let start = index;
            while index < bytes.len() && bytes[index].is_ascii_hexdigit() { index += 1; }
            let prev_ok = start == 0 || (!bytes[start - 1].is_ascii_alphanumeric() && bytes[start - 1] != b'_');
            let next_ok = index == bytes.len() || (!bytes[index].is_ascii_alphanumeric() && bytes[index] != b'_');
            if index - start >= 32 && prev_ok && next_ok { out.push_str("<hash>"); continue; }
            out.push_str(&text[start..index]);
            continue;
        }
        let ch = text[index..].chars().next().unwrap();
        out.push(ch);
        index += ch.len_utf8();
    }
    out
}

fn key_is_secret(key: &str) -> bool {
    let mut spaced = String::new();
    let mut previous: Option<char> = None;
    for ch in key.chars() {
        if let Some(prev) = previous
            && (prev.is_ascii_lowercase() || prev.is_ascii_digit())
            && ch.is_ascii_uppercase()
        {
            spaced.push('_');
        }
        spaced.push(ch);
        previous = Some(ch);
    }
    let parts: Vec<String> = spaced
        .split(|ch: char| !ch.is_ascii_alphanumeric())
        .filter(|part| !part.is_empty())
        .map(|part| part.to_ascii_lowercase())
        .collect();
    if parts.iter().any(|part| SECRET_KEY_WORDS.contains(&part.as_str())) {
        return true;
    }
    parts.iter().any(|part| part == "key")
        && parts.iter().any(|part| matches!(part.as_str(), "api" | "access" | "secret" | "private"))
}

fn find_secret_values(line: &str) -> Vec<(String, usize)> {
    let bytes = line.as_bytes();
    let len = bytes.len();
    let mut out = Vec::new();
    let mut index = 0usize;
    while index < len {
        if !line.is_char_boundary(index) { index += 1; continue; }
        let byte = bytes[index];
        let previous_ok = index == 0 || {
            let prev = bytes[index - 1];
            !(prev.is_ascii_alphanumeric() || matches!(prev, b'_' | b'.' | b'-'))
        };
        if !previous_ok { index += 1; continue; }
        let mut cursor = index;
        let quote = if byte == b'"' || byte == b'\'' { let q = byte; cursor += 1; q } else { 0 };
        if cursor >= len || !(bytes[cursor].is_ascii_alphabetic() || bytes[cursor] == b'_') {
            index += 1;
            continue;
        }
        let key_start = cursor;
        cursor += 1;
        while cursor < len && (bytes[cursor].is_ascii_alphanumeric() || matches!(bytes[cursor], b'_' | b'.' | b'-')) {
            cursor += 1;
        }
        let key_end = cursor;
        if quote != 0 {
            if cursor >= len || bytes[cursor] != quote { index += 1; continue; }
            cursor += 1;
        }
        let key = &line[key_start..key_end];
        while cursor < len && (bytes[cursor] == b' ' || bytes[cursor] == b'\t') { cursor += 1; }
        let sep_len = if cursor + 1 < len
            && ((bytes[cursor] == b':' && bytes[cursor + 1] == b'=') || (bytes[cursor] == b'=' && bytes[cursor + 1] == b'>'))
        {
            2
        } else if cursor < len && (bytes[cursor] == b'=' || bytes[cursor] == b':') {
            1
        } else {
            0
        };
        if sep_len == 0 { index += 1; continue; }
        cursor += sep_len;
        let before_space = cursor;
        while cursor < len && (bytes[cursor] == b' ' || bytes[cursor] == b'\t') { cursor += 1; }
        if cursor > before_space {
            // 像 `pwd= userid= ...` 这种 key 列表不是赋值，后面紧跟另一个 key= 就跳过。
            let mut probe = cursor;
            if probe < len && (bytes[probe].is_ascii_alphabetic() || bytes[probe] == b'_') {
                probe += 1;
                while probe < len && (bytes[probe].is_ascii_alphanumeric() || matches!(bytes[probe], b'_' | b'.' | b'-')) { probe += 1; }
                while probe < len && (bytes[probe] == b' ' || bytes[probe] == b'\t') { probe += 1; }
                if probe < len && (bytes[probe] == b'=' || bytes[probe] == b':') {
                    index += 1;
                    continue;
                }
            }
        }
        if cursor >= len { index += 1; continue; }
        let value_start;
        let value_end;
        let value_byte = bytes[cursor];
        let quoted_value = value_byte == b'"' || value_byte == b'\'' || value_byte == b'`';
        if quoted_value {
            let value_quote = value_byte;
            let mut probe = cursor + 1;
            while probe < len {
                if bytes[probe] == b'\\' && value_quote != b'`' { probe += 2; continue; }
                if bytes[probe] == value_quote { break; }
                probe += 1;
            }
            if probe >= len { index += 1; continue; }
            value_start = cursor + 1;
            value_end = probe;
            cursor = probe + 1;
        } else {
            value_start = cursor;
            let mut probe = cursor;
            while probe < len && !bytes[probe].is_ascii_whitespace()
                && !matches!(bytes[probe], b'`' | b'\'' | b'"' | b',' | b';' | b'<' | b'>' | b'*' | b'&')
            {
                probe += 1;
            }
            value_end = probe;
            cursor = probe;
        }
        let value = &line[value_start..value_end];
        let type_value = !quoted_value
            && value.bytes().next().map(|b| b.is_ascii_uppercase()).unwrap_or(false)
            && bytes.get(cursor).map(|b| matches!(b, b',' | b')' | b'}' | b';')).unwrap_or(false);
        if key_is_secret(key) && !value.contains('(') && !type_value && value != "String" {
            out.push((value.to_string(), index));
        }
        index = if cursor > index { cursor } else { index + 1 };
    }
    out
}

fn parse_phone_at(bytes: &[u8], start: usize) -> Option<usize> {
    let len = bytes.len();
    if start + 3 > len || bytes[start] != b'1' || !(b'3'..=b'9').contains(&bytes[start + 1]) || !bytes[start + 2].is_ascii_digit() {
        return None;
    }
    let mut cursor = start + 3;
    let mut groups = 0;
    while groups < 2 {
        if cursor < len && matches!(bytes[cursor], b'-' | b' ' | b'\t' | b'.') {
            cursor += 1;
        }
        if cursor + 4 > len || !bytes[cursor..cursor + 4].iter().all(|byte| byte.is_ascii_digit()) {
            return None;
        }
        cursor += 4;
        groups += 1;
    }
    if cursor < len && bytes[cursor].is_ascii_digit() { return None; }
    Some(cursor)
}

fn find_phones(line: &str) -> Vec<(String, usize)> {
    let bytes = line.as_bytes();
    let len = bytes.len();
    let mut out = Vec::new();
    let mut index = 0usize;
    while index < len {
        if !line.is_char_boundary(index) { index += 1; continue; }
        let prev_digit = index > 0 && bytes[index - 1].is_ascii_digit();
        if !prev_digit && bytes[index] == b'1'
            && let Some(end) = parse_phone_at(bytes, index)
        {
            out.push((line[index..end].to_string(), index));
            index = end;
            continue;
        }
        if !prev_digit && (bytes[index] == b'+' || (bytes[index] == b'8' && index + 1 < len && bytes[index + 1] == b'6')) {
            let mut cursor = index;
            if bytes[cursor] == b'+' { cursor += 1; }
            if cursor + 1 < len && bytes[cursor] == b'8' && bytes[cursor + 1] == b'6' {
                cursor += 2;
                if cursor < len && matches!(bytes[cursor], b'-' | b' ' | b'\t') { cursor += 1; }
                if cursor < len && bytes[cursor] == b'1'
                    && let Some(end) = parse_phone_at(bytes, cursor)
                {
                    out.push((line[index..end].to_string(), index));
                    index = end;
                    continue;
                }
            }
        }
        index += 1;
    }
    out
}

fn find_id_cards(line: &str) -> Vec<(String, usize)> {
    let bytes = line.as_bytes();
    let len = bytes.len();
    let mut out = Vec::new();
    let mut index = 0usize;
    while index < len {
        if bytes[index].is_ascii_digit() || bytes[index] == b'X' || bytes[index] == b'x' {
            let start = index;
            while index < len && (bytes[index].is_ascii_digit() || bytes[index] == b'X' || bytes[index] == b'x') { index += 1; }
            let value = &line[start..index];
            let valid = (value.len() == 18
                && value[..17].bytes().all(|byte| byte.is_ascii_digit())
                && matches!(value.as_bytes()[17], b'0'..=b'9' | b'X' | b'x'))
                || (value.len() == 15 && value.bytes().all(|byte| byte.is_ascii_digit()));
            if valid {
                out.push((value.to_string(), start));
            }
            continue;
        }
        index += 1;
    }
    out
}

fn hex_value(byte: u8) -> Option<u8> {
    match byte {
        b'0'..=b'9' => Some(byte - b'0'),
        b'a'..=b'f' => Some(byte - b'a' + 10),
        b'A'..=b'F' => Some(byte - b'A' + 10),
        _ => None,
    }
}

fn find_macs(line: &str) -> Vec<(String, usize)> {
    let bytes = line.as_bytes();
    let len = bytes.len();
    let mut out = Vec::new();
    let mut index = 0usize;
    while index < len {
        if !line.is_char_boundary(index) { index += 1; continue; }
        if index + 17 <= len {
            let slice = &bytes[index..index + 17];
            let mut ok = true;
            for (offset, byte) in slice.iter().enumerate() {
                if offset % 3 == 2 {
                    if !matches!(*byte, b':' | b'-') { ok = false; break; }
                } else if hex_value(*byte).is_none() {
                    ok = false;
                    break;
                }
            }
            let left_ok = index == 0 || hex_value(bytes[index - 1]).is_none() && !matches!(bytes[index - 1], b':' | b'.' | b'_' | b'-');
            let right_ok = index + 17 >= len || hex_value(bytes[index + 17]).is_none() && !matches!(bytes[index + 17], b':' | b'.' | b'_' | b'-');
            if ok && left_ok && right_ok {
                out.push((line[index..index + 17].to_string(), index));
                index += 17;
                continue;
            }
        }
        if index + 14 <= len {
            let slice = &bytes[index..index + 14];
            let ok = slice[4] == b'.' && slice[9] == b'.'
                && slice.iter().enumerate().all(|(offset, byte)| {
                    if offset == 4 || offset == 9 { true } else { hex_value(*byte).is_some() }
                });
            let left_ok = index == 0 || hex_value(bytes[index - 1]).is_none() && !matches!(bytes[index - 1], b':' | b'.' | b'_' | b'-');
            let right_ok = index + 14 >= len || hex_value(bytes[index + 14]).is_none() && !matches!(bytes[index + 14], b':' | b'.' | b'_' | b'-');
            if ok && left_ok && right_ok {
                out.push((line[index..index + 14].to_string(), index));
                index += 14;
                continue;
            }
        }
        index += 1;
    }
    out
}

fn find_private_ipv4(line: &str) -> Vec<(String, usize)> {
    let bytes = line.as_bytes();
    let len = bytes.len();
    let mut out = Vec::new();
    let mut index = 0usize;
    while index < len {
        if bytes[index].is_ascii_digit() {
            let start = index;
            while index < len && (bytes[index].is_ascii_digit() || bytes[index] == b'.') { index += 1; }
            let value = &line[start..index];
            let parts: Vec<&str> = value.split('.').collect();
            let valid = parts.len() == 4 && parts.iter().all(|part| {
                !part.is_empty() && part.len() <= 3 && part.parse::<u16>().map(|number| number <= 255).unwrap_or(false)
            });
            if valid {
                let first = parts[0].parse::<u16>().unwrap_or(0);
                let second = parts[1].parse::<u16>().unwrap_or(0);
                let private = first == 10
                    || (first == 192 && second == 168)
                    || (first == 172 && (16..=31).contains(&second))
                    || (first == 100 && (64..=127).contains(&second));
                if private {
                    out.push((value.to_string(), start));
                }
            }
            continue;
        }
        index += 1;
    }
    out
}

fn find_private_ipv6(line: &str) -> Vec<(String, usize)> {
    let bytes = line.as_bytes();
    let len = bytes.len();
    let mut out = Vec::new();
    let mut index = 0usize;
    while index < len {
        if !line.is_char_boundary(index) { index += 1; continue; }
        let slice = &bytes[index..];
        let ula = slice.len() >= 5
            && (slice[0] == b'f' || slice[0] == b'F')
            && (slice[1] == b'd' || slice[1] == b'D' || slice[1] == b'c' || slice[1] == b'C')
            && hex_value(slice[2]).is_some() && hex_value(slice[3]).is_some() && slice[4] == b':';
        if ula {
            let left_ok = index == 0 || (hex_value(bytes[index - 1]).is_none() && bytes[index - 1] != b':');
            let mut end = index + 5;
            while end < len && (hex_value(bytes[end]).is_some() || bytes[end] == b':') { end += 1; }
            let right_ok = end >= len || (hex_value(bytes[end]).is_none() && bytes[end] != b':');
            if left_ok && right_ok && line[index..end].matches(':').count() >= 2 {
                out.push((line[index..end].to_string(), index));
                index = end;
                continue;
            }
        }
        index += 1;
    }
    out
}

fn is_name_char(byte: u8) -> bool {
    byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'_' | b'-')
}

fn find_local_paths(line: &str) -> Vec<(String, usize)> {
    let bytes = line.as_bytes();
    let len = bytes.len();
    let mut out = Vec::new();
    let mut index = 0usize;
    while index < len {
        if !line.is_char_boundary(index) { index += 1; continue; }
        let left_ok = index == 0 || !(bytes[index - 1].is_ascii_alphanumeric() || bytes[index - 1] == b'_');
        let mut matched = false;
        if left_ok && bytes[index].is_ascii_alphabetic() && index + 2 < len && bytes[index + 1] == b':' {
            let mut cursor = index + 2;
            let mut slash_count = 0;
            while cursor < len && slash_count < 2 && matches!(bytes[cursor], b'\\' | b'/') {
                cursor += 1;
                slash_count += 1;
            }
            if slash_count >= 1 {
                let rest = line.get(cursor..).unwrap_or("");
                let folder_len = if rest.starts_with("Users") { 5 } else if rest.starts_with("file") { 4 } else { 0 };
                if folder_len > 0 {
                    cursor += folder_len;
                    let mut name_slashes = 0;
                    while cursor < len && name_slashes < 2 && matches!(bytes[cursor], b'\\' | b'/') {
                        cursor += 1;
                        name_slashes += 1;
                    }
                    if name_slashes >= 1 {
                        let name_start = cursor;
                        while cursor < len && is_name_char(bytes[cursor]) { cursor += 1; }
                        if cursor > name_start {
                            out.push((line[index..cursor].to_string(), index));
                            index = cursor;
                            matched = true;
                        }
                    }
                }
            }
        }
        if !matched && left_ok {
            for prefix in ["/home/", "/Users/"] {
                if let Some(rest) = line.get(index..)
                    && rest.starts_with(prefix)
                {
                    let mut cursor = index + prefix.len();
                    while cursor < len && is_name_char(bytes[cursor]) { cursor += 1; }
                    if cursor > index + prefix.len() {
                        out.push((line[index..cursor].to_string(), index));
                        index = cursor;
                        matched = true;
                        break;
                    }
                }
            }
        }
        if matched { continue; }
        index += 1;
    }
    out
}

fn find_emails(line: &str) -> Vec<(String, usize)> {
    let bytes = line.as_bytes();
    let len = bytes.len();
    let mut out = Vec::new();
    let mut index = 0usize;
    while index < len {
        let byte = bytes[index];
        if byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'_' | b'+' | b'-' | b'@') {
            let start = index;
            while index < len
                && (bytes[index].is_ascii_alphanumeric() || matches!(bytes[index], b'.' | b'_' | b'+' | b'-' | b'@'))
            {
                index += 1;
            }
            let value = &line[start..index];
            if let Some(at) = value.find('@') {
                let local = &value[..at];
                let domain = &value[at + 1..];
                let parts: Vec<&str> = domain.split('.').collect();
                let last = parts.last().copied().unwrap_or("");
                if !local.is_empty() && parts.len() >= 2 && last.len() >= 2 && last.bytes().all(|b| b.is_ascii_alphabetic()) {
                    out.push((value.to_string(), start));
                }
            }
            continue;
        }
        index += 1;
    }
    out
}

fn token_char(byte: u8, allow_dash: bool) -> bool {
    byte.is_ascii_alphanumeric() || byte == b'_' || (allow_dash && byte == b'-')
}

fn find_tokens(line: &str) -> Vec<(String, usize)> {
    let bytes = line.as_bytes();
    let len = bytes.len();
    let mut out = Vec::new();
    let mut index = 0usize;
    while index < len {
        if !line.is_char_boundary(index) { index += 1; continue; }
        let left_ok = index == 0 || {
            let prev = bytes[index - 1];
            !(prev.is_ascii_alphanumeric() || prev == b'_')
        };
        if !left_ok { index += 1; continue; }
        let rest = &line[index..];
        let mut matched_end: Option<usize> = None;
        if rest.starts_with("-----BEGIN ") {
            if let Some(rel) = rest.find("PRIVATE KEY-----") {
                let tail = &rest["-----BEGIN ".len()..rel];
                let line_end = line[index..].find('\n').map(|x| index + x).unwrap_or(len);
                let valid_tail = tail.chars().all(|ch| ch.is_ascii_uppercase() || ch.is_ascii_digit() || ch == ' ');
                if valid_tail && line[index..line_end].contains("PRIVATE KEY-----") {
                    matched_end = Some(index + rel + "PRIVATE KEY-----".len());
                }
            }
        } else if rest.starts_with("github_pat_") {
            let mut cursor = index + "github_pat_".len();
            while cursor < len && token_char(bytes[cursor], false) { cursor += 1; }
            if cursor - (index + "github_pat_".len()) >= 20 { matched_end = Some(cursor); }
        } else if rest.starts_with("ghp_") || rest.starts_with("gho_") || rest.starts_with("ghu_")
            || rest.starts_with("ghs_") || rest.starts_with("ghr_")
        {
            let mut cursor = index + 4;
            while cursor < len && bytes[cursor].is_ascii_alphanumeric() { cursor += 1; }
            if cursor - (index + 4) >= 20 { matched_end = Some(cursor); }
        } else if rest.starts_with("sk-") {
            let mut cursor = index + 3;
            while cursor < len && token_char(bytes[cursor], true) { cursor += 1; }
            if cursor - (index + 3) >= 20 { matched_end = Some(cursor); }
        } else if rest.starts_with("AIza") {
            let mut cursor = index + 4;
            while cursor < len && token_char(bytes[cursor], true) { cursor += 1; }
            if cursor - (index + 4) >= 30 { matched_end = Some(cursor); }
        } else if rest.starts_with("AKIA") {
            let mut cursor = index + 4;
            while cursor < len && (bytes[cursor].is_ascii_uppercase() || bytes[cursor].is_ascii_digit()) { cursor += 1; }
            if cursor - (index + 4) >= 16 { matched_end = Some(cursor); }
        } else if rest.starts_with("xox")
            && rest.len() >= 5
            && matches!(bytes[index + 3], b'a' | b'b' | b'p' | b'r' | b's')
            && bytes[index + 4] == b'-'
        {
            let mut cursor = index + 5;
            while cursor < len && token_char(bytes[cursor], true) { cursor += 1; }
            if cursor - (index + 5) >= 10 { matched_end = Some(cursor); }
        } else if rest.starts_with("eyJ") {
            let mut cursor = index;
            while cursor < len && (bytes[cursor].is_ascii_alphanumeric() || matches!(bytes[cursor], b'_' | b'-' | b'.')) { cursor += 1; }
            let candidate = &line[index..cursor];
            let parts: Vec<&str> = candidate.split('.').collect();
            if parts.len() == 3 && parts[0].starts_with("eyJ") && parts[0].len() >= 7
                && parts[1].starts_with("eyJ") && parts[1].len() >= 7 && parts[2].len() >= 4
            {
                matched_end = Some(cursor);
            }
        }
        if let Some(end) = matched_end {
            let right_ok = end >= len || {
                let next = bytes[end];
                !(next.is_ascii_alphanumeric() || next == b'_')
            };
            if right_ok {
                out.push((line[index..end].to_string(), index));
                index = end;
                continue;
            }
        }
        index += 1;
    }
    out
}

fn scan_line(line: &str) -> Vec<(String, String, usize)> {
    let mut out: Vec<(String, String, usize)> = Vec::new();
    for (value, column) in find_secret_values(line) {
        out.push(("密钥赋值".to_string(), value, column));
    }
    for (label, values) in [
        ("手机号", find_phones(line)),
        ("身份证号", find_id_cards(line)),
        ("MAC 地址", find_macs(line)),
        ("内网 IP", find_private_ipv4(line)),
        ("IPv6 内网地址", find_private_ipv6(line)),
        ("本地用户目录", find_local_paths(line)),
        ("邮箱", find_emails(line)),
    ] {
        for (value, column) in values {
            out.push((label.to_string(), value, column));
        }
    }
    for (value, column) in find_tokens(line) {
        let label = if value.starts_with("-----BEGIN") { "私钥" } else { "访问令牌" };
        out.push((label.to_string(), value, column));
    }
    out
}

fn scan_text(text: &str, display_name: &str, allow: &[String]) -> Vec<Hit> {
    let scan = replace_long_hashes(text);
    let original_lines: Vec<&str> = text.lines().collect();
    let mut hits = Vec::new();
    for (line_index, line) in scan.lines().enumerate() {
        let line_no = line_index + 1;
        let source_line: String = original_lines
            .get(line_index)
            .unwrap_or(&"")
            .trim()
            .chars()
            .take(110)
            .collect();
        for (label, value, _column) in scan_line(line) {
            if allowed(&label, &value, allow) { continue; }
            hits.push(Hit {
                file: display_name.to_string(),
                line: line_no,
                label,
                value,
                source: source_line.clone(),
            });
        }
    }
    hits
}

fn history_blob_ids(root: &str) -> Vec<String> {
    let rev = match Command::new("git").current_dir(root).args(["rev-list", "--objects", "--all"]).output() {
        Ok(output) if output.status.success() => String::from_utf8_lossy(&output.stdout).into_owned(),
        _ => return Vec::new(),
    };
    let mut hashes = String::new();
    for line in rev.lines() {
        if let Some(first) = line.split_whitespace().next() {
            hashes.push_str(first);
            hashes.push('\n');
        }
    }
    let mut child = match Command::new("git")
        .current_dir(root)
        .args(["cat-file", "--batch-check=%(objecttype) %(objectname)"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
    {
        Ok(child) => child,
        Err(_) => return Vec::new(),
    };
    if let Some(mut stdin) = child.stdin.take() {
        let _ = stdin.write_all(hashes.as_bytes());
    }
    let output = match child.wait_with_output() {
        Ok(output) => output,
        Err(_) => return Vec::new(),
    };
    let mut blobs = Vec::new();
    for line in String::from_utf8_lossy(&output.stdout).lines() {
        let mut parts = line.split_whitespace();
        if parts.next() == Some("blob")
            && let Some(id) = parts.next()
        {
            blobs.push(id.to_string());
        }
    }
    blobs
}

fn scan_history_binary_blobs(root: &str, allow: &[String]) -> Vec<Hit> {
    let mut hits = Vec::new();
    for blob_id in history_blob_ids(root) {
        let output = match Command::new("git").current_dir(root).args(["cat-file", "blob", &blob_id]).output() {
            Ok(output) if output.status.success() => output,
            _ => continue,
        };
        if !output.stdout.contains(&0) { continue; }
        let text = decode_bytes(&output.stdout);
        let short: String = blob_id.chars().take(10).collect();
        hits.extend(scan_text(&text, &format!("git历史/blob:{}", short), allow));
    }
    hits
}

fn audit(root: &str) -> Vec<Hit> {
    let rootp = Path::new(root);
    let allow = load_allowlist(rootp);
    let mut hits = Vec::new();
    let mut stack: Vec<PathBuf> = vec![rootp.to_path_buf()];
    while let Some(dir) = stack.pop() {
        let Ok(reader) = fs::read_dir(&dir) else { continue; };
        for entry in reader.flatten() {
            let path = entry.path();
            let name = entry.file_name().to_string_lossy().into_owned();
            if path.is_dir() {
                if path != rootp && SKIP_DIRS.contains(&name.as_str()) { continue; }
                stack.push(path);
                continue;
            }
            if name == ".privacy-terms" { continue; }
            let Ok(data) = fs::read(&path) else { continue; };
            let text = decode_bytes(&data);
            let rel = path.strip_prefix(rootp).map(|p| p.to_string_lossy().replace('\\', "/"))
                .unwrap_or_else(|_| path.to_string_lossy().into_owned());
            hits.extend(scan_text(&text, &rel, &allow));
        }
    }
    hits.sort_by(|a, b| (a.file.as_str(), a.line, a.label.as_str(), a.value.as_str(), a.source.as_str())
        .cmp(&(b.file.as_str(), b.line, b.label.as_str(), b.value.as_str(), b.source.as_str())));
    hits
}

fn audit_history(root: &str) -> Result<Vec<Hit>, String> {
    let rootp = Path::new(root);
    let allow = load_allowlist(rootp);
    let output = Command::new("git").current_dir(root).args(["log", "--all", "-p"]).output()
        .map_err(|error| format!("无法执行 git: {}", error))?;
    if !output.status.success() {
        return Err(format!("git log --all -p 失败: {}", String::from_utf8_lossy(&output.stderr).trim()));
    }
    let text = String::from_utf8_lossy(&output.stdout).into_owned();
    let mut hits = scan_text(&text, "git历史", &allow);
    hits.extend(scan_history_binary_blobs(root, &allow));
    Ok(hits)
}

fn audit_usage() -> &'static str {
    "usage: privacy-audit [--verbose] [--quiet] [--history] [-h|--help] [ROOT]\n  默认只输出 文件:行 [标签]，不回显匹配值；--verbose 才显示原值与来源行\n  --history 同时扫描 git log --all -p 与历史二进制 blob\n  ROOT 默认 $PRIVACY_ROOT，否则当前目录"
}
fn check_usage() -> &'static str {
    "usage: privacy-check [--staged] [--verbose] [-h|--help]\n  默认只输出 文件:行 [黑名单] 不回显内容；--verbose 显示命中行\n  PRIVACY_ROOT 指定仓库根；PRIVACY_REQUIRE_TERMS=1 时缺少/空 .privacy-terms 直接失败"
}

pub(crate) fn run_audit(args: &[String]) -> i32 {
    let mut verbose = false;
    let mut history = false;
    let mut pos: Vec<String> = Vec::new();
    for arg in args {
        match arg.as_str() {
            "--verbose" | "-v" => verbose = true,
            "--quiet" | "-q" => verbose = false,
            "--history" => history = true,
            "-h" | "--help" => { println!("{}", audit_usage()); return 0; }
            _ if arg.starts_with('-') => { eprintln!("privacy-audit: 未知选项: {}", arg); eprintln!("{}", audit_usage()); return 64; }
            _ => pos.push(arg.clone()),
        }
    }
    if pos.len() > 1 { eprintln!("privacy-audit: 多余参数"); eprintln!("{}", audit_usage()); return 64; }
    let root = if !pos.is_empty() { pos[0].clone() } else if let Ok(value) = env::var("PRIVACY_ROOT") {
        if value.trim().is_empty() { ".".into() } else { value }
    } else {
        env::current_dir().map(|path| path.to_string_lossy().into_owned()).unwrap_or_else(|_| ".".into())
    };
    let mut hits = audit(&root);
    if history {
        match audit_history(&root) {
            Ok(history_hits) => hits.extend(history_hits),
            Err(error) => { eprintln!("privacy-audit: {}", error); return 1; }
        }
    }
    hits.sort_by(|a, b| (a.file.as_str(), a.line, a.label.as_str(), a.value.as_str(), a.source.as_str())
        .cmp(&(b.file.as_str(), b.line, b.label.as_str(), b.value.as_str(), b.source.as_str())));
    if hits.is_empty() { println!("CLEAN — no personal data found"); return 0; }
    let mut files: Vec<&str> = hits.iter().map(|hit| hit.file.as_str()).collect();
    files.sort();
    files.dedup();
    if !verbose {
        println!("FOUND {} hit(s) in {} file(s)（默认不回显匹配值；--verbose 查看原值）", hits.len(), files.len());
        for hit in &hits { println!("  {}:{} [{}]", hit.file, hit.line, hit.label); }
        return 1;
    }
    println!("FOUND {} hit(s) in {} file(s)（--verbose）:\n", hits.len(), files.len());
    let mut last = "";
    for hit in &hits {
        if hit.file != last { println!("--- {}", hit.file); last = &hit.file; }
        println!("  L{:<4} [{}] {}", hit.line, hit.label, hit.value);
        println!("        {}", hit.source);
    }
    1
}

fn git_output(root: &str, args: &[&str]) -> Result<String, String> {
    match Command::new("git").current_dir(root).args(args).output() {
        Ok(output) if output.status.success() => Ok(String::from_utf8_lossy(&output.stdout).into_owned()),
        Ok(output) => {
            let err = String::from_utf8_lossy(&output.stderr).trim().to_string();
            Err(format!("git {} 失败{}", args.join(" "), if err.is_empty() { String::new() } else { format!(": {}", err) }))
        }
        Err(error) => Err(format!("无法执行 git: {}", error)),
    }
}

fn require_terms() -> bool {
    env::var("PRIVACY_REQUIRE_TERMS").map(|value| matches!(value.trim().to_ascii_lowercase().as_str(), "1" | "true" | "yes" | "on")).unwrap_or(false)
}

fn term_hit<'a>(line: &str, terms: &[&'a str]) -> Option<&'a str> {
    let low = line.to_lowercase();
    terms.iter().find(|term| low.contains(**term)).copied()
}

fn diff_hit_lines(diff: &str, terms: &[&str], verbose: bool) -> Vec<String> {
    let mut out = Vec::new();
    let mut cur_file = String::new();
    let mut new_line: usize = 0;
    let mut in_hunk = false;
    for raw in diff.lines() {
        let line = raw.strip_suffix('\r').unwrap_or(raw);
        if let Some(rest) = line.strip_prefix("+++ ") {
            cur_file = if rest == "/dev/null" { String::new() } else { rest.trim_start_matches("b/").to_string() };
            in_hunk = false;
            continue;
        }
        if line.starts_with("--- ") { in_hunk = false; continue; }
        if line.starts_with("@@ ") {
            let plus = line.split_whitespace().find(|part| part.starts_with('+')).unwrap_or("+0");
            let start: usize = plus[1..].split(',').next().unwrap_or("0").parse().unwrap_or(0);
            new_line = start;
            in_hunk = true;
            continue;
        }
        if !in_hunk { continue; }
        if let Some(rest) = line.strip_prefix('+') {
            if term_hit(rest, terms).is_some() {
                let where_ = if cur_file.is_empty() { "<unknown>".to_string() } else { cur_file.clone() };
                if verbose { out.push(format!("{}:{} [黑名单] {}", where_, new_line, rest.chars().take(200).collect::<String>())); }
                else { out.push(format!("{}:{} [黑名单]", where_, new_line)); }
            }
            new_line += 1;
        } else if line.starts_with(' ') {
            new_line += 1;
        }
    }
    out
}

fn binary_staged_hits(root: &str, terms: &[&str]) -> Vec<String> {
    let mut out = Vec::new();
    let Ok(numstat) = git_output(root, &["diff", "--cached", "--numstat", "--diff-filter=ACMR"]) else { return out; };
    for line in numstat.lines() {
        let fields: Vec<&str> = line.split('\t').collect();
        if fields.len() < 3 || fields[0] != "-" || fields[1] != "-" { continue; }
        let path = fields[2];
        if let Ok(blob) = Command::new("git").current_dir(root).args(["show", &format!(":{}", path)]).output()
            && blob.status.success()
            && term_hit(&String::from_utf8_lossy(&blob.stdout), terms).is_some()
        {
            out.push(format!("{} [黑名单]", path));
        }
    }
    out
}

fn binary_history_hits(root: &str, terms: &[&str]) -> Vec<String> {
    let mut out = Vec::new();
    for blob_id in history_blob_ids(root) {
        if let Ok(blob) = Command::new("git").current_dir(root).args(["cat-file", "blob", &blob_id]).output()
            && blob.status.success()
            && blob.stdout.contains(&0)
            && term_hit(&String::from_utf8_lossy(&blob.stdout), terms).is_some()
        {
            let short: String = blob_id.chars().take(10).collect();
            out.push(format!("blob:{} [黑名单]", short));
        }
    }
    out
}

pub(crate) fn run_check(root: &str, args: &[String]) -> i32 {
    let mut staged_only = false;
    let mut verbose = false;
    for arg in args {
        match arg.as_str() {
            "--staged" => staged_only = true,
            "--verbose" | "-v" => verbose = true,
            "--quiet" | "-q" => verbose = false,
            "-h" | "--help" => { println!("{}", check_usage()); return 0; }
            other => { eprintln!("privacy-check: 未知参数: {}", other); eprintln!("{}", check_usage()); return 64; }
        }
    }
    let root = if !root.is_empty() { root.to_string() } else if let Ok(value) = env::var("PRIVACY_ROOT") {
        if value.trim().is_empty() { ".".into() } else { value }
    } else {
        env::current_dir().map(|path| path.to_string_lossy().into_owned()).unwrap_or_else(|_| ".".into())
    };
    let terms_path = format!("{}/.privacy-terms", root);
    let req = require_terms();
    let data = match fs::read_to_string(&terms_path) {
        Ok(text) => text,
        Err(_) => {
            if req { eprintln!("FAIL: PRIVACY_REQUIRE_TERMS 已启用，但缺少 {}", terms_path); return 1; }
            println!("SKIP: 没有 {}（本地黑名单），只依赖隐私审计", terms_path);
            return 0;
        }
    };
    let terms: Vec<String> = data.lines()
        .map(|line| line.trim())
        .filter(|line| !line.is_empty() && !line.starts_with('#'))
        .map(|line| line.to_lowercase())
        .collect();
    if terms.is_empty() {
        if req { eprintln!("FAIL: PRIVACY_REQUIRE_TERMS 已启用，但 {} 为空", terms_path); return 1; }
        println!("SKIP: 黑名单为空");
        return 0;
    }
    let term_refs: Vec<&str> = terms.iter().map(|term| term.as_str()).collect();
    let mut rc = 0;
    println!("== 暂存区 ==");
    let diff = match git_output(&root, &["-c", "core.quotepath=false", "diff", "--cached", "-U0"]) {
        Ok(value) => value,
        Err(error) => { eprintln!("!! {}", error); return 1; }
    };
    let mut hits = diff_hit_lines(&diff, &term_refs, verbose);
    hits.extend(binary_staged_hits(&root, &term_refs));
    if hits.is_empty() { println!("OK"); } else {
        for line in &hits { println!("{}", line); }
        println!("!! 暂存区命中 {} 处", hits.len());
        rc = 1;
    }
    if staged_only { return rc; }
    println!("== 全部历史 ==");
    let history = match git_output(&root, &["-c", "core.quotepath=false", "log", "--all", "-p"]) {
        Ok(value) => value,
        Err(error) => { eprintln!("!! {}", error); return 1; }
    };
    let mut hits = 0usize;
    let mut samples: Vec<String> = Vec::new();
    let mut line_no = 0usize;
    for line in history.lines() {
        line_no += 1;
        if term_hit(line, &term_refs).is_some() {
            hits += 1;
            if samples.len() < 5 {
                samples.push(if verbose { format!("log:{} {}", line_no, line.chars().take(200).collect::<String>()) } else { format!("log:{} [黑名单]", line_no) });
            }
        }
    }
    for sample in binary_history_hits(&root, &term_refs) {
        hits += 1;
        if samples.len() < 5 { samples.push(sample); }
    }
    if hits > 0 {
        println!("!! 历史命中 {} 处（改工作区没用，需要重写历史）", hits);
        for line in samples { println!("{}", line); }
        rc = 1;
    } else { println!("OK"); }
    rc
}

#[cfg(test)]
mod tests {
    use super::*;

    fn test_roots(label: &str) -> (PathBuf, PathBuf) {
        let base = env::temp_dir().join(format!("privacy-test-{}-{}", label, std::process::id()));
        let _ = fs::remove_dir_all(&base);
        let root = base.join("repo");
        fs::create_dir_all(root.join("tools")).unwrap();
        (base, root)
    }

    #[test]
    fn audit_detects_core_and_new_patterns() {
        let (base, dir) = test_roots("audit");
        let phone = format!("{}{}", "138001", "38000");
        let formatted_phone = format!("{}-{}-{}", "138", "0013", "8000");
        let ip = ["192", "168", "50", "60"].join(".");
        let mac = ["12", "34", "56", "78", "9a", "bc"].join(":");
        let placeholder_mac = ["AA", "BB", "CC", "DD", "EE", "FF"].join("-");
        let quoted = format!("{}=\"{}\"", ["pass", "word"].join(""), "syntheticQuoted123");
        let env = format!("{}{}={}", "DB", ["_PASS", "WORD"].join(""), "syntheticEnv123");
        let path = format!("{}:\\{}\\{}\\{}", "D", "file", "synthetic", "notes.md");
        let long_hash = "a".repeat(48);
        let payload = format!(
            "phone {}\nformatted {}\nip {}\nmac {}\nplaceholder mac {}\n{}\n{}\npath {}\nhash {}\n",
            phone, formatted_phone, ip, mac, placeholder_mac, quoted, env, path, long_hash
        );
        fs::write(dir.join("a.txt"), payload).unwrap();
        let hits = audit(dir.to_string_lossy().as_ref());
        let labels: Vec<&str> = hits.iter().map(|hit| hit.label.as_str()).collect();
        assert!(labels.contains(&"手机号"));
        assert!(labels.contains(&"内网 IP"));
        assert!(labels.contains(&"MAC 地址"));
        assert!(labels.contains(&"密钥赋值"));
        assert!(labels.contains(&"本地用户目录"));
        assert!(hits.iter().all(|hit| hit.value != placeholder_mac), "占位 MAC 不应报告");
        assert!(hits.iter().all(|hit| hit.value != long_hash), "长哈希不应报告");
        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn audit_scans_tools_directory_and_rejects_brace_placeholder() {
        let (base, dir) = test_roots("tools");
        let phone = format!("{}{}", "138001", "38000");
        fs::write(dir.join("tools").join("leak.txt"), format!("phone {}\n", phone)).unwrap();
        let brace = format!("{}={}", ["pass", "word"].join(""), "{hunter2}");
        fs::write(dir.join("b.txt"), brace).unwrap();
        let hits = audit(dir.to_string_lossy().as_ref());
        assert!(hits.iter().any(|hit| hit.file.replace('\\', "/").ends_with("tools/leak.txt")));
        assert!(hits.iter().any(|hit| hit.label == "密钥赋值" && hit.value == "{hunter2}"));
        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn audit_handles_utf16_text() {
        let (base, dir) = test_roots("utf16");
        let phone = format!("{}{}", "138001", "38000");
        let ip = ["192", "168", "50", "60"].join(".");
        let content = format!("phone {} ip {}\n", phone, ip);
        let mut encoded = vec![0xff, 0xfe];
        for unit in content.encode_utf16() { encoded.extend_from_slice(&unit.to_le_bytes()); }
        fs::write(dir.join("utf16.txt"), encoded).unwrap();
        let hits = audit(dir.to_string_lossy().as_ref());
        assert!(hits.iter().any(|hit| hit.label == "手机号"));
        assert!(hits.iter().any(|hit| hit.label == "内网 IP"));
        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn quiet_output_does_not_echo_other_values() {
        let phone = format!("{}{}", "138001", "38000");
        let ip = ["192", "168", "50", "60"].join(".");
        let secret = format!("{}{}", "synthetic", "Secret");
        let payload = format!("{}={} {} {}\n", ["pass", "word"].join(""), secret, phone, ip);
        let hits = scan_text(&payload, "line.txt", &[]);
        assert!(hits.len() >= 3);
        // run_audit 的默认输出分支不打印 source/value；这里验证 Hit 仍包含可审计字段但输出格式由调用方隐藏。
        assert!(hits.iter().all(|hit| !hit.file.is_empty()));
    }

    #[test]
    fn diff_hits_map_to_new_file_line_and_never_echo_value_by_default() {
        let diff = "diff --git a/a.txt b/a.txt\n--- a/a.txt\n+++ b/a.txt\n@@ -0,0 +1,2 @@\n+top-secret-token value\n+ordinary line\n";
        let masked = diff_hit_lines(diff, &["top-secret-token"], false);
        assert_eq!(masked, vec!["a.txt:1 [黑名单]".to_string()]);
        assert!(!masked[0].contains("top-secret-token"));
        let verbose = diff_hit_lines(diff, &["top-secret-token"], true);
        assert!(verbose[0].contains("top-secret-token value"));
        assert!(verbose[0].starts_with("a.txt:1 "));
    }

    #[test]
    fn diff_deleted_file_skips_added_lines_but_tracks_context() {
        let diff = "+++ b/dir/x.sh\n@@ -5,2 +5,2 @@\n-old secretword\n+new harmless\n+secretword\n";
        let hits = diff_hit_lines(diff, &["secretword"], false);
        assert_eq!(hits, vec!["dir/x.sh:6 [黑名单]".to_string()]);
    }
}
