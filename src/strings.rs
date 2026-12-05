/// Extraction de chaînes imprimables (ASCII et UTF-16 LE) — classique du triage statique.

use serde::Serialize;

const CLASSIFIED_PER_CAT: usize = 80;

#[derive(Debug, Default, Clone, Serialize, PartialEq, Eq)]
pub struct ClassifiedStrings {
    pub urls: Vec<String>,
    pub ips: Vec<String>,
    pub paths: Vec<String>,
    /// `powershell`, `cmd.exe`, mutex, etc.
    pub keywords: Vec<String>,
}

pub fn collect_all(data: &[u8], min_len: usize) -> Vec<String> {
    let mut all = ascii_strings(data, min_len);
    all.extend(utf16le_strings(data, min_len));
    all.sort();
    all.dedup();
    all
}

fn looks_like_url(s: &str) -> bool {
    let l = s.to_ascii_lowercase();
    l.starts_with("http://")
        || l.starts_with("https://")
        || l.starts_with("ftp://")
        || l.starts_with("hxxp")
}

fn looks_like_ipv4(s: &str) -> bool {
    if s.len() > 15 || s.contains('/') || s.contains('\\') {
        return false;
    }
    let parts: Vec<&str> = s.split('.').collect();
    if parts.len() != 4 {
        return false;
    }
    parts.iter().all(|p| !p.is_empty() && p.parse::<u8>().is_ok() && p.len() <= 3)
}

fn looks_like_path(s: &str) -> bool {
    let b = s.as_bytes();
    if s.starts_with("\\\\") {
        return true;
    }
    if b.len() >= 3 && b[1] == b':' && (b[2] == b'\\' || b[2] == b'/') {
        return true;
    }
    let l = s.to_ascii_lowercase();
    l.contains("/bin/")
        || l.contains("/usr/")
        || l.contains("/etc/")
        || l.contains("/tmp/")
        || l.contains("/dev/")
}

fn looks_like_keyword(s: &str) -> bool {
    let l = s.to_ascii_lowercase();
    l.contains("powershell")
        || l.contains("cmd.exe")
        || l.contains("mutex")
        || l.contains("winexec")
        || l.contains("schtasks")
        || l.contains("wscript")
        || l.contains("cscript")
}

fn push_cap(vec: &mut Vec<String>, s: String, cap: usize) {
    if vec.len() < cap && !vec.contains(&s) {
        vec.push(s);
    }
}

pub fn classify(all: &[String]) -> ClassifiedStrings {
    let mut out = ClassifiedStrings::default();
    for s in all {
        if looks_like_url(s) {
            push_cap(&mut out.urls, s.clone(), CLASSIFIED_PER_CAT);
        } else if looks_like_ipv4(s) {
            push_cap(&mut out.ips, s.clone(), CLASSIFIED_PER_CAT);
        }
        if looks_like_path(s) {
            push_cap(&mut out.paths, s.clone(), CLASSIFIED_PER_CAT);
        }
        if looks_like_keyword(s) {
            push_cap(&mut out.keywords, s.clone(), CLASSIFIED_PER_CAT);
        }
    }
    out
}

pub fn ascii_strings(data: &[u8], min_len: usize) -> Vec<String> {
    let mut out = Vec::new();
    let mut start = 0usize;
    for (i, &b) in data.iter().enumerate() {
        if (0x20..=0x7e).contains(&b) {
            continue;
        }
        if i - start >= min_len {
            out.push(String::from_utf8_lossy(&data[start..i]).into_owned());
        }
        start = i + 1;
    }
    if data.len() - start >= min_len {
        out.push(String::from_utf8_lossy(&data[start..]).into_owned());
    }
    out
}

/// UTF-16 LE : caractère ASCII + octet nul.
pub fn utf16le_strings(data: &[u8], min_len: usize) -> Vec<String> {
    let mut out = Vec::new();
    let mut buf = String::new();
    let mut i = 0;
    while i + 1 < data.len() {
        let lo = data[i];
        let hi = data[i + 1];
        if hi == 0 && (0x20..=0x7e).contains(&lo) {
            buf.push(lo as char);
            i += 2;
            continue;
        }
        if buf.len() >= min_len {
            out.push(std::mem::take(&mut buf));
        } else {
            buf.clear();
        }
        i += 1;
    }
    if buf.len() >= min_len {
        out.push(buf);
    }
    out
}

pub fn extract(data: &[u8], min_len: usize, cap: usize) -> Vec<String> {
    let mut all = collect_all(data, min_len);
    all.truncate(cap);
    all
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn finds_ascii() {
        let data = b"xxxxhttp://evil.test/path\x00more";
        let s = ascii_strings(data, 4);
        assert!(s.iter().any(|x| x.contains("http://evil.test/path")));
    }

    #[test]
    fn classifies_url_and_path() {
        let all = vec![
            "https://evil.test/a".into(),
            "192.168.1.1".into(),
            r"C:\Windows\Temp\x".into(),
            "noise only".into(),
        ];
        let c = classify(&all);
        assert!(c.urls.iter().any(|x| x.contains("evil.test")));
        assert!(c.ips.contains(&"192.168.1.1".to_string()));
        assert!(c.paths.iter().any(|x| x.contains("Windows")));
    }

    #[test]
    fn finds_utf16le() {
        let mut data = Vec::new();
        for b in b"cmd.exe" {
            data.push(*b);
            data.push(0);
        }
        data.push(0);
        data.push(0);
        let s = utf16le_strings(&data, 4);
        assert!(s.iter().any(|x| x == "cmd.exe"));
    }
}
