/// Extraction de chaînes imprimables (ASCII et UTF-16 LE) — classique du triage statique.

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
    let mut all = ascii_strings(data, min_len);
    all.extend(utf16le_strings(data, min_len));
    all.sort();
    all.dedup();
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
