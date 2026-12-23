//! Payload text helpers ported from the Python `utils.py`: the printable
//! preview stored for each packet and the redaction of credentials in it.

pub const REDACTED_SECRET: &str = "[REDACTED]";
/// Python `PAYLOAD_TEXT_MAX_CHARS` default.
pub const PAYLOAD_TEXT_MAX_CHARS: usize = 4096;
/// Bytes of payload kept as hex in a packet (Python `bytes_to_hex_preview`).
pub const HEX_PREVIEW_BYTES: usize = 256;

/// Python `normalize_text`: runs of anything outside printable ASCII become
/// one space, whitespace collapses, and the result is cut at `limit` chars
/// with a trailing ellipsis.
pub fn normalize_text(raw: &str, limit: usize) -> String {
    let mut out = String::with_capacity(raw.len().min(limit + 4));
    let mut pending_space = false;
    for c in raw.chars() {
        let printable = (' '..='~').contains(&c);
        if !printable || c == ' ' {
            pending_space = true;
            continue;
        }
        if pending_space && !out.is_empty() {
            out.push(' ');
        }
        pending_space = false;
        out.push(c);
    }
    if limit > 0 && out.chars().count() > limit {
        let mut cut: String = out.chars().take(limit.saturating_sub(1)).collect();
        cut.truncate(cut.trim_end().len());
        cut.push('…');
        return cut;
    }
    out
}

/// Python `bytes_to_text_preview`: UTF-8 (invalid bytes dropped), normalized.
pub fn bytes_to_text_preview(payload: &[u8], limit: usize) -> String {
    if payload.is_empty() {
        return String::new();
    }
    normalize_text(
        &String::from_utf8_lossy(payload).replace('\u{FFFD}', ""),
        limit,
    )
}

/// Python `bytes_to_hex_preview`.
pub fn hex_preview(payload: &[u8], limit: usize) -> String {
    let mut out = String::with_capacity(payload.len().min(limit) * 2);
    for b in &payload[..payload.len().min(limit)] {
        out.push_str(&format!("{b:02x}"));
    }
    out
}

/// Python `is_printable_payload`: at least 55% (and 8) printable bytes in
/// the first 128.
pub fn is_printable_payload(payload: &[u8]) -> bool {
    if payload.is_empty() {
        return false;
    }
    let window = &payload[..payload.len().min(128)];
    let printable = window
        .iter()
        .filter(|b| (32..=126).contains(*b) || matches!(b, 9 | 10 | 13))
        .count();
    let needed = ((window.len() as f64) * 0.55).ceil() as usize;
    printable >= needed.max(8)
}

fn is_word(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'_'
}

fn is_space(b: u8) -> bool {
    matches!(b, b' ' | b'\t' | b'\n' | b'\r' | 0x0b | 0x0c)
}

fn skip_spaces(text: &[u8], mut i: usize) -> usize {
    while i < text.len() && is_space(text[i]) {
        i += 1;
    }
    i
}

/// Case-insensitive `word` at `i`, preceded by a word boundary.
fn word_at(text: &[u8], i: usize, word: &str) -> bool {
    let w = word.as_bytes();
    i + w.len() <= text.len()
        && text[i..i + w.len()].eq_ignore_ascii_case(w)
        && (i == 0 || !is_word(text[i - 1]))
}

/// Length of the run starting at `i` whose bytes satisfy `keep`.
fn run(text: &[u8], i: usize, keep: impl Fn(u8) -> bool) -> usize {
    text[i..].iter().take_while(|b| keep(**b)).count()
}

/// `authorization: basic|bearer <secret>` → end of the prefix and secret.
fn match_authorization(text: &[u8], i: usize) -> Option<(usize, usize)> {
    if !word_at(text, i, "authorization") {
        return None;
    }
    let mut j = skip_spaces(text, i + "authorization".len());
    if text.get(j) != Some(&b':') {
        return None;
    }
    j = skip_spaces(text, j + 1);
    let scheme = ["basic", "bearer"].iter().find(|s| {
        text.len() >= j + s.len() && text[j..j + s.len()].eq_ignore_ascii_case(s.as_bytes())
    })?;
    j += scheme.len();
    let spaces = run(text, j, is_space);
    if spaces == 0 {
        return None;
    }
    j += spaces;
    let secret = run(text, j, |b| !is_space(b));
    (secret > 0).then_some((j, j + secret))
}

const SECRET_KEYS: &[&str] = &[
    "password",
    "passwd",
    "pwd",
    "token",
    "access_token",
    "api_key",
    "api-key",
    "apikey",
    "secret",
];

/// `password=<secret>` (and the other keys) → end of the prefix and secret.
fn match_key_value(text: &[u8], i: usize) -> Option<(usize, usize)> {
    for key in SECRET_KEYS {
        if !word_at(text, i, key) {
            continue;
        }
        let mut j = skip_spaces(text, i + key.len());
        if !matches!(text.get(j), Some(b'=') | Some(b':')) {
            continue;
        }
        j = skip_spaces(text, j + 1);
        let secret = run(text, j, |b| !is_space(b) && b != b'&' && b != b';');
        if secret > 0 {
            return Some((j, j + secret));
        }
    }
    None
}

/// `scheme://user:<password>@` → start and end of the password.
fn match_dsn(text: &[u8], i: usize) -> Option<(usize, usize)> {
    for scheme in ["mongodb", "postgresql", "postgres", "mysql", "redis"] {
        if !word_at(text, i, scheme) {
            continue;
        }
        let mut j = i + scheme.len();
        if text.len() < j + 3 || &text[j..j + 3] != b"://" {
            continue;
        }
        j += 3;
        let user = run(text, j, |b| b != b':' && b != b'/' && !is_space(b));
        if user == 0 || text.get(j + user) != Some(&b':') {
            continue;
        }
        let start = j + user + 1;
        let pass = run(text, start, |b| b != b'@' && b != b'/' && !is_space(b));
        if pass > 0 && text.get(start + pass) == Some(&b'@') {
            return Some((start, start + pass));
        }
    }
    None
}

fn jwt_char(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'_' || b == b'-'
}

/// A JWT (`eyJ….eyJ….sig`) → its start and end.
fn match_jwt(text: &[u8], i: usize) -> Option<(usize, usize)> {
    if i > 0 && is_word(text[i - 1]) {
        return None;
    }
    let mut j = i;
    for (index, needs_eyj) in [true, true, false].iter().enumerate() {
        if *needs_eyj {
            if text.len() < j + 3 || &text[j..j + 3] != b"eyJ" {
                return None;
            }
            j += 3;
        }
        let mut len = run(text, j, jwt_char);
        if index == 2 {
            // Trailing \b: the token must end on a word character.
            while len > 0 && text[j + len - 1] == b'-' {
                len -= 1;
            }
        }
        if len < 10 {
            return None;
        }
        j += len;
        if index < 2 {
            if text.get(j) != Some(&b'.') {
                return None;
            }
            j += 1;
        }
    }
    Some((i, j))
}

/// Python `redact_sensitive_text`: credentials in HTTP headers, form fields,
/// database URLs and JWTs become `[REDACTED]`.
pub fn redact_sensitive_text(text: &str) -> String {
    let bytes = text.as_bytes();
    let mut out = String::with_capacity(text.len());
    let mut copied = 0;
    let mut i = 0;
    while i < bytes.len() {
        let found = match_authorization(bytes, i)
            .or_else(|| match_key_value(bytes, i))
            .or_else(|| match_dsn(bytes, i))
            .or_else(|| match_jwt(bytes, i));
        match found {
            // Every boundary is an ASCII byte, so slicing stays on chars.
            Some((start, end)) => {
                out.push_str(&text[copied..start]);
                out.push_str(REDACTED_SECRET);
                copied = end;
                i = end.max(i + 1);
            }
            None => i += 1,
        }
    }
    out.push_str(&text[copied..]);
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn normalize_collapses_and_cuts() {
        assert_eq!(
            normalize_text("  GET /\r\n\r\nHost:  x \u{0}\u{1}y ", 0),
            "GET / Host: x y"
        );
        assert_eq!(normalize_text("abcdef", 4), "abc…");
        assert_eq!(normalize_text("ab   cdef", 4), "ab…");
        assert_eq!(bytes_to_text_preview(b"hi\xff\xfethere", 100), "hithere");
    }

    #[test]
    fn printable_heuristic() {
        assert!(is_printable_payload(b"GET / HTTP/1.1\r\n"));
        assert!(!is_printable_payload(b"short"));
        assert!(!is_printable_payload(&[0u8; 64]));
        assert_eq!(hex_preview(&[0xde, 0xad, 0xbe], 2), "dead");
    }

    #[test]
    fn redaction_matches_python_patterns() {
        assert_eq!(
            redact_sensitive_text("GET / Authorization: Bearer abc.def Host: x"),
            "GET / Authorization: Bearer [REDACTED] Host: x"
        );
        assert_eq!(
            redact_sensitive_text("user=a&password=hunter2&next=1"),
            "user=a&password=[REDACTED]&next=1"
        );
        assert_eq!(
            redact_sensitive_text("API-KEY: k1; x"),
            "API-KEY: [REDACTED]; x"
        );
        assert_eq!(redact_sensitive_text("mytoken=abc"), "mytoken=abc");
        assert_eq!(
            redact_sensitive_text("postgres://bob:s3cret@db/x"),
            "postgres://bob:[REDACTED]@db/x"
        );
        let jwt = "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.abcdefghijklmnop";
        assert_eq!(
            redact_sensitive_text(&format!("t {jwt} ok")),
            "t [REDACTED] ok"
        );
        assert_eq!(redact_sensitive_text("nothing here ñ"), "nothing here ñ");
    }
}
