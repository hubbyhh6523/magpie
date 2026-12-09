//! The Rust port of `internal/redact/`.
//!
//! Replace each `unimplemented!` with the port of the source function. Return `Err` where
//! the source throws or raises: the caller gets an error there too. After changing a
//! signature, run `rust-anything refresh` to regenerate the bindings. `rust-anything diff` checks
//! behavior against what the source recorded.

#![forbid(unsafe_code)]

use std::sync::LazyLock;

use regex::Regex;
use serde_json::{Value, json};

/// Go's `strings.ToUpper` per rune: Unicode's simple mapping, so a rune whose
/// full mapping is more than one rune (ß, ﬁ) stays as it is.
fn go_upper(c: char) -> char {
    let mut it = c.to_uppercase();
    match (it.next(), it.next()) {
        (Some(f), None) => f,
        _ => c,
    }
}

/// Go's `strings.ToLower` per rune: İ's simple mapping is i; other runes whose
/// full mapping is more than one rune stay as they are.
fn go_lower(c: char) -> char {
    if c == '\u{130}' {
        return 'i';
    }
    let mut it = c.to_lowercase();
    match (it.next(), it.next()) {
        (Some(f), None) => f,
        _ => c,
    }
}

fn go_to_upper(s: &str) -> String {
    s.chars().map(go_upper).collect()
}

fn go_to_lower(s: &str) -> String {
    s.chars().map(go_lower).collect()
}

/// Go's `strings.TrimSpace`.
fn go_trim(s: &str) -> &str {
    s.trim()
}

const MAX_KIND: usize = 24;
const CUSTOM_KIND: &str = "CUSTOM";
const MAX_RULES: usize = 32;
const MIN_PREFIX: usize = 3;
const MAX_PREFIX: usize = 64;
const MAX_REGEX: usize = 300;
const PREFIX_TAIL: &str = "[A-Za-z0-9_\\-]{8,}";

/// Port of `RuleKind` (`internal/redact/rules.go:39`).
pub fn rule_kind(kind: String) -> Result<String, String> {
    let mut b = String::new();
    for r in go_to_upper(go_trim(&kind)).chars() {
        match r {
            'A'..='Z' | '0'..='9' | '_' => b.push(r),
            ' ' | '-' | '.' => b.push('_'),
            _ => {}
        }
    }
    let mut k = b.trim_matches('_').to_string();
    if k.is_empty() {
        return Ok(CUSTOM_KIND.to_string());
    }
    let first = k.as_bytes()[0];
    if !first.is_ascii_uppercase() {
        k = format!("{CUSTOM_KIND}_{k}");
    }
    if k.len() > MAX_KIND {
        k = k[..MAX_KIND].trim_end_matches('_').to_string();
    }
    Ok(k)
}

/// Port of `KindName` (`internal/redact/rules.go:64`).
pub fn kind_name(k: String) -> Result<bool, String> {
    Ok(!k.is_empty() && rule_kind(k.clone())? == k)
}

/// Port of `HasPlaceholder` (`internal/redact/redact.go:341`).
pub fn has_placeholder(s: String) -> Result<bool, String> {
    static PLACEHOLDER_RE: LazyLock<Regex> = LazyLock::new(|| {
        Regex::new(r"\{\{[A-Z][A-Z0-9_]*_[a-z2-7]{8}\}\}").expect("placeholderRe")
    });
    Ok(s.contains("{{") && PLACEHOLDER_RE.is_match(&s))
}

/// Port of `SecretName` (`internal/redact/scrub.go:30`).
pub fn secret_name(name: String) -> Result<bool, String> {
    static SECRET_NAME_RE: LazyLock<Regex> = LazyLock::new(|| {
        Regex::new(r"(?i)password|passwd|passphrase|secret|token|api[_-]?key|access[_-]?key|private[_-]?key|priv[_-]?key|credential|authori[sz]ation|cookie|^key$|^pass$|_pass$")
            .expect("secretName")
    });
    let n = go_to_lower(&name);
    Ok(SECRET_NAME_RE.is_match(&n) && !n.ends_with("tokens") && !n.ends_with("token_count"))
}

/// Go's `strings.FieldsFunc` with the separator runes of SecretHeader.
fn go_fields_func(s: &str) -> Vec<String> {
    let sep = |r: char| r == '-' || r == '_' || r == '.';
    let mut out = Vec::new();
    let mut cur = String::new();
    for c in s.chars() {
        if sep(c) {
            if !cur.is_empty() {
                out.push(std::mem::take(&mut cur));
            }
        } else {
            cur.push(c);
        }
    }
    if !cur.is_empty() {
        out.push(cur);
    }
    out
}

/// Port of `SecretHeader` (`internal/redact/scrub.go:159`).
pub fn secret_header(name: String) -> Result<bool, String> {
    let n = go_to_lower(&name);
    let words = go_fields_func(&n);
    let mut kept: Vec<String> = Vec::new();
    for (i, w) in words.iter().enumerate() {
        match w.as_str() {
            "authorization" | "authorisation" | "auth" | "cookie" | "token" | "secret"
            | "password" | "passwd" | "pass" | "credential" | "credentials" | "signature"
            | "apikey" | "csrf" | "xsrf" => return Ok(true),
            "key" => {
                if i == 0
                    || !matches!(
                        words[i - 1].as_str(),
                        "idempotency" | "cache" | "public" | "sort" | "partition"
                    )
                {
                    return Ok(true);
                }
            }
            "tokens" => continue,
            _ => {}
        }
        for end in ["token", "secret", "cookie", "apikey", "password"] {
            if w.ends_with(end) {
                return Ok(true);
            }
        }
        kept.push(w.clone());
    }
    secret_name(kept.join("-"))
}

/// The kinds the rules find personal data under (kindCats' keys), plus the
/// model's own, at the commit the port was recorded from.
static KIND_CATS: &[&str] = &[
    "ACCOUNT",
    "ADDRESS",
    "BANK_CARD",
    "BIRTHDAY",
    "BUCKET",
    "EMAIL",
    "HOSTNAME",
    "IBAN",
    "ID_CARD",
    "IP",
    "MAC",
    "PASSPORT",
    "PERSON",
    "PHONE",
    "SERIAL",
    "SSN",
    "USERNAME",
];

/// Port of `Hint` (`internal/redact/redact.go:943`).
pub fn hint(kind: String, v: String) -> Result<Value, String> {
    let n = v.chars().count() as i64;
    if n < 2 {
        return Ok(json!(["", n]));
    }
    let mut k = 1usize;
    if !KIND_CATS.contains(&kind.as_str()) && kind != "TERM" && n >= 16 {
        let mut k2 = 0usize;
        for c in v.chars() {
            if k2 >= 4 || !"abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ-_".contains(c) {
                break;
            }
            k2 += 1;
            if c == '-' || c == '_' {
                break;
            }
        }
        k = k2.max(1);
    }
    let head: String = v.chars().take(k).collect();
    Ok(json!([head, n]))
}

/// Go's `%q` of a string: double quotes around it, the escapes of
/// strconv.Quote.
fn go_quote(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 2);
    out.push('"');
    for c in s.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\u{07}' => out.push_str("\\a"),
            '\u{08}' => out.push_str("\\b"),
            '\u{0c}' => out.push_str("\\f"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            '\u{0b}' => out.push_str("\\v"),
            c if (c as u32) < 0x20 || c as u32 == 0x7f => {
                out.push_str(&format!("\\x{:02x}", c as u32))
            }
            c if c.is_control() => {
                let u = c as u32;
                if u < 0x10000 {
                    out.push_str(&format!("\\u{:04x}", u));
                } else {
                    out.push_str(&format!("\\U{:08x}", u));
                }
            }
            c => out.push(c),
        }
    }
    out.push('"');
    out
}

/// Port of `CheckRules` (`internal/redact/rules.go:70`).
pub fn check_rules(r#in: Vec<Value>) -> Result<Value, String> {
    let mut out: Vec<(String, String, String)> = Vec::new();
    for item in &r#in {
        let kind0 = item.get("kind").and_then(Value::as_str).unwrap_or("");
        let prefix0 = item.get("prefix").and_then(Value::as_str).unwrap_or("");
        let regex0 = item.get("regex").and_then(Value::as_str).unwrap_or("");
        let prefix = go_trim(prefix0).to_string();
        let regex_ = go_trim(regex0).to_string();
        if prefix.is_empty() && regex_.is_empty() {
            continue;
        }
        let kind = rule_kind(kind0.to_string())?;
        if !prefix.is_empty() && !regex_.is_empty() {
            return Err(format!(
                "a masking rule has a prefix or a regular expression, not both: {kind}"
            ));
        }
        if !prefix.is_empty() && (prefix.len() < MIN_PREFIX || prefix.len() > MAX_PREFIX) {
            return Err(format!(
                "a masking rule's prefix is {MIN_PREFIX} to {MAX_PREFIX} characters long, not {}",
                go_quote(&prefix)
            ));
        }
        if regex_.len() > MAX_REGEX {
            return Err(format!(
                "a masking rule's regular expression is at most {MAX_REGEX} characters long"
            ));
        }
        let pat = if !prefix.is_empty() {
            format!("{}{}", regex::escape(&prefix), PREFIX_TAIL)
        } else {
            regex_.clone()
        };
        let re = match Regex::new(&pat) {
            Ok(r) => r,
            Err(e) => {
                return Err(format!(
                    "the masking rule {kind} has a regular expression that doesn't work: {e}"
                ));
            }
        };
        if re.is_match("") {
            return Err(format!(
                "the masking rule {kind} matches nothing at all, so it would mask everywhere: {regex_}"
            ));
        }
        let entry = (kind, prefix, regex_);
        if !out.contains(&entry) {
            out.push(entry);
        }
    }
    if out.len() > MAX_RULES {
        return Err(format!(
            "at most {MAX_RULES} masking rules, not {}",
            out.len()
        ));
    }
    // Go returns the nil slice as JSON null; an empty one as [].
    if out.is_empty() {
        return Ok(Value::Null);
    }
    Ok(Value::Array(
        out.iter()
            .map(|(k, p, r)| {
                let mut m = serde_json::Map::new();
                m.insert("kind".to_string(), json!(k));
                if !p.is_empty() {
                    m.insert("prefix".to_string(), json!(p));
                }
                if !r.is_empty() {
                    m.insert("regex".to_string(), json!(r));
                }
                Value::Object(m)
            })
            .collect(),
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn go_case_mapping_traps() {
        assert_eq!(go_to_upper("ß"), "ß");
        assert_eq!(go_to_upper("ﬁ"), "ﬁ");
        assert_eq!(go_to_lower("İ"), "i");
        assert_eq!(go_to_upper("σ"), "Σ");
        assert_eq!(go_to_upper("ı"), "I");
    }

    #[test]
    fn rule_kind_basics() {
        assert_eq!(rule_kind("".into()).unwrap(), "CUSTOM");
        assert_eq!(rule_kind("api key".into()).unwrap(), "API_KEY");
        assert_eq!(rule_kind("9x".into()).unwrap(), "CUSTOM_9X");
        assert_eq!(rule_kind(" straße ".into()).unwrap(), "STRAE");
    }

    #[test]
    fn secret_header_basics() {
        assert!(secret_header("Authorization".into()).unwrap());
        assert!(secret_header("x-api-key".into()).unwrap());
        assert!(!secret_header("Idempotency-Key".into()).unwrap());
        assert!(!secret_header("x-ratelimit-remaining-tokens".into()).unwrap());
    }

    #[test]
    fn hint_basics() {
        assert_eq!(hint("SECRET".into(), "x".into()).unwrap(), json!(["", 1]));
        assert_eq!(
            hint("SECRET".into(), "sk-proj-abcdefghij".into()).unwrap(),
            json!(["sk-", 18])
        );
        assert_eq!(
            hint("PHONE".into(), "12345678901".into()).unwrap(),
            json!(["1", 11])
        );
    }
}

/// `rule_kind_str` is `rule_kind` for the &str callers of the engine.
pub fn rule_kind_str(kind: &str) -> String {
    rule_kind(kind.to_string()).unwrap_or_default()
}

/// `hint_pair` is `hint` as the (head, n) pair the engine uses.
pub fn hint_pair(kind: &str, v: &str) -> (String, i64) {
    match hint(kind.to_string(), v.to_string()) {
        Ok(serde_json::Value::Array(a)) => {
            let head = a.first().and_then(|x| x.as_str()).unwrap_or("").to_string();
            let n = a.get(1).and_then(|x| x.as_i64()).unwrap_or(0);
            (head, n)
        }
        _ => (String::new(), v.chars().count() as i64),
    }
}
