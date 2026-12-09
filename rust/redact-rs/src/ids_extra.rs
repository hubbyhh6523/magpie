//! Port of `internal/redact/ids.go`, excluding `nameWords`, which lives in
//! `crate::predicates`.
//!
//! UNCERTAIN: `key_phrase` uses lossy UTF-8 decoding when its 24-byte
//! look-behind cuts a code point. Rust and Go can group malformed sequence
//! bytes differently into replacement characters; ASCII credential phrases
//! retain their original byte-boundary behavior.

use crate::engine::{BY_KNOWN, BY_MODEL, BY_RULE, BY_WORD, BY_YOURS, Span};
use crate::model_merge::{UUID_RE, word_byte};
use crate::predicates::{go_to_lower, name_words};
use crate::rules_data::ALNUM;

fn remove_for_id(s: &str, f: &Span) -> bool {
    if f.by == BY_WORD || f.by == BY_YOURS {
        return false;
    }
    let (l, r, ok) = id_around(s, f.start, f.end);
    if !ok {
        return false;
    }
    if f.start > l || f.end < r {
        return true; // A piece of an id.
    }
    let id = s.get(l..r).unwrap_or("");
    match f.by {
        BY_KNOWN => {
            // Masked before as what it is in full: a credential. Not an
            // element token.
            element_token(s, l, r)
        }
        BY_MODEL => {
            // A key the model found in prose; never a UUID or an element
            // token, nor a non-credential field's value or a field's name.
            f.kind != "SECRET"
                || UUID_RE.is_match(id)
                || element_token(s, l, r)
                || !field_words(s, l).is_empty() && !credential_field(s, l)
                || name_of_field(s, l, r)
        }
        BY_RULE => match f.kind.as_str() {
            "PASSWORD" | "API_KEY" | "TOKEN" | "PRIVATE_KEY" => false,
            "WALLET_KEY" => {
                // Taken only after a key's name: 64 hex digits after
                // --private-key are the key, not an id.
                false
            }
            "SECRET" => {
                // A short digest after a key's name in a sentence is that
                // key; in a field, it is a long id.
                if digest_shaped(id) && field_words(s, l).is_empty() {
                    return false;
                }
                !credential_field(s, l)
            }
            _ => true,
        },
        _ => true,
    }
}

/// noIDs is `found` without what is in an id of `s`, except for what the
/// user chose and the credentials named for one.
pub fn no_ids(s: &str, mut found: Vec<Span>) -> Vec<Span> {
    found.retain(|f| !remove_for_id(s, f));
    found
}

/// idAround is the id that `s[a:b]` is in, or is. The returned indices are
/// UTF-8 byte indices. Invalid windows and spans reaching past an id return
/// `ok == false`.
pub fn id_around(s: &str, a: usize, b: usize) -> (usize, usize, bool) {
    let bytes = s.as_bytes();
    if a > b || b > bytes.len() {
        return (0, 0, false);
    }
    if element_token(s, a, b) {
        return (a, b, true);
    }
    let (mut l, mut r) = (a, b);
    while l > 0 && hex_or_hyphen(bytes[l - 1]) {
        l -= 1;
    }
    while r < bytes.len() && hex_or_hyphen(bytes[r]) {
        r += 1;
    }
    while l < r && bytes[l] == b'-' {
        l += 1;
    }
    while r > l && bytes[r - 1] == b'-' {
        r -= 1;
    }
    if a < l || b > r || bytes[l..r].iter().any(|&c| c > 0x7f || !hex_or_hyphen(c)) {
        return (0, 0, false);
    }
    let id = std::str::from_utf8(&bytes[l..r]).unwrap_or("");
    if !id_shaped(id) {
        return (0, 0, false);
    }
    // A short digest is a word of its own, not the hex end of a longer one.
    if digest_shaped(id)
        && (l > 0 && word_byte(bytes[l - 1]) || r < bytes.len() && word_byte(bytes[r]))
    {
        return (0, 0, false);
    }
    (l, r, true)
}

/// nameOfField says `s[l:r]` is a field's name, not its value.
pub fn name_of_field(s: &str, l: usize, r: usize) -> bool {
    let bytes = s.as_bytes();
    if l > r || r > bytes.len() || l == 0 || bytes[l - 1] != b'"' {
        return false;
    }
    let mut i = r;
    if i < bytes.len() && bytes[i] == b'\\' {
        i += 1;
    }
    if i >= bytes.len() || bytes[i] != b'"' {
        return false;
    }
    i += 1;
    while i < bytes.len() && matches!(bytes[i], b' ' | b'\t') {
        i += 1;
    }
    i < bytes.len() && bytes[i] == b':'
}

/// elementToken says `s[a:b]` is an element token, or its snapshot's part.
pub fn element_token(s: &str, a: usize, b: usize) -> bool {
    let bytes = s.as_bytes();
    if a > b || b > bytes.len() || b - a < 9 || bytes[a] != b's' || a > 0 && word_byte(bytes[a - 1])
    {
        return false;
    }
    for &c in &bytes[a + 1..a + 9] {
        if !(c.is_ascii_digit() || (b'a'..=b'f').contains(&c)) {
            return false;
        }
    }
    let mut end = a + 9;
    if end < bytes.len() && bytes[end] == b':' {
        let mut i = end + 1;
        while i < bytes.len() && bytes[i].is_ascii_digit() {
            i += 1;
        }
        if i == end + 1 {
            return false; // A colon and no index.
        }
        end = i;
    }
    if b != a + 9 && b != end || end < bytes.len() && word_byte(bytes[end]) {
        return false;
    }
    end > a + 9 || element_field(&field_words(s, a))
}

/// elementField recognizes exactly cua-driver's `element_token` field name.
pub fn element_field(words: &[String]) -> bool {
    words.len() == 2 && words[0] == "element" && words[1] == "token"
}

pub fn hex_or_hyphen(c: u8) -> bool {
    c == b'-' || c.is_ascii_digit() || (b'a'..=b'f').contains(&c) || (b'A'..=b'F').contains(&c)
}

/// idShaped says `v`, hex digits and hyphens, is a UUID, a long unhyphenated
/// id, or a shorter digest.
pub fn id_shaped(v: &str) -> bool {
    UUID_RE.is_match(v) || v.len() >= 32 && !v.contains('-') || digest_shaped(v)
}

/// digestShaped says `v` is a hash's hex digits short of 32.
pub fn digest_shaped(v: &str) -> bool {
    if v.len() < 16 || v.len() >= 32 {
        return false;
    }
    let (mut lower, mut upper, mut digits) = (0usize, 0usize, 0usize);
    for c in v.bytes() {
        match c {
            b'0'..=b'9' => digits += 1,
            b'a'..=b'f' => lower += 1,
            b'A'..=b'F' => upper += 1,
            _ => return false,
        }
    }
    // A hash's digits are random: two letters among digits are usually an
    // IBAN's or a code's, not a hash's.
    let letters = lower + upper;
    let minimum = (3usize).max(v.len() / 8);
    (lower == 0 || upper == 0) && letters >= minimum && digits >= minimum
}

/// credentialField says the field whose value starts at `s[at]` is named for
/// a credential, rather than an id, cursor, request, digest, or element token.
pub fn credential_field(s: &str, at: usize) -> bool {
    let words = field_words(s, at);
    if words.len() == 1 && words[0] == "key" && key_phrase(s, at) {
        return true; // api key: …, Secret Key = …
    }
    if words.len() < 2 && (words.is_empty() || words[0] == "key") || element_field(&words) {
        return false;
    }
    match words[words.len() - 1].as_str() {
        "id" | "ids" | "uuid" | "guid" => return false,
        _ => {}
    }
    for word in &words {
        match word.as_str() {
            "page" | "next" | "cursor" | "continuation" | "csrf" | "xsrf" | "trace"
            | "request" | "idempotency" | "sync" | "nonce" | "hash" | "digest"
            | "checksum" | "sha" | "fingerprint" | "etag" |
            // A key for finding data, not for getting in.
            "cache" | "commit" | "object" | "blob" | "file" | "content" | "revision"
            | "rev" | "partition" | "shard" | "bucket" | "dedup" | "dedupe" | "lookup"
            | "row" | "sort" => return false,
            _ => {}
        }
    }
    true
}

/// keyPhrase says the bare key whose value starts at `s[at]` is the second
/// word of a credential's name in words.
pub fn key_phrase(s: &str, at: usize) -> bool {
    if at > s.len() {
        return false;
    }
    let start = at.saturating_sub(24);
    let raw = String::from_utf8_lossy(&s.as_bytes()[start..at]);
    let before = go_to_lower(raw.as_ref());
    let Some(i) = before.rfind("key") else {
        return false;
    };
    let before = before[..i].trim_end_matches(' ');
    for word in [
        "api", "access", "secret", "private", "signing", "license", "licence",
    ] {
        if before.ends_with(word)
            && (before.len() == word.len()
                || !word_byte(before.as_bytes()[before.len() - word.len() - 1]))
        {
            return true;
        }
    }
    false
}

/// fieldWords are the lower-case words of the field name whose value starts
/// at `s[at]`, or an empty vector where no field name precedes it.
pub fn field_words(s: &str, at: usize) -> Vec<String> {
    let bytes = s.as_bytes();
    if at > bytes.len() {
        return Vec::new();
    }
    let mut i = at;
    while i > 0 && b" \t\"'\\".contains(&bytes[i - 1]) {
        i -= 1;
    }
    if i == 0 || !matches!(bytes[i - 1], b':' | b'=') {
        return Vec::new();
    }
    i -= 1;
    while i > 0 && b" \t\"'\\".contains(&bytes[i - 1]) {
        i -= 1;
    }
    let mut j = i;
    while j > 0 && (ALNUM.as_bytes().contains(&bytes[j - 1]) || b"_.-".contains(&bytes[j - 1])) {
        j -= 1;
    }
    // The accepted field-name bytes are ASCII, hence this window is UTF-8.
    name_words(std::str::from_utf8(&bytes[j..i]).unwrap_or(""))
}
