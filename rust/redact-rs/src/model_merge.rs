//! Model-result merging and supporting predicates, translated from
//! `internal/redact/model.go`, `linkkey.go`, and the model-dependent parts of
//! `zhname.go`.
//!
//! UNCERTAIN: Go RE2's `\d`, `\s`, `\w`, and `\b` are ASCII-oriented, while
//! Rust `regex` gives them Unicode semantics by default. The Go expressions are
//! deliberately preserved byte-for-byte rather than rewritten.
//! UNCERTAIN: Go and Rust may use different Unicode versions. Rust `char`
//! predicates also expose derived properties where Go asks for general
//! categories (`IsLetter`, `IsDigit`, and `IsUpper`); `\p{Han}` and `\p{P}`
//! are used for the two categories that `char` does not expose.
//! UNCERTAIN: Go strings can contain invalid UTF-8 but Rust `&str` cannot.
//! Byte offsets and invalid-window decoding otherwise follow Go; model values
//! retain the explicit `utf8.ValidString` check before they are accepted.

use crate::re_utils::go_regex;
use std::collections::HashSet;
use std::sync::LazyLock;

use regex::Regex;

use crate::engine::{BY_MODEL, CAT_PERSONAL, Options, Span};
use crate::predicates::{
    amount_or_count, ends_any, go_to_lower, id_word_before, in_userinfo, is_ascii, is_space,
    real_email, starts_any, thing_named, tron_address, version_value,
};
use crate::rules_data::{ALNUM, DIGITS};

fn window(s: &str, a: usize, b: usize) -> &[u8] {
    s.as_bytes().get(a..b).unwrap_or(&[])
}

fn str_window(s: &str, a: usize, b: usize) -> Option<&str> {
    std::str::from_utf8(s.as_bytes().get(a..b)?).ok()
}

/// Decode one rune as Go's `utf8.DecodeRuneInString`: bad input consumes one byte.
fn decode_first(bytes: &[u8]) -> (char, usize) {
    if bytes.is_empty() {
        return ('\u{fffd}', 0);
    }
    if bytes[0] < 0x80 {
        return (bytes[0] as char, 1);
    }
    for n in 2..=4.min(bytes.len()) {
        if let Ok(text) = std::str::from_utf8(&bytes[..n]) {
            let mut chars = text.chars();
            if let (Some(c), None) = (chars.next(), chars.next()) {
                return (c, n);
            }
        }
    }
    ('\u{fffd}', 1)
}

/// Decode the last rune as Go's `utf8.DecodeLastRuneInString`.
fn decode_last(bytes: &[u8]) -> (char, usize) {
    if bytes.is_empty() {
        return ('\u{fffd}', 0);
    }
    if bytes[bytes.len() - 1] < 0x80 {
        return (bytes[bytes.len() - 1] as char, 1);
    }
    let first = bytes.len().saturating_sub(4);
    for start in (first..bytes.len()).rev() {
        if let Ok(text) = std::str::from_utf8(&bytes[start..]) {
            let mut chars = text.chars();
            if let (Some(c), None) = (chars.next(), chars.next()) {
                return (c, bytes.len() - start);
            }
        }
    }
    ('\u{fffd}', 1)
}

fn go_string_bytes(bytes: &[u8]) -> String {
    let mut out = String::new();
    let mut i = 0;
    while i < bytes.len() {
        let (r, n) = decode_first(&bytes[i..]);
        out.push(r);
        i += n.max(1);
    }
    out
}

fn go_to_lower_bytes(bytes: &[u8]) -> String {
    go_to_lower(&go_string_bytes(bytes))
}

fn find_bytes_from(haystack: &[u8], needle: &[u8], from: usize) -> Option<usize> {
    if from > haystack.len() {
        return None;
    }
    if needle.is_empty() {
        return Some(from);
    }
    haystack[from..]
        .windows(needle.len())
        .position(|part| part == needle)
        .map(|i| i + from)
}

fn rfind_byte(haystack: &[u8], byte: u8) -> Option<usize> {
    haystack.iter().rposition(|&c| c == byte)
}

fn trim_byte_start<'a>(mut s: &'a [u8], cutset: &[u8]) -> &'a [u8] {
    while !s.is_empty() && cutset.contains(&s[0]) {
        s = &s[1..];
    }
    s
}

fn trim_byte_end<'a>(mut s: &'a [u8], cutset: &[u8]) -> &'a [u8] {
    while !s.is_empty() && cutset.contains(&s[s.len() - 1]) {
        s = &s[..s.len() - 1];
    }
    s
}

fn trim_rune_cutset_end_bytes<'a>(mut bytes: &'a [u8], cutset: &str) -> &'a [u8] {
    while !bytes.is_empty() {
        let (r, n) = decode_last(bytes);
        if !cutset.contains(r) {
            break;
        }
        bytes = &bytes[..bytes.len() - n.max(1)];
    }
    bytes
}

fn fields_func<F>(s: &str, mut separator: F) -> Vec<&str>
where
    F: FnMut(char) -> bool,
{
    s.split(|c| separator(c))
        .filter(|part| !part.is_empty())
        .collect()
}

static HAN_RE: LazyLock<Regex> = LazyLock::new(|| go_regex(r"^\p{Han}$").expect("Han"));
static PUNCT_RE: LazyLock<Regex> = LazyLock::new(|| go_regex(r"^\p{P}$").expect("punctuation"));

fn is_han(r: char) -> bool {
    let mut buf = [0; 4];
    HAN_RE.is_match(r.encode_utf8(&mut buf))
}

fn is_punct(r: char) -> bool {
    let mut buf = [0; 4];
    PUNCT_RE.is_match(r.encode_utf8(&mut buf))
}

/// The model labels mapped to placeholder kinds (`modelKinds`).
pub const MODEL_KINDS: &[(&str, &str)] = &[
    ("private_person", "PERSON"),
    ("private_address", "ADDRESS"),
    ("private_phone", "PHONE"),
    ("private_email", "EMAIL"),
    ("account_number", "ACCOUNT"),
    ("secret", "SECRET"),
];

pub fn model_kind(label: &str) -> &'static str {
    MODEL_KINDS
        .iter()
        .find_map(|&(name, kind)| (name == label).then_some(kind))
        .unwrap_or("")
}

pub fn model_cat(kind: &str) -> &'static str {
    if kind == "SECRET" { "" } else { CAT_PERSONAL }
}

/// Merge the model's recorded finds for `s`; the model itself is run on the Go side.
pub fn model_spans(s: &str, o: &Options) -> Vec<Span> {
    if !o.model_present || !o.covers(CAT_PERSONAL) && o.found.get(s).map_or(true, Vec::is_empty) {
        return Vec::new();
    }
    let found = o.found.get(s).map(Vec::as_slice).unwrap_or(&[]);
    let bytes = s.as_bytes();
    let mut out = Vec::new();
    for f in found {
        if f.start < 0 || f.end > s.len() as isize || f.start >= f.end {
            continue;
        }
        let kind = model_kind(&f.label);
        if f.label == "private_url" && o.secrets {
            out.extend(link_keys(s, f.start as usize, f.end as usize, f.score));
            continue;
        }
        if kind.is_empty() || !o.covers(model_cat(kind)) {
            continue;
        }
        let (mut a, mut b) = (f.start as usize, f.end as usize);
        if kind == "SECRET" {
            if let Some(k) = window(s, a, b)
                .windows(3)
                .rposition(|part| part == b"\":\"")
            {
                a += k + 3;
            }
        }
        let edge: fn(u8) -> bool = if kind == "SECRET" {
            is_space
        } else {
            delimiter
        };
        while a < b && edge(bytes[a]) {
            a += 1;
        }
        while b > a && edge(bytes[b - 1]) {
            b -= 1;
        }
        if kind == "PERSON" {
            (a, b) = zh_trim(s, a, b);
        }
        let accepted = a < b
            && str_window(s, a, b).is_some_and(|v| {
                model_takes(kind, v)
                    && model_fits(s, a, b, kind, o.args)
                    && !(kind == "PERSON" && zh_word_not_name(s, a, b))
            });
        if accepted {
            out.push(Span {
                start: a,
                end: b,
                kind: kind.to_string(),
                by: BY_MODEL,
                score: f.score,
                bare: false,
            });
        } else if kind == "SECRET" && a < b {
            out.extend(link_keys(s, a, b, f.score));
        }
    }
    if o.covers(CAT_PERSONAL) {
        let person: Vec<Span> = out
            .iter()
            .filter(|f| f.kind == "PERSON")
            .map(|f| Span {
                start: f.start,
                end: f.end,
                kind: "PERSON".to_string(),
                by: f.by,
                score: f.score,
                bare: f.bare,
            })
            .collect();
        out.extend(zh_name_spans(s, &person, o.names_by_model));
    }
    out
}

fn delimiter(c: u8) -> bool {
    is_space(c) || b"\"',;:".contains(&c)
}

pub fn model_takes(kind: &str, v: &str) -> bool {
    if HEX_LITERAL.is_match(v) {
        return false;
    }
    match kind {
        "SECRET" => v.len() >= 8 && !made_id(v) && !names_thing(v) && !version_value(v),
        "PERSON" => {
            v.chars().count() >= 2 && v.chars().any(|c| c.is_alphabetic()) && !snake_word(v)
        }
        "ACCOUNT" => !made_id(v),
        "EMAIL" => v.contains('@') && real_email(v),
        _ => true,
    }
}

fn snake_word(v: &str) -> bool {
    if !v.contains('_') || v.trim_matches('_').is_empty() {
        return false;
    }
    v.bytes()
        .all(|c| c == b'_' || c.is_ascii_alphabetic() || c.is_ascii_digit())
}

fn names_thing(mut v: &str) -> bool {
    if let Some((u, n)) = v.split_once(':') {
        if !n.is_empty() && n.trim_matches(|c| DIGITS.contains(c)).is_empty() {
            v = u;
        }
    }
    if UUID_RE.is_match(v)
        || DIGEST_RE.is_match(v)
        || SRI_RE.is_match(v)
        || SLUG_RE.is_match(v)
        || FILE_NAME_RE.is_match(v)
        || model_name(v)
    {
        return true;
    }
    !v.contains([' ', '\t', '\n'])
        && (v.starts_with('/')
            || v.starts_with("~/")
            || v.starts_with("./")
            || v.starts_with("../")
            || v.len() > 3 && v.as_bytes()[1] == b':' && v.as_bytes()[2] == b'\\')
}

fn model_name(v: &str) -> bool {
    if !DASHED_RE.is_match(v) {
        return false;
    }
    if DATE_IN.is_match(v) {
        return true;
    }
    v.split('-').any(|part| SIZE_PART_RE.is_match(part))
}

static DASHED_RE: LazyLock<Regex> =
    LazyLock::new(|| go_regex(r"^[a-z][a-z0-9.]*(?:-[a-z0-9.]+)+$").expect("dashedRe"));
static SIZE_PART_RE: LazyLock<Regex> =
    LazyLock::new(|| go_regex(r"^(?:\d+x)?\d+(?:\.\d+)?[bkm]$|^20\d{6}$").expect("sizePartRe"));
static DATE_IN: LazyLock<Regex> =
    LazyLock::new(|| go_regex(r"(?:^|-)20\d\d-[01]\d-[0-3]\d(?:-|$)").expect("dateIn"));

pub static UUID_RE: LazyLock<Regex> = LazyLock::new(|| {
    go_regex(r"^(?i)[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$").expect("uuidRe")
});
static SLUG_RE: LazyLock<Regex> =
    LazyLock::new(|| go_regex(r"^[a-z0-9][a-z0-9._@-]*(?:/[a-z0-9._@-]+)+$").expect("slugRe"));
static FILE_NAME_RE: LazyLock<Regex> = LazyLock::new(|| {
    go_regex(r"^[a-z0-9][a-z0-9_-]*(?:\.[a-z0-9_-]+)*\.[a-z][a-z0-9]{0,4}$").expect("fileNameRe")
});
static DIGEST_RE: LazyLock<Regex> = LazyLock::new(|| {
    go_regex(r"^(?i)(?:md5|sha-?(?:1|224|256|384|512)|blake2b?|blake3)[ :=-]+[0-9a-f]{32,128}$")
        .expect("digestRe")
});
static SRI_RE: LazyLock<Regex> = LazyLock::new(|| {
    go_regex(r#"^sha(?:256|384|512)-[A-Za-z0-9+/]{43,86}={0,2}[}"',;)\]]*$"#).expect("sriRe")
});

fn made_id(v: &str) -> bool {
    let Some((p, rest)) = v.split_once('_') else {
        return false;
    };
    if p.len() < 2 || p.len() > 8 || rest.len() < 8 {
        return false;
    }
    if !p.bytes().all(|c| c.is_ascii_lowercase()) {
        return false;
    }
    let mut plain = true;
    for c in rest.bytes() {
        if c == b'_' || c == b'-' {
            plain = false;
        } else if !(c.is_ascii_alphabetic() || c.is_ascii_digit()) {
            return false;
        }
    }
    plain || !KEY_HEADS.contains(&p)
}

const KEY_HEADS: &[&str] = &["sk", "rk", "pk", "whsec", "shpat", "shpss", "xoxb", "xoxp"];

pub fn model_fits(s: &str, a: usize, b: usize, kind: &str, args: bool) -> bool {
    let bytes = s.as_bytes();
    if a > 0
        && bytes.get(a - 1).is_some_and(|&c| word_byte(c))
        && bytes.get(a).is_some_and(|&c| word_byte(c))
        || b < bytes.len() && b > 0 && word_byte(bytes[b - 1]) && word_byte(bytes[b])
    {
        return false;
    }
    let Some(v) = str_window(s, a, b) else {
        return false;
    };
    if public_id(s, a, b) {
        return false;
    }
    if kind == "SECRET" && tron_address(v) && !secret_cued(s, a) {
        return false;
    }
    if EVM_RE.is_match(v) {
        return kind == "SECRET" && secret_cued(s, a);
    }
    if package_at(s, a, b) {
        return false;
    }
    match kind {
        "PERSON" => person_fits(s, a, b, v, args),
        "ACCOUNT" => {
            if HEX_RE.is_match(v) && v.contains(['a', 'b', 'c', 'd', 'e', 'f'])
                || VERSION_RE.is_match(v)
                || !number_like(v)
            {
                return false;
            }
            !v.trim_matches(|c| DIGITS.contains(c)).is_empty() || cued(s, a, ACCOUNT_CUES)
        }
        "PHONE" => {
            if !number_like(v)
                || count_digits(v) < 7
                || epoch_number(v)
                || DECIMAL_RE.is_match(v)
                || char::from(v.as_bytes()[0]).is_alphabetic()
                || not_one_phone(s, a, v)
                || amount_or_count(s, a, b)
                || id_word_before(s, a, false)
            {
                return false;
            }
            !v.trim_matches(|c| DIGITS.contains(c)).is_empty()
                || v.as_bytes()[0] == b'0'
                || cued(s, a, PHONE_CUES)
        }
        "ADDRESS" => {
            if is_ascii(v) && !v.contains([' ', '\t', '\n']) && v.contains(['/', '\\'])
                || program_words(v)
            {
                return false;
            }
            v.chars().any(|c| c.is_alphabetic())
        }
        "SECRET" => {
            if b < bytes.len() && bytes[b] == b'(' && IDENT_PATH_RE.is_match(v) {
                return false;
            }
            if !word_byte(v.as_bytes()[0])
                || pattern_words(v)
                || regexp_like(v)
                || id_after(s, a)
                || v.contains(' ') && CLOCK_IN.is_match(v)
                || UUID_IN.is_match(v)
                || v.contains("\": ")
                || v.contains("\", \"")
                || LINK_RE.is_match(v)
            {
                return false;
            }
            if a > 1 && (bytes[a - 1] == b'+' || bytes[a - 1] == b'/') && word_byte(bytes[a - 2])
                || b + 1 < bytes.len()
                    && (bytes[b] == b'+' || bytes[b] == b'/')
                    && word_byte(bytes[b + 1])
            {
                return false;
            }
            let fields: Vec<&str> = v.split_whitespace().collect();
            if fields.len() > 1 && HEX_RE.is_match(fields[0]) || MOD_CACHE_RE.is_match(v) {
                return false;
            }
            if pinned_after(s, b) {
                return false;
            }
            if v.trim_matches(|c| DIGITS.contains(c)).is_empty() {
                return number_named_secret(s, a);
            }
            if words_only(v) && !assigned_secret(s, a) {
                return false;
            }
            if code_name(v) && !credential_at(s, a) {
                return false;
            }
            !HEX_RE.is_match(v) || secret_cued(s, a)
        }
        "EMAIL" => word_byte(v.as_bytes()[0]) && !MOD_CACHE_RE.is_match(v) && !in_userinfo(s, a),
        _ => true,
    }
}

fn public_id(s: &str, a: usize, b: usize) -> bool {
    let Some(v) = str_window(s, a, b) else {
        return false;
    };
    if BVID_RE.is_match(v) {
        return true;
    }
    if !YOUTUBE_ID.is_match(v) {
        return false;
    }
    YOUTUBE_AT.is_match(&go_string_bytes(window(s, a.saturating_sub(160), a)))
}

fn program_words(v: &str) -> bool {
    if v.contains('_') {
        return true;
    }
    is_ascii(v)
        && v.chars().any(|c| c.is_alphabetic())
        && !v.chars().any(|c| c.is_uppercase() || c.is_numeric())
}

static WORDS_ONLY_RE: LazyLock<Regex> =
    LazyLock::new(|| go_regex(r"^_*[a-z]+(?:[-._][a-z]+)*_*/?$").expect("wordsOnlyRe"));

pub fn words_only(v: &str) -> bool {
    WORDS_ONLY_RE.is_match(v)
}

pub fn code_name(v: &str) -> bool {
    if v.len() < 8 {
        return false;
    }
    let up = v.bytes().filter(|c| c.is_ascii_uppercase()).count();
    if 3 * up > v.len() {
        return false;
    }
    if numbered_name(v) {
        return true;
    }
    if scattered_digits(v) {
        return false;
    }
    [
        &PASCAL_RE,
        &CAMEL_NAME_RE,
        &SNAKE_IDENT_RE,
        &HOST_NAME_RE,
        &AGENT_VERSION_RE,
        &CLASS_FIELD_RE,
    ]
    .iter()
    .any(|re| re.is_match(v))
}

fn numbered_name(v: &str) -> bool {
    const LOWER_WORD: u8 = 1;
    const CAP_WORD: u8 = 2;
    const ACRONYM: u8 = 3;
    const NUMBER: u8 = 4;
    const LETTER: u8 = 5;

    let bytes = v.as_bytes();
    let mut camel = false;
    let mut numbers = 0;
    let mut prev = 0;
    let mut i = 0;
    while i < bytes.len() {
        let mut j = i;
        let cur;
        match bytes[i] {
            c if c.is_ascii_digit() => {
                while j < bytes.len() && bytes[j].is_ascii_digit() {
                    j += 1;
                }
                if i == 0 || j == bytes.len() || !NAME_NUMBERS.contains(&&v[i..j]) || prev == LETTER
                {
                    return false;
                }
                numbers += 1;
                cur = NUMBER;
            }
            c if c.is_ascii_lowercase() => {
                while j < bytes.len() && bytes[j].is_ascii_lowercase() {
                    j += 1;
                }
                if prev == NUMBER && j - i == 1 {
                    cur = LETTER;
                } else if prev == 0 {
                    cur = LOWER_WORD;
                } else {
                    return false;
                }
            }
            c if c.is_ascii_uppercase() => {
                while j < bytes.len() && bytes[j].is_ascii_uppercase() {
                    j += 1;
                }
                if j == bytes.len() || !bytes[j].is_ascii_lowercase() {
                    if prev == LOWER_WORD || prev == LETTER || j - i > 5 {
                        return false;
                    }
                    cur = ACRONYM;
                } else {
                    if j - 1 > i {
                        if prev == LOWER_WORD || prev == LETTER {
                            return false;
                        }
                        i = j - 1;
                    }
                    while j < bytes.len() && bytes[j].is_ascii_lowercase() {
                        j += 1;
                    }
                    if j - i < 3 {
                        return false;
                    }
                    camel = true;
                    cur = CAP_WORD;
                }
            }
            _ => return false,
        }
        prev = cur;
        i = j;
    }
    camel && (1..=2).contains(&numbers)
}

const NAME_NUMBERS: &[&str] = &[
    "1", "2", "3", "4", "5", "6", "7", "8", "9", "10", "11", "16", "18", "32", "64", "128", "256",
    "264", "265", "384", "509", "512",
];

fn scattered_digits(v: &str) -> bool {
    for w in fields_func(v, |r| !(r < '\u{80}' && word_byte(r as u8)) || r == '_') {
        let lead = w.trim_end_matches(|c| DIGITS.contains(c));
        if lead.contains(|c| DIGITS.contains(c)) || w.len() - lead.len() > 4 {
            return true;
        }
    }
    false
}

static PASCAL_RE: LazyLock<Regex> =
    LazyLock::new(|| go_regex(r"^[A-Z][a-z]{3,23}$").expect("pascalRe"));
static CAMEL_NAME_RE: LazyLock<Regex> =
    LazyLock::new(|| go_regex(r"^[A-Z][a-z]+(?:[A-Z][a-z]+){1,4}$").expect("camelNameRe"));
static SNAKE_IDENT_RE: LazyLock<Regex> =
    LazyLock::new(|| go_regex(r"^[a-z][a-z0-9]*(?:_[a-z0-9]+)+$").expect("snakeIdentRe"));
static HOST_NAME_RE: LazyLock<Regex> =
    LazyLock::new(|| go_regex(r"^[a-z][a-z0-9]*(?:-[a-z0-9]+)+$").expect("hostNameRe"));
static AGENT_VERSION_RE: LazyLock<Regex> =
    LazyLock::new(|| go_regex(r"^[A-Za-z][A-Za-z0-9.]*/\d+(?:\.\d+)+$").expect("agentVersionRe"));
static CLASS_FIELD_RE: LazyLock<Regex> = LazyLock::new(|| {
    go_regex(r"^[A-Z][A-Za-z0-9]*(?:\.[A-Za-z_][A-Za-z0-9_]*)+$").expect("classFieldRe")
});
static IDENT_PATH_RE: LazyLock<Regex> =
    LazyLock::new(|| go_regex(r"^[A-Za-z_][A-Za-z0-9_]*(?:\.[A-Za-z0-9_]+)*$").expect("identPath"));

pub fn credential_at(s: &str, a: usize) -> bool {
    if assigned_secret(s, a) || secret_cued(s, a) || cued(s, a, CRED_CUES) {
        return true;
    }
    let bytes = s.as_bytes();
    if a >= 2
        && a <= bytes.len()
        && (bytes[a - 1] == b':' || bytes[a - 1] == b'%')
        && word_byte(bytes[a - 2])
    {
        return true;
    }
    let before = trim_byte_end(window(s, a.saturating_sub(32), a), b" \t\"'=");
    let start = before
        .iter()
        .rposition(|c| b" \t\"'".contains(c))
        .map_or(0, |i| i + 1);
    FLAG_RE.is_match(&go_string_bytes(&before[start..]))
}

const CRED_CUES: &[&str] = &["pw", "auth", "login", "cred"];
static FLAG_RE: LazyLock<Regex> =
    LazyLock::new(|| go_regex(r"^--?[A-Za-z][A-Za-z0-9-]*$").expect("flagRe"));

pub fn assigned_secret(s: &str, a: usize) -> bool {
    let raw = trim_rune_cutset_end_bytes(window(s, a.saturating_sub(64), a), " \t\"'`“「");
    let before = go_to_lower_bytes(raw);
    for sep in ["=", ":", "：", " is", " was", "是", "为", "為"] {
        if !before.ends_with(sep) {
            continue;
        }
        let name =
            before[..before.len() - sep.len()].trim_end_matches([' ', '\t', '"', '\'', '`', ':']);
        let bytes = name.as_bytes();
        let mut i = bytes.len();
        while i > 0 && (word_byte(bytes[i - 1]) || bytes[i - 1] == b'.' || bytes[i - 1] == b'-') {
            i -= 1;
        }
        if i == bytes.len() {
            return SECRET_CUES
                .iter()
                .any(|c| c.as_bytes()[0] >= 0x80 && name.ends_with(*c));
        }
        let tail = &name[i..];
        return SECRET_CUES
            .iter()
            .any(|c| c.as_bytes()[0] < 0x80 && tail.contains(*c))
            || tail.contains("pass")
            || tail.contains("pwd")
            || tail.contains("credential");
    }
    false
}

fn pinned_after(s: &str, b: usize) -> bool {
    let mut rest = window(s, b, s.len());
    for op in ["===", "==", ">=", "<=", "~=", "!="] {
        if rest.starts_with(op.as_bytes()) {
            rest = trim_byte_start(&rest[op.len()..], b" ");
            return !rest.is_empty() && rest[0].is_ascii_digit();
        }
    }
    false
}

static MODULE_RE: LazyLock<Regex> = LazyLock::new(|| {
    go_regex(r"^(?:[a-z]+:)?@?[A-Za-z0-9_.~-]+(?:(?:/|::)[A-Za-z0-9_.~@-]+)*$").expect("moduleRe")
});

fn module_at(s: &str, a: usize, b: usize) -> bool {
    let Some(value) = str_window(s, a, b) else {
        return false;
    };
    if !MODULE_RE.is_match(value) {
        return false;
    }
    let bytes = s.as_bytes();
    let line = rfind_byte(window(s, 0, a), b'\n').map_or(0, |i| i + 1);
    let head = code_head(str_window(s, line, a).unwrap_or(""));
    let end = bytes[b..]
        .iter()
        .position(|&c| c == b'\n')
        .unwrap_or(bytes.len() - b);
    let tail = str_window(s, b, b + end)
        .unwrap_or("")
        .trim_start_matches([' ', '\t']);
    let mut q = head.trim_end_matches([' ', '\t']);
    if !q.is_empty() && b"'\"`".contains(&q.as_bytes()[q.len() - 1]) {
        let quote = q.as_bytes()[q.len() - 1];
        if tail.is_empty() || tail.as_bytes()[0] != quote {
            return false;
        }
        q = q[..q.len() - 1].trim_end_matches([' ', '\t']);
        if let Some(c) = q.strip_suffix('(') {
            q = c.trim_end_matches([' ', '\t']);
            return word_end(q, "require") || word_end(q, "import");
        }
        if !word_end(q, "from") {
            return q == "import";
        }
        q = q
            .strip_suffix("from")
            .unwrap_or(q)
            .trim_end_matches([' ', '\t']);
        return q.starts_with("import")
            || q.starts_with("export")
            || q.ends_with('}')
            || q.ends_with('*')
            || q.is_empty();
    }
    match head.trim_end_matches([' ', '\t']) {
        "from" => tail.starts_with("import "),
        "import" => {
            tail.is_empty()
                || tail.as_bytes()[0] == b','
                || tail.as_bytes()[0] == b';'
                || tail.starts_with("as ")
        }
        "use" | "extern crate" => {
            tail.starts_with("::")
                || tail.is_empty()
                || tail.as_bytes()[0] == b';'
                || tail.as_bytes()[0] == b'{'
        }
        _ => false,
    }
}

fn code_head(mut h: &str) -> &str {
    h = h.trim_start_matches([' ', '\t']);
    let bytes = h.as_bytes();
    let mut i = 0;
    while i < bytes.len() && bytes[i].is_ascii_digit() {
        i += 1;
    }
    if i > 0 {
        for sep in ["→", "\t", ":", "|"] {
            if h[i..].starts_with(sep) {
                h = h[i + sep.len()..].trim_start_matches([' ', '\t']);
                break;
            }
        }
    }
    if !h.is_empty() && (h.as_bytes()[0] == b'+' || h.as_bytes()[0] == b'-') {
        h = h[1..].trim_start_matches([' ', '\t']);
    }
    h
}

pub fn package_at(s: &str, mut a: usize, mut b: usize) -> bool {
    let bytes = s.as_bytes();
    if a > b || b > bytes.len() {
        return false;
    }
    while b + 1 < bytes.len() && bytes[b] == b'/' && module_byte(bytes[b + 1]) {
        b += 1;
        while b < bytes.len() && module_byte(bytes[b]) {
            b += 1;
        }
    }
    if a > 2 && bytes[a - 1] == b'/' {
        let mut i = a - 1;
        while i > 0 && module_byte(bytes[i - 1]) {
            i -= 1;
        }
        if i < a - 2 && bytes[i] == b'@' {
            a = i;
        }
    }
    let Some(value) = str_window(s, a, b) else {
        return false;
    };
    if !MODULE_RE.is_match(value) {
        return false;
    }
    module_at(s, a, b)
        || dependency_at(s, a, b)
        || under_packages(s, a)
        || missing_module_at(s, a, b)
        || installed_at(s, a, b)
        || pinned_at(s, a, b)
}

fn module_byte(c: u8) -> bool {
    word_byte(c) || c == b'.' || c == b'-' || c == b'~' || c == b'@'
}

fn dependency_at(s: &str, a: usize, b: usize) -> bool {
    let bytes = s.as_bytes();
    let mut rest;
    if a > 0 && bytes[a - 1] == b'"' && b < bytes.len() && bytes[b] == b'"' {
        rest = str_window(s, b + 1, bytes.len())
            .unwrap_or("")
            .trim_start_matches([' ', '\t']);
        if !rest.starts_with(':') {
            return false;
        }
        rest = rest[1..].trim_start_matches([' ', '\t']);
    } else {
        let line = rfind_byte(window(s, 0, a), b'\n').map_or(0, |i| i + 1);
        if !str_window(s, line, a)
            .unwrap_or("")
            .trim_matches([' ', '\t'])
            .is_empty()
        {
            return false;
        }
        rest = str_window(s, b, bytes.len())
            .unwrap_or("")
            .trim_start_matches([' ', '\t']);
        if !rest.starts_with('=') || rest.starts_with("==") {
            return false;
        }
        rest = rest[1..].trim_start_matches([' ', '\t']);
        if rest.starts_with('{') {
            return rest[1..]
                .trim_start_matches([' ', '\t'])
                .starts_with("version");
        }
    }
    if !rest.starts_with('"') {
        return false;
    }
    let Some((version, _)) = rest[1..].split_once('"') else {
        return false;
    };
    dep_version(version)
}

fn dep_version(v: &str) -> bool {
    for prefix in [
        "workspace:",
        "catalog:",
        "npm:",
        "file:",
        "link:",
        "portal:",
        "git+",
        "git:",
        "github:",
        "http://",
        "https://",
    ] {
        if v.starts_with(prefix) {
            return true;
        }
    }
    if matches!(v, "*" | "latest" | "next" | "beta" | "canary" | "x") {
        return true;
    }
    let normalized = dep_range_normalize(v);
    for part in normalized.split_whitespace() {
        if !DEP_RANGE_RE.is_match(part) {
            return false;
        }
    }
    !v.is_empty()
}

/// Go's `strings.NewReplacer("||", " ", " - ", " ")`: one left-to-right pass.
fn dep_range_normalize(v: &str) -> String {
    let bytes = v.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i..].starts_with(b"||") {
            out.push(b' ');
            i += 2;
        } else if bytes[i..].starts_with(b" - ") {
            out.push(b' ');
            i += 3;
        } else {
            out.push(bytes[i]);
            i += 1;
        }
    }
    String::from_utf8(out).expect("literal replacement preserves UTF-8")
}

static DEP_RANGE_RE: LazyLock<Regex> = LazyLock::new(|| {
    go_regex(r"^(?:[~^]|[<>]=?|=)?[vV]?\d+(?:\.(?:\d+|[xX*]))*(?:[-+][0-9A-Za-z.-]+)?$")
        .expect("depRangeRe")
});

fn under_packages(s: &str, a: usize) -> bool {
    let before = window(s, 0, a);
    [
        "node_modules/",
        "node_modules\\",
        "site-packages/",
        "site-packages\\",
    ]
    .iter()
    .any(|suffix| before.ends_with(suffix.as_bytes()))
}

fn missing_module_at(s: &str, a: usize, b: usize) -> bool {
    let bytes = s.as_bytes();
    if a == 0 || b >= bytes.len() || !b"'\"`".contains(&bytes[a - 1]) || bytes[b] != bytes[a - 1] {
        return false;
    }
    let t = trim_byte_end(window(s, 0, a - 1), b" \t");
    let q = go_to_lower_bytes(&t[t.len().saturating_sub(64)..]);
    for word in [
        "find module",
        "find package",
        "module named",
        "resolve",
        "resolve import",
        "resolve module",
    ] {
        if word_end(&q, word) {
            return true;
        }
    }
    false
}

static INSTALL_RE: LazyLock<Regex> = LazyLock::new(|| {
    go_regex(r"(?:^|[\s;&|(`$])(?:npm|pnpm|yarn|bun|npx|pip|pip3|uv|poetry|pipx|cargo|gem|composer|deno|go)(?: +(?:pip|-[\w-]+))* +(?:add|install|i|remove|rm|uninstall|un|get|require|update|upgrade|up)(?: |$)")
        .expect("installRe")
});

fn installed_at(s: &str, a: usize, b: usize) -> bool {
    let bytes = s.as_bytes();
    if b < bytes.len()
        && !is_space(bytes[b])
        && bytes[b] != b';'
        && bytes[b] != b'&'
        && bytes[b] != b'|'
        && bytes[b] != b')'
    {
        return false;
    }
    let line = rfind_byte(window(s, 0, a), b'\n').map_or(0, |i| i + 1);
    let head = str_window(s, line, a).unwrap_or("");
    let matches: Vec<(usize, usize)> = INSTALL_RE
        .find_iter(head)
        .map(|m| (m.start(), m.end()))
        .collect();
    let Some(&(_, last_end)) = matches.last() else {
        return false;
    };
    let args: Vec<&str> = str_window(s, line + last_end, a)
        .unwrap_or("")
        .split_whitespace()
        .collect();
    if a > 0 && !is_space(bytes[a - 1]) {
        return false;
    }
    for word in args.iter() {
        if word.bytes().any(|c| b";&|<>`$".contains(&c)) {
            return false;
        }
    }
    if let Some(last) = args.last() {
        if last.starts_with('-') && cred_flag(last) {
            return false;
        }
    }
    true
}

fn cred_flag(f: &str) -> bool {
    let f = go_to_lower(f);
    ["token", "key", "pass", "secret", "auth", "cred"]
        .iter()
        .any(|word| f.contains(*word))
}

fn pinned_at(s: &str, a: usize, b: usize) -> bool {
    let bytes = s.as_bytes();
    if b >= bytes.len() || bytes[b] != b'@' {
        return false;
    }
    let Some(value) = str_window(s, a, b) else {
        return false;
    };
    if go_to_lower(value) != value {
        return false;
    }
    let Some(m) = PIN_VERSION_RE.find(str_window(s, b + 1, bytes.len()).unwrap_or("")) else {
        return false;
    };
    let end = b + 1 + m.len();
    !(bytes.len() > end && bytes[end] == b'.')
}

static PIN_VERSION_RE: LazyLock<Regex> = LazyLock::new(|| {
    go_regex(r"^[\^~]?v?\d+\.\d+\.\d+(?:-[0-9A-Za-z.-]*[0-9A-Za-z])?").expect("pinVersionRe")
});

fn word_end(s: &str, w: &str) -> bool {
    s.ends_with(w) && (s.len() == w.len() || !word_byte(s.as_bytes()[s.len() - w.len() - 1]))
}

pub fn word_byte(c: u8) -> bool {
    c == b'_' || c.is_ascii_alphabetic() || c.is_ascii_digit()
}

fn person_fits(s: &str, a: usize, b: usize, v: &str, args: bool) -> bool {
    if v.contains([
        '0', '1', '2', '3', '4', '5', '6', '7', '8', '9', '/', '\\', '@', '<', '>', '|', '=', '_',
    ]) || !v.chars().any(|c| c.is_uppercase()) && is_ascii(v)
    {
        return false;
    }
    let bytes = s.as_bytes();
    let value_bytes = v.as_bytes();
    for i in 0..value_bytes.len().saturating_sub(1) {
        if value_bytes[i] == b'.' && value_bytes[i + 1].is_ascii_alphabetic() {
            return false;
        }
    }
    if a > 0
        && (bytes[a - 1] == b'/'
            || bytes[a - 1] == b'\\'
            || bytes[a - 1] == b'.' && a > 1 && (bytes[a - 2] == b'/' || bytes[a - 2] == b'\\'))
        || b < bytes.len() && (bytes[b] == b'/' || bytes[b] == b'\\')
    {
        return false;
    }
    if v.contains(':') {
        return false;
    }
    let words: Vec<&str> = v.split_whitespace().collect();
    if words.len() == 1
        && (v.trim_matches(|c: char| c.is_ascii_uppercase()).is_empty()
            || camel_product(v)
            || host_in(s, v))
    {
        return false;
    }
    if words.len() == 1 && is_ascii(v) && !args && thing_named(s, a, b) {
        return false;
    }
    for (i, word) in words.iter().enumerate() {
        let c = word.as_bytes()[0];
        if c.is_ascii_lowercase() && (i == 0 || !NAME_PARTICLES.contains(word)) {
            return false;
        }
        if ASSISTANT_NAMES.contains(&go_to_lower(word).as_str()) {
            return false;
        }
    }
    true
}

fn camel_product(v: &str) -> bool {
    let mut lower = 0;
    for c in v.bytes() {
        match c {
            b'a'..=b'z' => lower += 1,
            b'A'..=b'Z' => {
                if lower >= 3 {
                    return true;
                }
                lower = 0;
            }
            _ => lower = 0,
        }
    }
    false
}

fn host_in(s: &str, w: &str) -> bool {
    let ls = go_to_lower(s);
    let lw = go_to_lower(w);
    let haystack = ls.as_bytes();
    let needle = format!("{lw}.");
    let mut i = 0;
    loop {
        let Some(k) = find_bytes_from(haystack, needle.as_bytes(), i) else {
            return false;
        };
        i = k + 1;
        if k > 0 && !b"/.@ \t\n\"'(`".contains(&haystack[k - 1]) {
            continue;
        }
        let start = k + lw.len();
        if HOST_TAIL
            .find(&ls[start..])
            .is_some_and(|m| !m.as_str().is_empty())
        {
            return true;
        }
    }
}

static HOST_TAIL: LazyLock<Regex> = LazyLock::new(|| {
    go_regex(r#"^(?:\.[a-z0-9-]+)*\.[a-z]{2,6}(?:[/:\s"'),\x60]|$)"#).expect("hostTail")
});

const NAME_PARTICLES: &[&str] = &[
    "van", "von", "der", "den", "de", "da", "del", "della", "di", "du", "la", "le", "bin", "binti",
    "al", "el", "y", "dos", "das", "do", "ter", "ten", "zu",
];

fn number_like(v: &str) -> bool {
    if SIZE_RE.is_match(v) || v.contains("..") {
        return false;
    }
    let mut letters = 0;
    for c in v.chars() {
        if c.is_ascii_digit() || " -.()+/".contains(c) {
            continue;
        }
        if c.is_alphabetic() {
            letters += 1;
        } else {
            return false;
        }
    }
    letters <= 4 && count_digits(v) * 2 > v.len()
}

fn epoch_number(v: &str) -> bool {
    if v.len() != 10 && v.len() != 13 || v.as_bytes()[0] != b'1' {
        return false;
    }
    v.trim_matches(|c| DIGITS.contains(c)).is_empty()
}

fn not_one_phone(s: &str, a: usize, v: &str) -> bool {
    let mut d = v.trim_start_matches(['+', ' ']);
    for prefix in ["00", "011"] {
        if d.starts_with(prefix) {
            d = &d[prefix.len()..];
        }
    }
    if count_digits(d) > 15 || DATE_LEAD.is_match(v) {
        return true;
    }
    let fields: Vec<&str> = v.split_whitespace().collect();
    if fields.len() > 1 && fields.iter().all(|word| DECIMAL_RE.is_match(word)) {
        return true;
    }
    if v.as_bytes()[0] == b'-' {
        return true;
    }
    a > 0 && s.as_bytes().get(a - 1) == Some(&b'-') && (a == 1 || !word_byte(s.as_bytes()[a - 2]))
}

fn count_digits(v: &str) -> usize {
    v.bytes().filter(|c| c.is_ascii_digit()).count()
}

const ASSISTANT_NAMES: &[&str] = &[
    "claude", "chatgpt", "gpt", "codex", "gemini", "copilot", "grok", "kimi", "qwen", "deepseek",
    "cursor", "devin", "kiro", "opencode", "opus", "sonnet", "haiku", "fable", "glm", "doubao",
    "magpie", "jev",
];

static HEX_RE: LazyLock<Regex> = LazyLock::new(|| go_regex(r"^[0-9a-f]{7,64}$").expect("hexRe"));
static EVM_RE: LazyLock<Regex> =
    LazyLock::new(|| go_regex(r"^0[xX][0-9a-fA-F]{40}$").expect("evmRe"));
static DECIMAL_RE: LazyLock<Regex> = LazyLock::new(|| go_regex(r"^\d+\.\d+$").expect("decimalRe"));
static DATE_LEAD: LazyLock<Regex> = LazyLock::new(|| {
    go_regex(r"^(?:19|20)\d\d([-/.])(?:0?[1-9]|1[0-2])([-/.])(?:0?[1-9]|[12]\d|3[01])(?:$|[^0-9])")
        .expect("dateLead")
});
static HEX_LITERAL: LazyLock<Regex> =
    LazyLock::new(|| go_regex(r"^0[xX][0-9a-fA-F]{1,16}$").expect("hexLiteral"));
static BVID_RE: LazyLock<Regex> = LazyLock::new(|| {
    go_regex(r"^BV1[1-9A-HJ-NP-Za-km-z]{9}$|^(?i:av)[1-9]\d{0,11}$").expect("bvidRe")
});
static YOUTUBE_AT: LazyLock<Regex> = LazyLock::new(|| {
    go_regex(r#"(?i)(?:^|[^a-z0-9.-])(?:(?:www|m|music)\.)?(?:(?:youtube|youtube-nocookie)\.com/(?:(?:watch|playlist)\?(?:[^\s"'<>&]*&)*(?:v|list)=|(?:shorts|embed|live|v|channel)/)|youtu\.be/)$"#)
        .expect("youtubeAt")
});
static YOUTUBE_ID: LazyLock<Regex> =
    LazyLock::new(|| go_regex(r"^[A-Za-z0-9_-]{10,64}$").expect("youtubeID"));
static CLOCK_IN: LazyLock<Regex> =
    LazyLock::new(|| go_regex(r"(?:^|\s)\d{1,2}:\d{2}(?::\d{2})?Z?(?:\s|$)").expect("clockIn"));
static VERSION_RE: LazyLock<Regex> =
    LazyLock::new(|| go_regex(r"^v?\d+(?:\.\d+)+$").expect("versionRe"));
static SIZE_RE: LazyLock<Regex> = LazyLock::new(|| go_regex(r"^\d+ ?[x×] ?\d+$").expect("sizeRe"));
static UUID_IN: LazyLock<Regex> = LazyLock::new(|| {
    go_regex(r"(?i)[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}").expect("uuidIn")
});
static MOD_CACHE_RE: LazyLock<Regex> =
    LazyLock::new(|| go_regex(r"^[0-9a-f]{16}@v\d+$").expect("modCacheRe"));
static LINK_RE: LazyLock<Regex> = LazyLock::new(|| {
    go_regex(r"^(?:[a-z][a-z0-9+.-]*://|[A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)+/)").expect("linkRe")
});

const ACCOUNT_CUES: &[&str] = &[
    "account",
    "acct",
    "a/c",
    "iban",
    "routing",
    "sort code",
    "card",
    "账号",
    "帐号",
    "账户",
    "帐户",
    "卡号",
    "户名",
];
const SECRET_CUES: &[&str] = &[
    "key", "token", "secret", "password", "passwd", "密钥", "密码", "令牌",
];
const PHONE_CUES: &[&str] = &[
    "phone", "tel", "mobile", "cell", "call", "whatsapp", "sms", "电话", "手机", "联系", "致电",
];

fn cued(s: &str, at: usize, cues: &[&str]) -> bool {
    let before = go_to_lower_bytes(window(s, at.saturating_sub(40), at));
    cues.iter().any(|cue| before.contains(*cue))
}

fn regexp_like(v: &str) -> bool {
    v.contains(r"\|") || v.contains(r"\b")
}

fn id_after(s: &str, a: usize) -> bool {
    let t = trim_byte_end(window(s, a.saturating_sub(24), a), b" :=#(>\"'`");
    let n = t.len();
    if n < 2 || !t[n - 2..].eq_ignore_ascii_case(b"id") {
        return false;
    }
    n == 2 || !char::from(t[n - 3]).is_alphabetic() || t[n - 2] == b'I' && t[n - 1] == b'd'
}

fn secret_cued(s: &str, at: usize) -> bool {
    let before = go_to_lower_bytes(window(s, at.saturating_sub(40), at));
    for &cue in SECRET_CUES {
        let Some(k) = before.rfind(cue) else {
            continue;
        };
        let gap = before[k + cue.len()..]
            .trim_start_matches(|r: char| r == '_' || r.is_alphabetic() || r.is_numeric());
        let words = fields_func(gap, |r| !(r.is_alphabetic() || r.is_numeric()));
        if words.is_empty() || words.len() == 1 && matches!(words[0], "is" | "was" | "是" | "为")
        {
            return true;
        }
    }
    false
}

fn number_named_secret(s: &str, a: usize) -> bool {
    let mut before = go_to_lower_bytes(window(s, a.saturating_sub(40), a));
    loop {
        let mut t = before
            .trim_end_matches(|c| " \t\"'`=:：>“「".contains(c))
            .to_string();
        for sep in [" is", " was", "是", "为", "為"] {
            t = t.strip_suffix(sep).unwrap_or(&t).to_string();
        }
        if t == before {
            break;
        }
        before = t;
    }
    if before.is_empty() {
        return false;
    }
    for &cue in NUMBER_SECRET_NAMES {
        if before.ends_with(cue)
            && (cue != "pin"
                || before.len() == 3
                || !char::from(before.as_bytes()[before.len() - 4]).is_alphabetic())
        {
            return true;
        }
    }
    false
}

const NUMBER_SECRET_NAMES: &[&str] = &[
    "key", "token", "secret", "password", "passwd", "pass", "pwd", "passcode", "pin", "密钥",
    "密码", "令牌", "口令",
];

fn pattern_words(v: &str) -> bool {
    let parts: Vec<&str> = v.split('|').collect();
    if parts.len() < 3 {
        return false;
    }
    for part in parts {
        if part.is_empty()
            || !part.chars().any(|c| c.is_alphabetic())
            || !part
                .trim_matches(|c| ALNUM.contains(c) || matches!(c, '_' | '.' | '-'))
                .is_empty()
        {
            return false;
        }
    }
    true
}

// linkkey.go: split model-link finds into the path and query pieces that are keys.

fn link_keys(s: &str, a: usize, b: usize, score: f64) -> Vec<Span> {
    let bytes = s.as_bytes();
    let mut out = Vec::new();
    let mut i = a;
    while i < b {
        if !link_byte(bytes[i]) {
            i += 1;
            continue;
        }
        let mut ts = i;
        while ts > 0 && link_byte(bytes[ts - 1]) {
            ts -= 1;
        }
        let mut te = i + 1;
        while te < bytes.len() && link_byte(bytes[te]) {
            te += 1;
        }
        out.extend(keys_in_link(s, ts, te, a, b, score));
        i = te;
    }
    out
}

fn keys_in_link(s: &str, ts: usize, te: usize, a: usize, b: usize, score: f64) -> Vec<Span> {
    let Some(t) = str_window(s, ts, te) else {
        return Vec::new();
    };
    let Some(m) = LINK_RE.find(t) else {
        return Vec::new();
    };
    let bytes = t.as_bytes();
    let mut p = m.end();
    if t[..p].ends_with("://") {
        let Some(j) = bytes[p..].iter().position(|c| b"/?#".contains(c)) else {
            return Vec::new();
        };
        p += j;
    }
    let mut out = Vec::new();
    while p < t.len() {
        let j = bytes[p..]
            .iter()
            .position(|c| b"/?&=#;".contains(c))
            .unwrap_or(t.len() - p);
        let (x, y) = (ts + p, ts + p + j);
        if j > 0 && x < b && y > a {
            if let Some(piece) = str_window(s, x, y) {
                if link_key(piece) && !public_id(s, x, y) && model_takes("SECRET", piece) {
                    out.push(Span {
                        start: x,
                        end: y,
                        kind: "SECRET".to_string(),
                        by: BY_MODEL,
                        score,
                        bare: false,
                    });
                }
            }
        }
        p += j + 1;
    }
    out
}

fn link_byte(c: u8) -> bool {
    c < 0x80 && c > b' ' && !b"\"'`<>()[]{}".contains(&c)
}

fn link_key(v: &str) -> bool {
    if v.len() < 20 {
        return false;
    }
    let (mut up, mut low, mut dig) = (false, false, false);
    for c in v.bytes() {
        match c {
            b'A'..=b'Z' => up = true,
            b'a'..=b'z' => low = true,
            b'0'..=b'9' => dig = true,
            b'-' | b'_' => {}
            _ => return false,
        }
    }
    up && low && dig && !UUID_IN.is_match(v) && !made_id(v) && !code_name(v)
}

// zhname.go: Chinese-name cues, trimming, and model-missed name candidates.

const ZH_SURNAMES: &str = "王李张刘陈杨黄赵吴周徐孙马朱胡郭何高林罗郑梁谢宋唐许韩冯邓曹彭曾肖萧田董袁潘于蒋蔡余杜叶程苏魏吕丁任沈姚卢姜崔钟谭陆汪范金石廖贾夏韦付傅方白邹孟熊秦邱江尹薛闫段雷侯龙史陶黎贺顾毛郝龚邵万钱严覃武戴莫孔向汤常温康施文牛樊葛邢安齐易乔伍庞颜倪庄聂章鲁岳翟殷詹申欧耿关兰焦俞左柳甘祝包宁尚符舒阮柯纪梅童凌毕单季裴霍涂成苗谷盛曲翁冉骆蓝路游辛靳管柴蒙鲍华喻祁蒲房滕屈饶解牟艾尤阳时穆农司卓古吉缪简车项连芦麦褚娄窦戚岑景党宫费卜冷晏席卫米柏宗瞿桂全佟应臧闵苟邬边卞姬师仇栾隋商刁沙荣巫寇桑郎甄丛仲虞敖巩佘池查麻苑迟邝";
const ZH_COMPOUND: &[&str] = &[
    "欧阳", "司马", "上官", "诸葛", "东方", "皇甫", "尉迟", "公孙", "慕容", "令狐", "司徒", "夏侯",
    "长孙", "宇文", "轩辕", "端木", "独孤", "南宫", "西门", "钟离", "呼延", "申屠", "闻人", "澹台",
    "拓跋", "万俟",
];
const ZH_NICK_SURNAMES: &str = "王李张刘陈杨黄赵吴周徐孙马朱胡郭何高林罗郑梁谢宋唐许韩冯邓曹彭曾肖田董袁潘蒋蔡杜叶程苏魏吕丁沈姚卢姜崔钟谭陆汪范金廖贾夏方邹孟熊秦江薛段雷侯史陶贺顾毛郝龚邵钱严武戴孔汤";
const ZH_NOT_GIVEN: &str = "的了在是和与跟同说他她它我你您们这那个不也都就还把被给到对从向为以等及或并而吗呢吧啊去来有没要会能让请已将再又很更最先后上下里外时年日号发打回写问讲叫找用做看想知道得地着过之其此每各某该所反表认提负";

const ZH_WORD_LIST: &[&str] = &[
    "张量", "张开", "张贴", "高度", "高效", "高级", "高速", "高亮", "高手", "高兴", "王国", "王者",
    "黄河", "黄色", "方法", "方向", "方式", "方案", "方便", "方面", "程序", "程度", "温度", "白色",
    "金额", "金融", "江湖", "石头", "马上", "周期", "周末", "周围", "周边", "文件", "文本", "文档",
    "文字", "文章", "余额", "安全", "安装", "安排", "钱包", "叶子", "毛病", "毛利", "毛重", "毛坯",
    "毛巾", "毛衣", "万一", "雷达", "宋体", "常量", "常用", "常见", "向量", "向上", "全部", "全局",
    "全面", "史上", "易用", "武器", "时间", "时候", "明天", "明确", "明白", "任何", "任务", "任意",
    "华为", "管理", "简单", "简介", "范围", "许多", "许可", "包括", "包含", "关于", "关系", "关闭",
    "连接", "成功", "成为", "应用", "应该", "单位", "单元", "单独", "司机", "车辆", "车子", "路径",
    "路由", "林业", "龙头", "柏林", "米饭", "宁可", "师傅", "老师", "老板", "老婆", "老公", "老家",
    "小时", "小心", "小说", "小姐", "小孩", "小组", "周一", "周二", "周三", "周四", "周五", "周六",
    "周日", "周天", "文案", "文风", "文化", "文学", "文明", "文献", "文法", "文具", "方块", "方针",
    "方程", "方框", "关键", "关注", "关联", "关心", "关掉", "项目", "成本", "成员", "成果", "成绩",
    "成熟", "成就", "解决", "解析", "解释", "解码", "段落", "章节", "颜色", "蓝色", "查询", "查看",
    "查找", "单词", "单个", "单击", "包装", "包名", "时区", "时长", "时段", "时刻", "时代", "季度",
    "严格", "严重", "曾经", "麻烦", "安卓", "谷歌", "常规", "常数", "边框", "边界", "边缘", "付费",
    "付款", "路线", "简洁", "简历", "简化", "范例", "游戏", "游客", "商品", "商店", "商业", "左边",
    "左侧", "焦点", "毕竟", "尚未", "陆续", "连续", "连线", "林间", "林区", "谢谢", "顾客", "顾问",
    "房间", "房子", "高端", "高层", "古代", "古典", "农业", "司法", "施工", "卫生", "荣誉", "宗旨",
    "齐全", "凌晨", "冷却", "蒙版", "曲线", "黄金", "白天", "白板", "白名", "金钱", "石油", "夏天",
    "夏季", "唐朝", "宋朝", "秦朝", "申请", "符号", "景色", "费用", "舒服", "辛苦", "纪律", "席位",
    "车间", "管道", "何时", "何况", "于是", "余下", "杜绝", "罗列", "程式", "叶片", "涂层", "沙发",
    "池子", "巩固", "迟到", "仲裁", "钟点", "钟表", "向导", "史诗", "易懂", "马路", "马虎", "汤汁",
    "朱红", "阳光", "任职", "董事", "边距", "边栏", "尚需",
];

const ZH_DICT_TEXT: &str = include_str!("../../../internal/redact/zhdict.txt");
static ZH_DICT: LazyLock<HashSet<&'static str>> = LazyLock::new(|| {
    ZH_DICT_TEXT
        .split('\n')
        .filter(|line| !line.starts_with('#'))
        .flat_map(str::split_whitespace)
        .collect()
});

const ZH_COLOURS: &str = "红橙黄绿蓝紫黑白灰褐棕粉赤";
const ZH_NOUN_ENDS: &str =
    "词单字性率值码型键框栏库器类表量度点线层期区图版式页数论员价计费件名夹帧戳";

fn runes2(words: &[&'static str]) -> HashSet<&'static str> {
    words.iter().copied().collect()
}

fn runes(s: &str) -> HashSet<char> {
    s.chars().collect()
}

fn zh_firsts() -> String {
    ZH_COMPOUND
        .iter()
        .filter_map(|word| word.chars().next())
        .collect()
}

static ZH_WORDS: LazyLock<HashSet<&'static str>> = LazyLock::new(|| runes2(ZH_WORD_LIST));
static IS_SURNAME: LazyLock<HashSet<char>> = LazyLock::new(|| runes(ZH_SURNAMES));
static IS_NICK: LazyLock<HashSet<char>> = LazyLock::new(|| runes(ZH_NICK_SURNAMES));
static NOT_GIVEN: LazyLock<HashSet<char>> = LazyLock::new(|| runes(ZH_NOT_GIVEN));
static MAY_START: LazyLock<HashSet<char>> =
    LazyLock::new(|| runes(&format!("{}{}小老", ZH_SURNAMES, zh_firsts())));

fn zh_word_shaped(v: &str) -> bool {
    let rs: Vec<char> = v.chars().collect();
    if rs.len() < 2 {
        return false;
    }
    let mut colour = true;
    for &r in &rs {
        if !is_han(r) {
            return false;
        }
        colour = colour && ZH_COLOURS.contains(r);
    }
    if colour || rs[rs.len() - 1] == '色' {
        return true;
    }
    let two: String = rs[..2].iter().collect();
    match rs.len() {
        2 => ZH_WORDS.contains(two.as_str()) || ZH_DICT.contains(two.as_str()),
        3 => {
            (ZH_WORDS.contains(two.as_str()) || ZH_DICT.contains(two.as_str()))
                && ZH_NOUN_ENDS.contains(rs[2])
        }
        _ => false,
    }
}

fn zh_word_not_name(s: &str, a: usize, b: usize) -> bool {
    str_window(s, a, b).is_some_and(zh_word_shaped)
        && !ends_any(str_window(s, 0, a).unwrap_or(""), ZH_ROLES, true)
        && !starts_any(str_window(s, b, s.len()).unwrap_or(""), ZH_TITLES)
}

const ZH_ROLES: &[&str] = &[
    "客户",
    "联系人",
    "作者",
    "提交者",
    "审核人",
    "审批人",
    "负责人",
    "经办人",
    "收件人",
    "发件人",
    "收货人",
    "申请人",
    "报告人",
    "同事",
    "姓名",
    "名字",
    "署名",
    "签名",
    "我叫",
    "他叫",
    "她叫",
    "名叫",
    "叫做",
    "尊敬的",
    "亲爱的",
    "致",
    "@",
];
const ZH_BEFORE: &[&str] = &[
    "给", "找", "问", "让", "告诉", "通知", "联系", "抄送", "转给", "交给", "一下", "叫", "和",
    "与", "跟", "说", "请", "我是", "他是", "她是",
];
const ZH_AFTER: &[&str] = &[
    "先生", "女士", "小姐", "老师", "同学", "同志", "经理", "总监", "主任", "师傅", "医生", "律师",
    "教授", "博士", "说", "讲", "表示", "认为", "反馈", "提到", "提交", "负责", "告诉", "回复",
    "发", "打", "明天", "今天", "昨天", "已经", "他", "她",
];
const ZH_ANY_AFTER: &[&str] = &[
    "提交", "负责", "回复", "明天", "今天", "昨天", "已经", "他", "她",
];
const ZH_ASK_VERBS: &[&str] = &[
    "问", "找", "叫", "喊", "催", "请", "联系", "通知", "告诉", "提醒", "回复", "答复", "拜访",
    "采访", "抄送", "转告", "感谢", "谢谢", "艾特", "@",
];
const ZH_TITLES: &[&str] = &[
    "先生", "女士", "小姐", "老师", "同学", "同志", "经理", "总监", "主任", "师傅", "医生", "律师",
    "教授", "博士",
];

fn zh_word(s: &str) -> bool {
    if s.chars().count() < 2 {
        return false;
    }
    let end = s.char_indices().nth(2).map_or(s.len(), |(i, _)| i);
    ZH_WORDS.contains(&s[..end])
}

fn zh_name_spans(s: &str, person: &[Span], nicks: bool) -> Vec<Span> {
    if !has_han(s) {
        return Vec::new();
    }
    let mut cs = Vec::new();
    let mut i = 0;
    while i < s.len() {
        let (a, b, ok) = zh_name(s, i);
        if b == 0 {
            let (_, n) = decode_first(window(s, i, s.len()));
            i += n.max(1);
            continue;
        }
        i = b;
        let value = str_window(s, a, b).unwrap_or("");
        if nicks && !zh_nick(value) || zh_word_not_name(s, a, b) {
            continue;
        }
        cs.push(Span {
            start: a,
            end: b,
            kind: if ok {
                "PERSON".to_string()
            } else {
                String::new()
            },
            by: BY_MODEL,
            score: 0.0,
            bare: false,
        });
    }
    let mut starts = HashSet::new();
    let mut ends = HashSet::new();
    for p in person {
        starts.insert(p.start);
        ends.insert(p.end);
    }
    for c in &cs {
        if !c.kind.is_empty() {
            starts.insert(c.start);
            ends.insert(c.end);
        }
    }
    let mut grew = true;
    while grew {
        grew = false;
        for i in 0..cs.len() {
            if cs[i].kind.is_empty() && joined(s, &cs[i], &starts, &ends) {
                let (start, end) = (cs[i].start, cs[i].end);
                cs[i].kind = "PERSON".to_string();
                grew = true;
                starts.insert(start);
                ends.insert(end);
            }
        }
    }
    cs.into_iter().filter(|c| !c.kind.is_empty()).collect()
}

fn zh_nick(name: &str) -> bool {
    let mut chars = name.chars();
    let (Some(r), Some(r2), None) = (chars.next(), chars.next(), chars.next()) else {
        return false;
    };
    (r == '小' || r == '老') && IS_NICK.contains(&r2)
}

fn joined(s: &str, c: &Span, starts: &HashSet<usize>, ends: &HashSet<usize>) -> bool {
    for j in ["和", "与", "跟", "及", "、"] {
        if str_window(s, c.end, s.len()).unwrap_or("").starts_with(j)
            && starts.contains(&(c.end + j.len()))
            || str_window(s, 0, c.start).unwrap_or("").ends_with(j)
                && ends.contains(&(c.start - j.len()))
        {
            return true;
        }
    }
    false
}

fn zh_name(s: &str, i: usize) -> (usize, usize, bool) {
    let Some(rest) = str_window(s, i, s.len()) else {
        return (0, 0, false);
    };
    let Some(r) = rest.chars().next() else {
        return (0, 0, false);
    };
    if !MAY_START.contains(&r) {
        return (0, 0, false);
    }
    let mut sur = 0;
    for &compound in ZH_COMPOUND {
        if rest.starts_with(compound) {
            sur = compound.len();
            break;
        }
    }
    let mut nick = false;
    if sur == 0 {
        let n = r.len_utf8();
        if (r == '小' || r == '老') && rest.len() > n {
            let r2 = rest[n..].chars().next().unwrap_or('\u{fffd}');
            if IS_NICK.contains(&r2) {
                sur = n + r2.len_utf8();
                nick = true;
            }
        } else if IS_SURNAME.contains(&r) {
            sur = n;
        }
    }
    if sur == 0 {
        return (0, 0, false);
    }
    let mut ends = Vec::new();
    if nick {
        ends.push(i + sur);
    } else {
        let mut at = i + sur;
        for _ in 0..2 {
            if at >= s.len() {
                break;
            }
            let Some(tail) = str_window(s, at, s.len()) else {
                break;
            };
            let Some(r) = tail.chars().next() else {
                break;
            };
            if !is_han(r) || NOT_GIVEN.contains(&r) {
                break;
            }
            at += r.len_utf8();
            ends.push(at);
        }
    }
    if ends.is_empty() || zh_word(rest) {
        return (0, 0, false);
    }
    let before = str_window(s, 0, i).unwrap_or("");
    let role = ends_any(before, ZH_ROLES, true);
    let mut verb = ends_any(before, ZH_BEFORE, false);
    for j in ["和", "与"] {
        if let Some(t) = before.strip_suffix(j) {
            if verb {
                verb = person_before(t);
            }
        }
    }
    if let Some(t) = before.strip_suffix("一下") {
        if verb {
            verb = ends_any(t, ZH_ASK_VERBS, false);
        }
    }
    let start = sentence_start(before);
    if !role && !verb && !start {
        return (0, 0, false);
    }
    if !nick {
        for title in ZH_TITLES.iter().copied().chain(["总"]) {
            let tail = str_window(s, i + sur, s.len()).unwrap_or("");
            if tail.starts_with(title) && !(title == "总" && zh_total(&tail[title.len()..])) {
                return (i, i + sur + title.len(), true);
            }
        }
    }
    for &end in ends.iter().rev() {
        let after = str_window(s, end, s.len()).unwrap_or("");
        if starts_any(after, ZH_AFTER)
            && !word_after(after)
            && (role || verb || !starts_any(after, ZH_ANY_AFTER))
        {
            return (i, end, true);
        } else if (role || verb) && ends_word(after) {
            return (i, end, true);
        }
    }
    if role {
        return (i, ends[ends.len() - 1], true);
    }
    (i, ends[ends.len() - 1], false)
}

fn zh_total(s: &str) -> bool {
    s.chars()
        .next()
        .is_some_and(|r| "是结共体之数计线量部归算会得要".contains(r))
}

fn ends_word(s: &str) -> bool {
    s.is_empty() || s.chars().next().is_some_and(|r| !is_han(r))
}

fn sentence_start(s: &str) -> bool {
    let s = s.trim_end_matches([' ', '\t', '\u{3000}']);
    if s.is_empty() {
        return true;
    }
    s.chars()
        .last()
        .is_some_and(|r| is_punct(r) || r.is_whitespace())
}

fn word_after(s: &str) -> bool {
    for word in ["说明", "说法", "讲解", "讲座", "讲义", "讲究"] {
        if s.starts_with(word) {
            return !s.starts_with("说明天");
        }
    }
    for verb in ["发", "打"] {
        if let Some(tail) = s.strip_prefix(verb) {
            return tail
                .chars()
                .next()
                .is_some_and(|r| is_han(r) && !"了个给过一".contains(r));
        }
    }
    false
}

fn person_before(s: &str) -> bool {
    if s.chars().last().is_some_and(|r| "我你您他她们".contains(r)) {
        return true;
    }
    let rs: Vec<char> = s.chars().collect();
    for n in 2..=4.min(rs.len()) {
        let u: String = rs[rs.len() - n..].iter().collect();
        if !MAY_START.contains(&rs[rs.len() - n]) || !has_han(&u) {
            continue;
        }
        if !zh_word(&u) {
            return true;
        }
    }
    false
}

fn zh_trim(s: &str, a: usize, b: usize) -> (usize, usize) {
    let Some(mut v) = str_window(s, a, b) else {
        return (a, b);
    };
    if !has_han(v) {
        return (a, b);
    }
    let mut han = false;
    for (k, r) in v.char_indices() {
        if han && is_punct(r) && r != '·' && r != '・' && v[..k].chars().count() >= 2 {
            v = &v[..k];
            break;
        }
        han = han || is_han(r);
    }
    for (k, _) in v.char_indices() {
        if v[..k].chars().count() >= 2 && starts_any(&v[k..], ZH_TITLES) {
            v = &v[..k];
            break;
        }
    }
    (a, a + v.len())
}

fn has_han(s: &str) -> bool {
    s.chars().any(|r| r >= '\u{3400}' && is_han(r))
}
