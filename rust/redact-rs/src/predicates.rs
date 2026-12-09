//! Predicate port of `internal/redact/redact.go`, `fieldvalue.go`, `phone.go`,
//! `ids.go` (`nameWords`), `model.go` (`isSpace`, `isASCII`), `more.go`,
//! `crypto.go`, `thingname.go`, and `shape.go` (`namedValue`, `splitName`).
//!
//! UNCERTAIN: Go RE2's `\d`, `\s`, and `\b` are ASCII-oriented, while Rust
//! `regex` gives them Unicode semantics by default. Patterns are deliberately
//! kept byte-for-byte as their final Go text, as they are in `rules_data`.
//! UNCERTAIN: `dateOK` uses `time.Local`; std has no local-timezone database.
//! This port uses UTC for today's date and for the one-year cutoff, while
//! retaining Go `time.Date`/`AddDate` calendar normalization.
//! UNCERTAIN: direct calls outside the rule regexes may expose small textual
//! IPv6 parsing differences between `netip.ParseAddr` and `std::net::IpAddr`.

use crate::re_utils::go_regex;
use std::collections::HashSet;
use std::net::IpAddr;
use std::sync::LazyLock;
use std::time::{SystemTime, UNIX_EPOCH};

use regex::Regex;

use crate::rules_data::{ALNUM, DIGITS, SECRET_CH, TOKEN_CH};

/// Go's `strings.ToUpper` per rune: full multi-rune mappings stay unchanged.
pub fn go_upper(c: char) -> char {
    let mut it = c.to_uppercase();
    match (it.next(), it.next()) {
        (Some(first), None) => first,
        _ => c,
    }
}

/// Go's `strings.ToLower` per rune, including its special simple mapping of İ.
pub fn go_lower(c: char) -> char {
    if c == '\u{130}' {
        return 'i';
    }
    let mut it = c.to_lowercase();
    match (it.next(), it.next()) {
        (Some(first), None) => first,
        _ => c,
    }
}

pub fn go_to_upper(s: &str) -> String {
    s.chars().map(go_upper).collect()
}

pub fn go_to_lower(s: &str) -> String {
    s.chars().map(go_lower).collect()
}

fn window(s: &str, a: usize, b: usize) -> &[u8] {
    s.as_bytes().get(a..b).unwrap_or(&[])
}

fn str_window(s: &str, a: usize, b: usize) -> Option<&str> {
    std::str::from_utf8(window(s, a, b)).ok()
}

fn find_bytes(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    if needle.is_empty() {
        return Some(0);
    }
    haystack
        .windows(needle.len())
        .position(|part| part == needle)
}

fn find_bytes_from(haystack: &[u8], needle: &[u8], from: usize) -> Option<usize> {
    if from > haystack.len() {
        return None;
    }
    find_bytes(&haystack[from..], needle).map(|i| i + from)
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

fn trim_cutset_end<'a>(s: &'a str, cutset: &str) -> &'a str {
    s.trim_end_matches(|c| cutset.contains(c))
}

fn trim_cutset_start<'a>(s: &'a str, cutset: &str) -> &'a str {
    s.trim_start_matches(|c| cutset.contains(c))
}

fn trim_cutset<'a>(s: &'a str, cutset: &str) -> &'a str {
    s.trim_matches(|c| cutset.contains(c))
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

fn go_to_lower_bytes(bytes: &[u8]) -> String {
    let mut out = String::new();
    let mut i = 0;
    while i < bytes.len() {
        let (r, n) = decode_first(&bytes[i..]);
        out.push(go_lower(r));
        i += n.max(1);
    }
    out
}

fn fields_func<F>(s: &str, mut separator: F) -> Vec<&str>
where
    F: FnMut(char) -> bool,
{
    s.split(|c| separator(c))
        .filter(|part| !part.is_empty())
        .collect()
}

fn byte_fields_func<F>(bytes: &[u8], mut separator: F) -> Vec<&[u8]>
where
    F: FnMut(u8) -> bool,
{
    let mut out = Vec::new();
    let mut start = 0;
    for i in 0..=bytes.len() {
        if i == bytes.len() || separator(bytes[i]) {
            if i > start {
                out.push(&bytes[start..i]);
            }
            start = i + 1;
        }
    }
    out
}

fn not_all_first_byte(v: &str) -> bool {
    let bytes = v.as_bytes();
    !bytes.is_empty() && bytes.iter().any(|&c| c != bytes[0])
}

pub fn is_space(c: u8) -> bool {
    matches!(c, b' ' | b'\t' | b'\n' | b'\r')
}

pub fn is_ascii(v: &str) -> bool {
    v.as_bytes().iter().all(|&c| c < 0x80)
}

pub fn contains_any(s: &str, subs: &[&str]) -> bool {
    subs.iter().any(|sub| s.contains(sub))
}

pub fn lower_ascii(s: &str) -> String {
    let mut bytes = s.as_bytes().to_vec();
    for c in &mut bytes {
        if c.is_ascii_uppercase() {
            *c += b'a' - b'A';
        }
    }
    String::from_utf8(bytes).expect("ASCII case mapping preserves UTF-8")
}

pub fn lower_all(names: &[&str]) -> Vec<String> {
    names.iter().map(|name| go_to_lower(name)).collect()
}

pub fn cjk_named(names: &[&str]) -> Regex {
    go_regex(&format!(
        r#"(?i)(?:{})[ \t]*(?:[:：=][ \t]*|[为為是][ \t]*[:：]?[ \t]*|は[ \t]*|는[ \t]*)?(?:\\?["'“「])?({}{{3,63}}[A-Za-z0-9_\-/+=~!@#%^&*])"#,
        names.join("|"),
        SECRET_CH,
    ))
    .expect("cjkNamed")
}

pub fn not_a_variable(v: &str) -> bool {
    let Some(&first) = v.as_bytes().first() else {
        return false;
    };
    if b"$%{<[*".contains(&first) {
        return false;
    }
    !trim_cutset(v, "*xX.").is_empty()
}

pub fn key_value(v: &str) -> bool {
    if !not_a_variable(v) {
        return false;
    }
    let letter = v.bytes().any(|c| c.is_ascii_alphabetic());
    letter && (v.bytes().any(|c| c.is_ascii_digit()) || v.len() >= 16)
}

pub fn key_at(s: &str, a: usize, b: usize) -> bool {
    let Some(v) = str_window(s, a, b) else {
        return false;
    };
    if path_value(v) || version_value(v) || timestamp_value(v) {
        return false;
    }
    if key_value(v) {
        return true;
    }
    if v.len() < 6 || !v.bytes().all(|c| c.is_ascii_digit()) {
        return false;
    }
    let before = trim_cutset_end(&s[..a], " \t\"'“「\\");
    let after = trim_cutset_start(&s[b..], " \t");
    const KEY_SEPARATORS: &[&str] = &["为", "為", "是", "：", ":", "=", "は", "는"];
    const QUANTITY_UNITS: &[&str] = &[
        "位",
        "比特",
        "字节",
        "字節",
        "个",
        "個",
        "次",
        "秒",
        "毫秒",
        "分钟",
        "分鐘",
        "小时",
        "小時",
        "天",
        "年",
        "bit",
        "byte",
        "ms",
        "sec",
        "min",
        "ビット",
        "バイト",
        "비트",
        "바이트",
    ];
    KEY_SEPARATORS.iter().any(|c| before.ends_with(c))
        && !QUANTITY_UNITS.iter().any(|unit| after.starts_with(unit))
}

pub fn secret_value(v: &str) -> bool {
    if !not_a_variable(v) || v.starts_with("process.env") || v.starts_with("os.") {
        return false;
    }
    v.bytes().any(|c| c.is_ascii_digit()) && v.bytes().any(|c| c.is_ascii_alphabetic())
}

static IDENT_PATH: LazyLock<Regex> =
    LazyLock::new(|| go_regex(r"^[A-Za-z_][A-Za-z0-9_]*(?:\.[A-Za-z0-9_]+)*$").expect("identPath"));

pub fn not_code(s: &str, a: usize, b: usize) -> bool {
    let Some(v) = str_window(s, a, b) else {
        return true;
    };
    if !IDENT_PATH.is_match(v) {
        return true;
    }
    let rest = trim_cutset_start(&s[b..], " \t");
    if rest.starts_with('(') {
        return false;
    }
    let quoted = a > 0 && matches!(s.as_bytes()[a - 1], b'"' | b'\'');
    if quoted || !trim_cutset_end(&s[..a], " \t").ends_with(':') {
        return true;
    }
    rest.is_empty()
        || !rest
            .as_bytes()
            .first()
            .is_some_and(|c| b";,)}]|?&<>".contains(c))
}

pub fn in_userinfo(s: &str, a: usize) -> bool {
    let bytes = s.as_bytes();
    let mut i = a.min(bytes.len());
    while i > 0 && !b" \t\r\n/?#\"'<>@`".contains(&bytes[i - 1]) {
        i -= 1;
    }
    if i < 3 || bytes[i - 1] != b'/' || bytes[i - 2] != b'/' || bytes[i - 3] != b':' {
        return false;
    }
    let j = i - 3;
    let mut k = j;
    while k > 0 && (bytes[k - 1].is_ascii_alphanumeric() || b"+.-".contains(&bytes[k - 1])) {
        k -= 1;
    }
    while k < j && !bytes[k].is_ascii_alphabetic() {
        k += 1;
    }
    k < j
}

pub fn not_userinfo(s: &str, a: usize, _b: usize) -> bool {
    !in_userinfo(s, a)
}

pub fn email_at(s: &str, a: usize, b: usize) -> bool {
    let bytes = s.as_bytes();
    if a > 0 && bytes.get(a - 1) == Some(&b'.') {
        return false;
    }
    if b + 1 < bytes.len() && bytes[b] == b'.' && TOKEN_CH.as_bytes().contains(&bytes[b + 1]) {
        return false;
    }
    not_userinfo(s, a, b)
}

pub fn hidden_in_url(s: &str, a: usize, b: usize) -> bool {
    let bytes = s.as_bytes();
    let pw = window(s, a, b);
    let i = window(s, 0, a).windows(2).rposition(|part| part == b"//");
    let Some(i) = i else {
        return true;
    };
    if a == 0 || bytes[a - 1] != b':' {
        return true;
    }
    if window(s, i + 2, a - 1) == pw {
        return false;
    }
    let mut end = b + 1;
    while end < bytes.len() && !b" \t\r\n\"'<>`\\)]}".contains(&bytes[end]) {
        end += 1;
    }
    if b + 1 > end {
        return true;
    }
    for part in byte_fields_func(window(s, b + 1, end), |c| b"/:.?#&=;,@".contains(&c)) {
        if part == pw {
            return false;
        }
    }
    true
}

pub fn not_a_slug(v: &str) -> bool {
    if v.bytes().any(|c| c.is_ascii_uppercase()) {
        return true;
    }
    let tail = v.strip_prefix("sk-").unwrap_or(v);
    if !tail
        .chars()
        .any(|r| r != '-' && r != '_' && !r.is_ascii_digit() && !matches!(r, 'a'..='f'))
    {
        return true;
    }
    for word in fields_func(v, |r| r == '-' || r == '_') {
        if word.len() >= 16 {
            return true;
        }
    }
    false
}

pub fn header_value(v: &str) -> bool {
    let v = v.trim();
    if v.is_empty() || !not_a_variable(v) {
        return false;
    }
    let not_letter = |r: char| !r.is_ascii_alphabetic();
    let fields: Vec<&str> = v.split_whitespace().collect();
    if fields.len() == 1 || fields.len() == 2 && !fields[0].chars().any(not_letter) {
        let credential = fields[fields.len() - 1];
        return credential.len() >= 8
            && not_a_variable(credential)
            && credential.chars().any(not_letter);
    }
    for item in v.split(';') {
        let item = item.trim();
        if item.is_empty() {
            continue;
        }
        let Some((name, _)) = item.split_once('=') else {
            return false;
        };
        if name.is_empty() || name.contains([' ', '\t']) {
            return false;
        }
    }
    v.contains('=')
}

pub fn not_a_plain_key(s: &str, a: usize, _b: usize) -> bool {
    let bytes = s.as_bytes();
    let mut i = a.min(bytes.len());
    while i > 0 && b"\"' \t:=".contains(&bytes[i - 1]) {
        i -= 1;
    }
    let end = i;
    let allowed = format!("{ALNUM}_.-");
    while i > 0 && allowed.as_bytes().contains(&bytes[i - 1]) {
        i -= 1;
    }
    let name = lower_ascii(str_window(s, i, end).unwrap_or(""));
    !name.ends_with("sort_key")
        && !name.ends_with("cache_key")
        && !name.ends_with("prompt_cache_key")
        && !name.ends_with("public_key")
}

pub fn not_plain_key_or_code(s: &str, a: usize, b: usize) -> bool {
    not_a_plain_key(s, a, b) && not_code(s, a, b)
}

pub fn named_secret_at(s: &str, a: usize, b: usize) -> bool {
    not_plain_key_or_code(s, a, b) && field_at(s, a, b)
}

static SCALE_RE: LazyLock<Regex> =
    LazyLock::new(|| go_regex(r"^[0-9]+(?:\.[0-9]+)?x$").expect("scaleRe"));

const FILE_EXTS: &[&str] = &[
    "jpg", "jpeg", "png", "gif", "webp", "svg", "heic", "heif", "avif", "bmp", "tif", "tiff",
    "ico", "icns", "pdf", "svgz", "apng", "jxl", "psd", "eps", "lottie", "mp4", "m4v", "webm",
    "mkv", "avi", "mp3", "m4a", "wav", "ogg", "flac", "aac", "ttf", "otf", "woff", "woff2", "eot",
    "json", "yaml", "yml", "toml", "xml", "txt", "csv", "tsv", "log", "html", "htm", "css", "scss",
    "less", "js", "mjs", "cjs", "jsx", "ts", "tsx", "doc", "docx", "xls", "xlsx", "ppt", "pptx",
    "gz", "tgz", "tar", "rar", "7z", "dmg",
];
const SCALE_EXTS: &[&str] = &["zip", "mov", "md", "map"];
const DOC_FILES: &[&str] = &[
    "agents.md",
    "claude.md",
    "gemini.md",
    "readme.md",
    "skill.md",
    "changelog.md",
    "contributing.md",
    "license.md",
    "lessons.md",
    "todo.md",
    "copilot-instructions.md",
    "crush.md",
    "qwen.md",
    "iflow.md",
    "warp.md",
];
const LOCAL_TLDS: &[&str] = &[
    "local",
    "internal",
    "lan",
    "corp",
    "home",
    "intranet",
    "localdomain",
];

pub fn file_host(host: &str) -> bool {
    let dot = host.rfind('.').map(|i| i as isize).unwrap_or(-1);
    let ext = if dot < 0 {
        host
    } else {
        &host[dot as usize + 1..]
    };
    FILE_EXTS.contains(&ext)
        || dot > 0 && SCALE_EXTS.contains(&ext) && SCALE_RE.is_match(&host[..dot as usize])
}

pub fn file_stem(host: &str) -> String {
    let mut stem = host.to_string();
    loop {
        let Some(dot) = stem.rfind('.') else {
            return stem;
        };
        if !FILE_EXTS.contains(&&stem[dot + 1..]) {
            return stem;
        }
        stem.truncate(dot);
    }
}

pub fn mail_host(local: &str, host: &str) -> bool {
    if local.ends_with('@') || !host.contains('.') || trim_cutset(host, ".") != host {
        return false;
    }
    const LINKER_WORDS: &[&str] = &["plt", "got", "sec", "iplt", "igot"];
    let mut linker = true;
    for label in host.split('.') {
        if label.is_empty()
            || label
                .chars()
                .any(|r| r < '\u{80}' && r != '-' && !r.is_ascii_lowercase() && !r.is_ascii_digit())
        {
            return false;
        }
        if !LINKER_WORDS.contains(&label) {
            linker = false;
        }
    }
    !linker
}

pub fn mail_tld(tld: &str) -> bool {
    LOCAL_TLDS.contains(&tld) || MAIL_ICANN_TLDS.binary_search(&tld).is_ok()
}

pub fn real_email(v: &str) -> bool {
    let Some(at) = v.rfind('@') else {
        return false;
    };
    if v[..at].eq_ignore_ascii_case("git") {
        return false;
    }
    let mut host = go_to_lower(&v[at + 1..]);
    if !mail_host(&v[..at], &host) {
        return false;
    }
    if file_host(&host) {
        host = file_stem(&host);
        if !host.contains('.') || file_host(&host) || !mail_host(&v[..at], &host) {
            return false;
        }
    }
    let tld = host.rsplit('.').next().unwrap_or(&host);
    if DOC_FILES.contains(&host.as_str()) || !mail_tld(tld) {
        return false;
    }
    for fake in [
        "example.com",
        "example.org",
        "example.net",
        "localhost",
        ".test",
        ".invalid",
        ".example",
    ] {
        if host == fake.trim_start_matches('.') || host.ends_with(fake) {
            return false;
        }
    }
    !host.starts_with("noreply") && !v.contains("noreply@")
}

pub fn chinese_id(v: &str) -> bool {
    const WEIGHTS: &[u32; 17] = &[7, 9, 10, 5, 8, 4, 2, 1, 6, 3, 7, 9, 10, 5, 8, 4, 2];
    let bytes = v.as_bytes();
    if bytes.len() != 18 || !bytes[..17].iter().all(u8::is_ascii_digit) {
        return false;
    }
    let sum: u32 = (0..17)
        .map(|i| u32::from(bytes[i] - b'0') * WEIGHTS[i])
        .sum();
    bytes[17].to_ascii_uppercase() == b"10X98765432"[(sum % 11) as usize]
}

pub fn luhn(v: &str) -> bool {
    let digits: Vec<u32> = v
        .chars()
        .filter_map(|c| c.is_ascii_digit().then(|| c as u32 - '0' as u32))
        .collect();
    if !(15..=19).contains(&digits.len()) {
        return false;
    }
    let mut sum = 0;
    for (i, &digit) in digits.iter().rev().enumerate() {
        let mut d = digit;
        if i % 2 == 1 {
            d *= 2;
            if d > 9 {
                d -= 9;
            }
        }
        sum += d;
    }
    sum % 10 == 0
}

static VERSION_RANGE_RE: LazyLock<Regex> = LazyLock::new(|| {
    go_regex(concat!(
        r"^(?:[~^]|[<>=!~]=?|==)?[vV]?\d+(?:\.\d+)+",
        r"(?:[-+._]?(?:(?i:alpha|beta|rc|pre|preview|post|dev|canary|next|nightly|snapshot|release|final|ga|stable|build|incubating)\d*|[abcmABCM]\d+|\d+))*$"
    ))
    .expect("versionRangeRe")
});
static STAMP_RE: LazyLock<Regex> = LazyLock::new(|| {
    go_regex(
        r"^\d{4}-\d{1,2}-\d{1,2}[Tt]\d{1,2}(?::\d{1,2}){0,2}(?:\.\d+)?(?:[Zz]|[+-]\d{2}:?\d{2})?$",
    )
    .expect("stampRe")
});
static SKILL_SLUG_RE: LazyLock<Regex> =
    LazyLock::new(|| go_regex(r"^[a-z0-9]+(?:-[a-z0-9]+)+$").expect("skillSlugRe"));
static LINE_REF_RE: LazyLock<Regex> =
    LazyLock::new(|| go_regex(r"^L?\d+(?:[-–:]L?\d+)*[.,;:]?$").expect("lineRefRe"));
static IDENT_RE: LazyLock<Regex> = LazyLock::new(|| {
    go_regex(r"^[A-Za-z_][A-Za-z0-9_]*(?:\.[A-Za-z_][A-Za-z0-9_]*)*$").expect("identRe")
});
static NEXT_FIELD_RE: LazyLock<Regex> = LazyLock::new(|| {
    go_regex(r"^(?:[A-Z_][A-Z0-9_]*|[a-z_][a-z0-9_-]*|--?[A-Za-z][A-Za-z0-9_-]*)=[^=]")
        .expect("nextFieldRe")
});

pub fn version_value(v: &str) -> bool {
    VERSION_RANGE_RE.is_match(v)
}

pub fn timestamp_value(v: &str) -> bool {
    STAMP_RE.is_match(v)
}

pub fn line_ref(v: &str) -> bool {
    LINE_REF_RE.is_match(v)
}

pub fn skill_name(s: &str, a: usize, b: usize) -> bool {
    let Some(v) = str_window(s, a, b) else {
        return false;
    };
    if a < 2 || s.as_bytes()[a - 1] != b':' || !SKILL_SLUG_RE.is_match(v) || not_a_slug(v) {
        return false;
    }
    let bytes = s.as_bytes();
    let mut i = a - 1;
    while i > 0 && b"abcdefghijklmnopqrstuvwxyz0123456789-".contains(&bytes[i - 1]) {
        i -= 1;
    }
    i < a - 1
        && (i == 0 || !format!("{ALNUM}_.").as_bytes().contains(&bytes[i - 1]))
        && SKILL_SLUG_RE.is_match(str_window(s, i, a - 1).unwrap_or(""))
}

const SOURCE_EXTS: &[&str] = &[
    "go", "ts", "tsx", "mts", "cts", "js", "jsx", "mjs", "cjs", "py", "pyi", "rb", "rs", "java",
    "kt", "kts", "swift", "c", "h", "cc", "cpp", "cxx", "hpp", "hh", "m", "mm", "cs", "fs", "php",
    "scala", "dart", "lua", "zig", "nim", "ex", "exs", "erl", "hs", "ml", "clj", "r", "jl", "sh",
    "bash", "zsh", "fish", "ps1", "vue", "svelte", "astro", "md", "mdx", "rst", "sql", "proto",
    "graphql", "gradle", "html", "css", "scss", "less", "json", "jsonc", "yaml", "yml", "toml",
    "xml", "tf", "ipynb",
];

pub fn file_field(s: &str, a: usize) -> bool {
    let bytes = s.as_bytes();
    let mut i = a.min(bytes.len());
    while i > 0 && b" \t\"'\\".contains(&bytes[i - 1]) {
        i -= 1;
    }
    if i == 0 || !matches!(bytes[i - 1], b':' | b'=') {
        return false;
    }
    i -= 1;
    while i > 0 && b" \t\"'\\".contains(&bytes[i - 1]) {
        i -= 1;
    }
    let end = i;
    let allowed = format!("{ALNUM}_.-");
    while i > 0 && allowed.as_bytes().contains(&bytes[i - 1]) {
        i -= 1;
    }
    let name = str_window(s, i, end).unwrap_or("");
    if name.is_empty() {
        return false;
    }
    if i > 0 && matches!(bytes[i - 1], b'/' | b'\\') {
        return true;
    }
    name.rfind('.')
        .is_some_and(|dot| dot > 0 && SOURCE_EXTS.contains(&lower_ascii(&name[dot + 1..]).as_str()))
}

const PATH_ROOTS: &[&str] = &[
    "Users",
    "home",
    "tmp",
    "private",
    "var",
    "etc",
    "run",
    "opt",
    "usr",
    "mnt",
    "Volumes",
    "root",
    "srv",
    "data",
    "workspace",
    "workspaces",
    "app",
    "Applications",
    "Library",
    "System",
    "proc",
    "dev",
    "sys",
    "nix",
];

pub fn path_value(v: &str) -> bool {
    if v.contains(['+', '=']) {
        return false;
    }
    for prefix in ["~/", "./", "../"] {
        if v.starts_with(prefix) && v.len() > prefix.len() {
            return true;
        }
    }
    if !v.starts_with('/') {
        return false;
    }
    let Some((first, rest)) = v[1..].split_once('/') else {
        return false;
    };
    !rest.is_empty() && PATH_ROOTS.contains(&first)
}

const SECRET_WORDS: &[&str] = &[
    "token",
    "tokens",
    "secret",
    "secrets",
    "password",
    "passwords",
    "passwd",
    "pwd",
    "key",
    "keys",
    "apikey",
    "credential",
    "credentials",
];

pub fn ident_words(v: &str) -> Vec<String> {
    let mut out = Vec::new();
    for part in fields_func(v, |r| r == '_' || r == '.') {
        let bytes = part.as_bytes();
        let mut start = 0;
        for i in 1..bytes.len() {
            if bytes[i].is_ascii_uppercase() && bytes[i - 1].is_ascii_lowercase() {
                out.push(part[start..i].to_string());
                start = i;
            }
        }
        out.push(part[start..].to_string());
    }
    out
}

pub fn names_a_secret(v: &str) -> bool {
    if !IDENT_RE.is_match(v) {
        return false;
    }
    if !v
        .as_bytes()
        .first()
        .is_some_and(|c| (*c as char).is_lowercase())
        && !v.contains(['_', '.'])
    {
        return false;
    }
    let mut words = 0;
    let mut named = false;
    for mut word in ident_words(v) {
        if !word.chars().any(char::is_alphabetic) {
            continue;
        }
        words += 1;
        if let Some(i) = word.find(|c: char| c.is_ascii_digit()) {
            word.truncate(i);
        }
        if SECRET_WORDS.contains(&go_to_lower(&word).as_str()) {
            named = true;
        }
    }
    words >= 2 && named
}

pub fn field_at(s: &str, a: usize, b: usize) -> bool {
    if !not_code(s, a, b) {
        return false;
    }
    let Some(v) = str_window(s, a, b) else {
        return false;
    };
    if v.as_bytes().first() == Some(&b'=') {
        return false;
    }
    !file_field(s, a)
        && !line_ref(v)
        && !path_value(v)
        && !names_a_secret(v)
        && !skill_name(s, a, b)
        && !version_value(v)
        && !timestamp_value(v)
}

pub fn next_field(s: &str, a: usize, b: usize) -> bool {
    a > 0
        && matches!(s.as_bytes().get(a - 1), Some(b' ' | b'\t'))
        && NEXT_FIELD_RE.is_match(str_window(s, a, b).unwrap_or(""))
}

/// Go `FindAllStringSubmatchIndex`, with next-field matches dropped and the
/// search restarted at the would-be value. Unmatched groups remain `-1`.
pub fn field_matches(re: &Regex, s: &str) -> Vec<Vec<isize>> {
    let mut out = Vec::new();
    let mut at = 0usize;
    loop {
        let mut again = None;
        for captures in re.captures_iter(&s[at..]) {
            let mut m = Vec::with_capacity(captures.len() * 2);
            for group in captures.iter() {
                if let Some(group) = group {
                    m.push((group.start() + at) as isize);
                    m.push((group.end() + at) as isize);
                } else {
                    m.push(-1);
                    m.push(-1);
                }
            }
            if m.len() > 3 && m[2] > at as isize {
                let a = m[2] as usize;
                let b = m[3] as usize;
                if next_field(s, a, b) {
                    again = Some(a);
                    break;
                }
            }
            out.push(m);
        }
        let Some(next) = again else {
            return out;
        };
        at = next;
    }
}

pub fn name_words(name: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut word = Vec::new();
    fn flush(word: &mut Vec<u8>, out: &mut Vec<String>) {
        if !word.is_empty() {
            out.push(String::from_utf8(std::mem::take(word)).expect("nameWords ASCII"));
        }
    }
    let bytes = name.as_bytes();
    for (i, &c) in bytes.iter().enumerate() {
        match c {
            b'_' | b'-' | b'.' => flush(&mut word, &mut out),
            b'A'..=b'Z' => {
                if i > 0 && bytes[i - 1].is_ascii_lowercase() {
                    flush(&mut word, &mut out);
                }
                word.push(c + b'a' - b'A');
            }
            _ => word.push(c),
        }
    }
    flush(&mut word, &mut out);
    out
}

const PHONE_WORDS: &[&str] = &[
    "phone",
    "phones",
    "mobile",
    "mobiles",
    "tel",
    "telephone",
    "cell",
    "cellphone",
    "contact",
    "contacts",
    "whatsapp",
    "sms",
    "msisdn",
    "fax",
];
const PHONE_MARKS: &[&str] = &["手机", "电话", "電話", "联系", "聯繫", "联络"];
const ID_WORDS: &[&str] = &[
    "order",
    "id",
    "uid",
    "no",
    "no.",
    "#",
    "number",
    "ticket",
    "invoice",
    "trace",
    "span",
    "req",
    "request",
    "build",
    "run",
    "job",
    "task",
    "commit",
    "session",
    "inode",
    "offset",
    "seq",
    "pid",
    "tweet",
    "item",
    "sku",
    "tx",
    "txn",
    "block",
    "isbn",
    "nonce",
    "seed",
    "订单",
    "订单号",
    "单号",
    "编号",
    "流水号",
    "工单",
    "工单号",
    "运单号",
    "快递单号",
    "订单编号",
    "交易号",
    "序号",
    "账单号",
    "id号",
    "批次号",
    "批号",
];
const COUNT_UNITS: &[&str] = &[
    "ns",
    "ns/op",
    "us",
    "µs",
    "ms",
    "s",
    "sec",
    "secs",
    "second",
    "seconds",
    "min",
    "mins",
    "minutes",
    "hours",
    "hrs",
    "b",
    "b/op",
    "byte",
    "bytes",
    "kb",
    "kib",
    "mb",
    "mib",
    "gb",
    "gib",
    "tb",
    "tib",
    "bit",
    "bits",
    "token",
    "tokens",
    "row",
    "rows",
    "line",
    "lines",
    "item",
    "items",
    "record",
    "records",
    "entries",
    "ops",
    "allocs/op",
];
const CJK_UNITS: &[&str] = &[
    "条", "个", "次", "元", "字节", "毫秒", "纳秒", "微秒", "秒", "行", "笔", "万", "亿",
];
const CURRENCIES: &[&str] = &["$", "¥", "￥", "€", "£", "usd", "cny", "rmb", "eur", "gbp"];

pub fn phone_name(name: &str) -> bool {
    if name_words(name)
        .iter()
        .any(|word| PHONE_WORDS.contains(&word.as_str()))
    {
        return true;
    }
    PHONE_MARKS.iter().any(|mark| name.contains(mark))
}

pub fn name_start(s: &str, i: usize) -> usize {
    let bytes = s.as_bytes();
    let mut j = i.min(bytes.len());
    while j > 0 {
        let (r, n) = decode_last(&bytes[..j]);
        let allowed = r < '\u{80}' && format!("{ALNUM}_.-").as_bytes().contains(&(r as u8))
            || ('\u{4e00}'..='\u{9fff}').contains(&r);
        if !allowed {
            break;
        }
        j -= n.max(1);
    }
    j
}

pub fn has_cjk(s: &str) -> bool {
    s.chars().any(|r| ('\u{4e00}'..='\u{9fff}').contains(&r))
}

pub fn field_name(s: &str, a: usize) -> (String, String, bool) {
    let bytes = s.as_bytes();
    let mut i = a.min(bytes.len());
    while i > 0 && b" \t\"'".contains(&bytes[i - 1]) {
        i -= 1;
    }
    if i > 0 && bytes[i - 1] == b'>' {
        let start = i.saturating_sub(65);
        let Some(k) = rfind_byte(window(s, start, i - 1), b'<') else {
            return (String::new(), String::new(), false);
        };
        let mut tag = str_window(s, start + k + 1, i - 1).unwrap_or("");
        if let Some(space) = tag.find([' ', '\t']) {
            tag = &tag[..space];
        }
        if tag.is_empty()
            || tag
                .chars()
                .any(|r| !(r < '\u{80}' && format!("{ALNUM}_.:-").as_bytes().contains(&(r as u8))))
        {
            return (String::new(), String::new(), false);
        }
        return (tag.to_string(), String::new(), true);
    }
    if i > 0 && matches!(bytes[i - 1], b':' | b'=') {
        i -= 1;
    } else if i >= "：".len() && window(s, i - "：".len(), i) == "：".as_bytes() {
        i -= "：".len();
    } else {
        return (String::new(), String::new(), false);
    }
    while i > 0 && b" \t\"'".contains(&bytes[i - 1]) {
        i -= 1;
    }
    let j = name_start(s, i);
    if j == i {
        return (String::new(), String::new(), false);
    }
    let mut name = str_window(s, j, i).unwrap_or("").to_string();
    let n = name.chars().count();
    if n > 6 && has_cjk(&name) {
        name = name.chars().skip(n - 6).collect();
    }
    let mut prev = String::new();
    if j >= 2 && bytes[j - 1] == b' ' && bytes[j - 2] != b' ' {
        prev = str_window(s, name_start(s, j - 1), j - 1)
            .unwrap_or("")
            .to_string();
    }
    (name, prev, true)
}

pub fn path_segment(s: &str, a: usize) -> (String, bool) {
    let bytes = s.as_bytes();
    if a < 2 || a > bytes.len() || bytes[a - 1] != b'/' {
        return (String::new(), false);
    }
    let mut j = a - 1;
    while j > 0 && !is_space(bytes[j - 1]) && !b"/\"'(<[=?&,;".contains(&bytes[j - 1]) {
        j -= 1;
    }
    let seg = str_window(s, j, a - 1).unwrap_or("");
    if !seg.chars().any(|r| r < '\u{80}' && r.is_alphabetic()) {
        return (String::new(), false);
    }
    (seg.to_string(), true)
}

pub fn id_word_before(s: &str, a: usize, numbers: bool) -> bool {
    let start = a.saturating_sub(32);
    let raw = trim_rune_cutset_end_bytes(window(s, start, a), " \t(\"'“「_-");
    let mut before = go_to_lower_bytes(raw);
    for copula in ["是", "为", "為"] {
        before = before
            .strip_suffix(copula)
            .unwrap_or(&before)
            .trim_end_matches([' ', '\t'])
            .to_string();
    }
    for &word in ID_WORDS {
        if !before.ends_with(word) {
            continue;
        }
        let mut rest = &before[..before.len() - word.len()];
        let (r, _) = decode_last(rest.as_bytes());
        if !rest.is_empty()
            && word.as_bytes()[0] < 0x80
            && (r.is_ascii_lowercase() || r.is_ascii_digit() || r == '_')
        {
            continue;
        }
        if matches!(word, "no" | "no." | "number" | "#") {
            if !numbers {
                continue;
            }
            rest = rest.trim_end_matches(' ');
            let begin = name_start(rest, rest.len());
            if phone_name(&rest[begin..]) {
                return false;
            }
        }
        return true;
    }
    false
}

pub fn amount_or_count(s: &str, a: usize, b: usize) -> bool {
    let bytes = s.as_bytes();
    if b < bytes.len() && bytes[b] == b'%' {
        return true;
    }
    let mut j = b;
    if j < bytes.len() && matches!(bytes[j], b' ' | b'\t') {
        j += 1;
    }
    let rest = &bytes[j..];
    if CJK_UNITS
        .iter()
        .any(|unit| rest.starts_with(unit.as_bytes()))
    {
        return true;
    }
    let mut k = 0;
    while k < rest.len()
        && k < 12
        && (rest[k].is_ascii_alphabetic()
            || rest[k] == b'/'
            || rest[k..].starts_with("µ".as_bytes()))
    {
        if rest[k] == 0xc2 {
            k += 1;
        }
        k += 1;
    }
    if k > 0
        && (k == rest.len()
            || !(rest[k].is_ascii_alphabetic() || rest[k].is_ascii_digit() || rest[k] == b'_'))
    {
        let unit = go_to_lower_bytes(trim_byte_end(&rest[..k], b"/"));
        if COUNT_UNITS.contains(&unit.as_str()) {
            return true;
        }
    }
    let before_raw = trim_byte_end(window(s, a.saturating_sub(8), a), b" \t");
    let before = go_to_lower_bytes(before_raw);
    for &currency in CURRENCIES {
        if !before.ends_with(currency) {
            continue;
        }
        let (r, _) = decode_last(before[..before.len() - currency.len()].as_bytes());
        if currency.as_bytes()[0].is_ascii_lowercase() && r.is_ascii_lowercase() {
            continue;
        }
        return true;
    }
    false
}

pub fn phone_at(s: &str, a: usize, b: usize) -> bool {
    if b.saturating_sub(a) > 11 {
        return true;
    }
    let (name, prev, ok) = field_name(s, a);
    if ok {
        return phone_name(&name)
            || !prev.is_empty() && phone_name(&prev)
            || name.eq_ignore_ascii_case("number");
    }
    if a > 0 && s.as_bytes()[a - 1] == b'#' {
        return false;
    }
    if amount_or_count(s, a, b) {
        return false;
    }
    let (segment, ok) = path_segment(s, a);
    if ok {
        return phone_name(&segment);
    }
    !id_word_before(s, a, true)
}

pub fn ssn_ok(v: &str) -> bool {
    let d = v.replace(['-', ' '], "");
    let bytes = d.as_bytes();
    if bytes.len() != 9
        || &bytes[..3] == b"000"
        || &bytes[..3] == b"666"
        || bytes[0] == b'9'
        || &bytes[3..5] == b"00"
        || &bytes[5..] == b"0000"
        || matches!(d.as_str(), "123456789" | "078051120" | "219099999")
    {
        return false;
    }
    not_all_first_byte(&d)
}

pub fn passport_ok(v: &str) -> bool {
    let n = v.bytes().filter(u8::is_ascii_digit).count();
    n >= 5 && not_all_first_byte(v)
}

fn iban_len(country: &str) -> Option<usize> {
    const LENGTHS: &[(&str, usize)] = &[
        ("AD", 24),
        ("AE", 23),
        ("AL", 28),
        ("AT", 20),
        ("AZ", 28),
        ("BA", 20),
        ("BE", 16),
        ("BG", 22),
        ("BH", 22),
        ("BI", 27),
        ("BR", 29),
        ("BY", 28),
        ("CH", 21),
        ("CR", 22),
        ("CY", 28),
        ("CZ", 24),
        ("DE", 22),
        ("DJ", 27),
        ("DK", 18),
        ("DO", 28),
        ("EE", 20),
        ("EG", 29),
        ("ES", 24),
        ("FI", 18),
        ("FK", 18),
        ("FO", 18),
        ("FR", 27),
        ("GB", 22),
        ("GE", 22),
        ("GI", 23),
        ("GL", 18),
        ("GR", 27),
        ("GT", 28),
        ("HN", 28),
        ("HR", 21),
        ("HU", 28),
        ("IE", 22),
        ("IL", 23),
        ("IQ", 23),
        ("IS", 26),
        ("IT", 27),
        ("JO", 30),
        ("KW", 30),
        ("KZ", 20),
        ("LB", 28),
        ("LC", 32),
        ("LI", 21),
        ("LT", 20),
        ("LU", 20),
        ("LV", 21),
        ("LY", 25),
        ("MC", 27),
        ("MD", 24),
        ("ME", 22),
        ("MK", 19),
        ("MN", 20),
        ("MR", 27),
        ("MT", 31),
        ("MU", 30),
        ("NI", 28),
        ("NL", 18),
        ("NO", 15),
        ("OM", 23),
        ("PK", 24),
        ("PL", 28),
        ("PS", 29),
        ("PT", 25),
        ("QA", 29),
        ("RO", 24),
        ("RS", 22),
        ("RU", 33),
        ("SA", 24),
        ("SC", 31),
        ("SD", 18),
        ("SE", 24),
        ("SI", 19),
        ("SK", 24),
        ("SM", 27),
        ("SO", 23),
        ("ST", 25),
        ("SV", 28),
        ("TL", 23),
        ("TN", 24),
        ("TR", 26),
        ("UA", 29),
        ("VA", 22),
        ("VG", 24),
        ("XK", 20),
        ("YE", 30),
    ];
    LENGTHS
        .iter()
        .find_map(|&(name, len)| (name == country).then_some(len))
}

pub fn iban_ok(v: &str) -> bool {
    let v = v.replace(' ', "");
    let bytes = v.as_bytes();
    if bytes.len() < 4 || std::str::from_utf8(&bytes[..2]).ok().and_then(iban_len) != Some(v.len())
    {
        return false;
    }
    let mut remainder = 0u32;
    for i in 0..bytes.len() {
        let c = bytes[(i + 4) % bytes.len()];
        match c {
            b'0'..=b'9' => remainder = (remainder * 10 + u32::from(c - b'0')) % 97,
            b'A'..=b'Z' => remainder = (remainder * 100 + u32::from(c - b'A') + 10) % 97,
            _ => return false,
        }
    }
    remainder == 1
}

pub fn iban_at(s: &str, a: usize, mut b: usize) -> (usize, usize, bool) {
    loop {
        if str_window(s, a, b).is_some_and(iban_ok) {
            return (a, b, true);
        }
        let Some(i) = rfind_byte(window(s, a, b), b' ') else {
            return (0, 0, false);
        };
        b = a + i;
    }
}

static DATE_NUMS: LazyLock<Regex> = LazyLock::new(|| go_regex(r"\d+").expect("dateNums"));

fn leap_year(year: i32) -> bool {
    year % 4 == 0 && (year % 100 != 0 || year % 400 == 0)
}

fn days_in_month(year: i32, month: i32) -> i32 {
    match month {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        2 if leap_year(year) => 29,
        2 => 28,
        _ => 0,
    }
}

/// Normalize the day overflow of Go's `time.Date` (February 31 is in March).
fn normalize_date(mut year: i32, mut month: i32, mut day: i32) -> (i32, i32, i32) {
    while month > 12 {
        month -= 12;
        year += 1;
    }
    while month < 1 {
        month += 12;
        year -= 1;
    }
    loop {
        let days = days_in_month(year, month);
        if day <= days {
            break;
        }
        day -= days;
        month += 1;
        if month > 12 {
            month = 1;
            year += 1;
        }
    }
    (year, month, day)
}

fn civil_from_unix_days(days: i64) -> (i32, i32, i32) {
    let z = days + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
    let mut year = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = doy - (153 * mp + 2) / 5 + 1;
    let month = mp + if mp < 10 { 3 } else { -9 };
    year += i64::from(month <= 2);
    (year as i32, month as i32, day as i32)
}

thread_local! {
    /// Go's dateClock for this call (unix, zone offset), set by the serve
    /// dispatch from Options; 0 is unset and the system clock is read.
    static NOW: std::cell::Cell<(i64, i64)> = const { std::cell::Cell::new((0, 0)) };
}

pub fn set_now(now_unix: i64, now_offset: i64) {
    NOW.with(|n| n.set((now_unix, now_offset)));
}

fn utc_today() -> ((i32, i32, i32), bool) {
    let (now_unix, now_offset) = NOW.with(|n| n.get());
    if now_unix != 0 {
        let local = now_unix + now_offset;
        return (
            civil_from_unix_days(local.div_euclid(86_400)),
            local.rem_euclid(86_400) == 0,
        );
    }
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default();
    let seconds = now.as_secs();
    (
        civil_from_unix_days((seconds / 86_400) as i64),
        seconds % 86_400 == 0 && now.subsec_nanos() == 0,
    )
}

fn valid_birthday(
    year: i32,
    month: i32,
    day: i32,
    cutoff: (i32, i32, i32),
    cutoff_at_midnight: bool,
) -> bool {
    if !(1900..=2099).contains(&year) || !(1..=12).contains(&month) || !(1..=31).contains(&day) {
        return false;
    }
    let date = normalize_date(year, month, day);
    date < cutoff || date == cutoff && !cutoff_at_midnight
}

pub fn date_ok(v: &str) -> bool {
    let ns: Vec<&str> = DATE_NUMS.find_iter(v).map(|m| m.as_str()).collect();
    let num = |s: &str| s.parse::<i32>().unwrap_or(0);
    let ((y, m, d), cutoff_at_midnight) = utc_today();
    // Go's AddDate(-1, 0, 0): the same month/day one year earlier, normalized.
    let cutoff = normalize_date(y - 1, m, d);
    if ns.len() == 2 {
        let lower = go_to_lower(v);
        for (i, month) in [
            "jan", "feb", "mar", "apr", "may", "jun", "jul", "aug", "sep", "oct", "nov", "dec",
        ]
        .iter()
        .enumerate()
        {
            if lower.contains(month) {
                let mut day = num(ns[0]);
                let mut year = num(ns[1]);
                if ns[0].len() == 4 {
                    std::mem::swap(&mut day, &mut year);
                }
                return valid_birthday(year, i as i32 + 1, day, cutoff, cutoff_at_midnight);
            }
        }
        return false;
    }
    if ns.len() != 3 {
        return false;
    }
    if ns[0].len() == 4 {
        return valid_birthday(
            num(ns[0]),
            num(ns[1]),
            num(ns[2]),
            cutoff,
            cutoff_at_midnight,
        );
    }
    let p = num(ns[0]);
    let q = num(ns[1]);
    let year = num(ns[2]);
    valid_birthday(year, p, q, cutoff, cutoff_at_midnight)
        || valid_birthday(year, q, p, cutoff, cutoff_at_midnight)
}

pub fn mac_ok(v: &str) -> bool {
    let lower = go_to_lower(&v.replace('-', ":"));
    if matches!(
        lower.as_str(),
        "00:00:00:00:00:00"
            | "ff:ff:ff:ff:ff:ff"
            | "00:11:22:33:44:55"
            | "aa:bb:cc:dd:ee:ff"
            | "01:23:45:67:89:ab"
            | "12:34:56:78:9a:bc"
            | "xx:xx:xx:xx:xx:xx"
    ) {
        return false;
    }
    lower.contains(['a', 'b', 'c', 'd', 'e', 'f'])
}

pub fn serial_ok(v: &str) -> bool {
    v.len() >= 6 && v.bytes().any(|c| c.is_ascii_digit()) && not_all_first_byte(v)
}

const NOT_NAMES: &[&str] = &[
    "shared",
    "public",
    "guest",
    "default",
    "default user",
    "all users",
    "user",
    "username",
    "user_name",
    "yourname",
    "your-name",
    "your_name",
    "yourusername",
    "you",
    "me",
    "name",
    "example",
    "foo",
    "bar",
    "someone",
    "john",
    "jdoe",
    "runner",
    "node",
    "vscode",
    "codespace",
    "linuxbrew",
    "...",
];

pub fn home_at(s: &str, a: usize, mut b: usize) -> (usize, usize, bool) {
    while b > a && s.as_bytes().get(b - 1) == Some(&b'.') {
        b -= 1;
    }
    if b == a
        || s.as_bytes().get(a) == Some(&b'.')
        || NOT_NAMES.contains(&go_to_lower(str_window(s, a, b).unwrap_or("")).as_str())
    {
        return (0, 0, false);
    }
    (a, b, true)
}

const NOT_USERS: &[&str] = &[
    "git",
    "root",
    "ec2-user",
    "ubuntu",
    "admin",
    "postgres",
    "www-data",
    "nobody",
    "centos",
    "debian",
    "fedora",
    "azureuser",
    "opc",
    "core",
    "vagrant",
    "docker",
    "str",
    "string",
    "int",
    "bool",
    "any",
    "none",
    "null",
    "nil",
    "true",
    "false",
    "undefined",
    "hi",
    "hello",
    "hey",
    "yes",
    "no",
    "ok",
    "okay",
    "thanks",
    "continue",
    "go",
    "stop",
    "help",
    "test",
    "y",
    "n",
];

pub fn user_ok(v: &str) -> bool {
    let lower = go_to_lower(v);
    v.len() >= 2 && !NOT_USERS.contains(&lower.as_str()) && !NOT_NAMES.contains(&lower.as_str())
}

const CODE_OBJECTS: &[&str] = &[
    "self", "this", "os", "process", "request", "req", "ctx", "context", "config", "cfg", "conf",
    "settings", "env", "args", "opts", "options", "props", "params", "session", "socket",
    "platform", "window", "location", "url", "u", "r", "c", "s", "m", "p", "x", "data", "info",
    "user",
];
const PUBLIC_HOSTS: &[&str] = &[
    "github.com",
    "gitlab.com",
    "bitbucket.org",
    "ssh.dev.azure.com",
    "vs-ssh.visualstudio.com",
    "localhost",
    "host",
    "hostname",
    "server",
    "remote",
    "example",
    "your-server",
    "str",
    "string",
    "none",
    "null",
    "true",
    "false",
    "undefined",
];

pub fn in_code(v: &str) -> bool {
    let lower = go_to_lower(v);
    let Some((first, _)) = lower.split_once('.') else {
        return false;
    };
    let last = lower.rsplit('.').next().unwrap_or("");
    CODE_OBJECTS.contains(&first)
        || NOT_USERS.contains(&last)
        || NOT_NAMES.contains(&last)
        || PUBLIC_HOSTS.contains(&last)
        || matches!(last, "login" | "username")
}

static VERSION_HOST_RE: LazyLock<Regex> =
    LazyLock::new(|| go_regex(r"^v?\d+(?:\.\d+)+(?:-[0-9A-Za-z.-]+)?$").expect("versionHostRe"));

pub fn version_host(host: &str) -> bool {
    VERSION_HOST_RE.is_match(host) && host.parse::<IpAddr>().is_err()
}

pub fn not_package_pin(s: &str, a: usize, b: usize) -> bool {
    let bytes = s.as_bytes();
    if b < bytes.len() && bytes[b] == b'@' {
        let mut end = b + 1;
        let allowed = format!("{ALNUM}-.");
        while end < bytes.len() && allowed.as_bytes().contains(&bytes[end]) {
            end += 1;
        }
        let host = std::str::from_utf8(trim_byte_end(window(s, b + 1, end), b".")).unwrap_or("");
        return !version_host(host);
    }
    !(a > 0 && bytes[a - 1] == b'@' && version_host(str_window(s, a, b).unwrap_or("")))
}

const IDENT_PARTS: &[&str] = &[
    "user", "users", "usr", "username", "name", "names", "login", "logname", "account", "acct",
    "owner", "author", "member", "person", "profile", "current", "cur", "default", "target", "new",
    "old", "my", "the", "obj", "object", "info", "id", "model", "data", "record", "entity", "row",
    "item", "input", "arg", "args", "param", "value", "val", "str", "type", "dto", "db", "auth",
    "session", "self",
];
const CHAT_WORDS: &[&str] = &[
    "done",
    "why",
    "what",
    "how",
    "sure",
    "please",
    "retry",
    "next",
    "again",
    "great",
    "good",
    "nice",
    "cool",
    "fix",
    "go-ahead",
    "proceed",
    "lgtm",
    "required",
    "optional",
    "unknown",
    "anonymous",
    "guest",
    "current",
    "me",
];

pub fn line_user_ok(v: &str) -> bool {
    let lower = go_to_lower(v);
    user_ok(v)
        && !in_code(v)
        && !CHAT_WORDS.contains(&lower.as_str())
        && !IDENT_PARTS.contains(&lower.as_str())
}

pub fn not_line_ident(s: &str, a: usize, b: usize) -> bool {
    if a > 0 && matches!(s.as_bytes()[a - 1], b'"' | b'\'') {
        return true;
    }
    let words = ident_words(str_window(s, a, b).unwrap_or(""));
    if words.len() < 2 {
        return true;
    }
    !words
        .iter()
        .any(|word| IDENT_PARTS.contains(&go_to_lower(word).as_str()))
}

pub fn line_host_ok(v: &str) -> bool {
    host_ok(v) && !in_code(v)
}

pub fn host_ok(v: &str) -> bool {
    let lower = go_to_lower(trim_cutset_end(v, "."));
    if lower.len() < 2
        || PUBLIC_HOSTS.contains(&lower.as_str())
        || lower.starts_with("process.")
        || lower.starts_with("os.")
        || lower.starts_with("env.")
    {
        return false;
    }
    if lower.parse::<IpAddr>().is_ok() {
        return false;
    }
    for example in [
        "example.com",
        "example.org",
        "example.net",
        ".example",
        ".test",
        ".invalid",
        ".localhost",
    ] {
        if lower == example.trim_start_matches('.') || lower.ends_with(example) {
            return false;
        }
    }
    true
}

fn unmap_ip(ip: IpAddr) -> IpAddr {
    match ip {
        IpAddr::V6(v6) => v6
            .to_ipv4_mapped()
            .map(IpAddr::V4)
            .unwrap_or(IpAddr::V6(v6)),
        other => other,
    }
}

fn excluded_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => {
            let o = v4.octets();
            o[0] == 0
                || o[0] == 100 && (64..=127).contains(&o[1])
                || o[..3] == [192, 0, 0]
                || o[..3] == [192, 0, 2]
                || o[0] == 198 && matches!(o[1], 18 | 19)
                || o[..3] == [198, 51, 100]
                || o[..3] == [203, 0, 113]
                || o[0] >= 240
        }
        IpAddr::V6(v6) => {
            let s = v6.segments();
            s[0] == 0x2001 && s[1] == 0x0db8
                || s[..6] == [0x64, 0xff9b, 0, 0, 0, 0]
                || s[..4] == [0x100, 0, 0, 0]
        }
    }
}

fn resolver_ip(ip: IpAddr) -> bool {
    const RESOLVERS: &[&str] = &[
        "8.8.8.8",
        "8.8.4.4",
        "1.1.1.1",
        "1.0.0.1",
        "9.9.9.9",
        "149.112.112.112",
        "208.67.222.222",
        "208.67.220.220",
        "114.114.114.114",
        "223.5.5.5",
        "223.6.6.6",
        "119.29.29.29",
        "180.76.76.76",
        "2001:4860:4860::8888",
        "2001:4860:4860::8844",
        "2606:4700:4700::1111",
        "2606:4700:4700::1001",
    ];
    RESOLVERS.contains(&ip.to_string().as_str())
}

pub fn public_ip(address: IpAddr) -> bool {
    let address = unmap_ip(address);
    match address {
        IpAddr::V4(v4) => {
            let o = v4.octets();
            if v4.is_private()
                || v4.is_loopback()
                || v4.is_link_local()
                || v4.is_multicast()
                || v4.is_unspecified()
                || o[..3] == [224, 0, 0]
                || resolver_ip(address)
                || excluded_ip(address)
            {
                return false;
            }
        }
        IpAddr::V6(v6) => {
            let s = v6.segments();
            if s[0] & 0xfe00 == 0xfc00
                || v6.is_loopback()
                || s[0] & 0xffc0 == 0xfe80
                || v6.is_multicast()
                || v6.is_unspecified()
                || s[0] & 0xffff == 0xff02
                || s[0] & 0xffff == 0xff01
                || resolver_ip(address)
                || s[0] & 0xe000 != 0x2000
                || excluded_ip(address)
            {
                return false;
            }
        }
    }
    true
}

pub fn ipv4_at(s: &str, a: usize, b: usize) -> bool {
    let bytes = s.as_bytes();
    if a > 0 {
        let c = bytes[a - 1];
        if format!("{ALNUM}._-=~^").as_bytes().contains(&c) {
            return false;
        }
        if c == b'/' && a >= 2 && format!("{ALNUM}._-").as_bytes().contains(&bytes[a - 2]) {
            return false;
        }
    }
    if b < bytes.len() {
        let c = bytes[b];
        if format!("{ALNUM}_-").as_bytes().contains(&c)
            || c == b'.' && b + 1 < bytes.len() && bytes[b + 1].is_ascii_digit()
        {
            return false;
        }
    }
    let before_raw = trim_byte_end(window(s, a.saturating_sub(16), a), b" \t:=\"'");
    let before = go_to_lower_bytes(before_raw);
    for word in ["version", "ver", "release", "build", "rev", "版本"] {
        if before.ends_with(word)
            && (before.len() == word.len()
                || !format!("{ALNUM}_")
                    .as_bytes()
                    .contains(&before.as_bytes()[before.len() - word.len() - 1]))
        {
            return false;
        }
    }
    str_window(s, a, b)
        .and_then(|v| v.parse::<IpAddr>().ok())
        .is_some_and(public_ip)
}

pub fn ipv6_ok(v: &str) -> bool {
    if v.bytes().filter(|&c| c == b':').count() < 2 {
        return false;
    }
    v.parse::<IpAddr>()
        .ok()
        .is_some_and(|ip| matches!(ip, IpAddr::V6(_)) && public_ip(ip))
}

const NOT_BUCKETS: &[&str] = &[
    "bucket",
    "my-bucket",
    "mybucket",
    "bucket-name",
    "bucketname",
    "my-bucket-name",
    "your-bucket",
    "your-bucket-name",
    "yourbucket",
    "example-bucket",
    "examplebucket",
    "amzn-s3-demo-bucket",
    "doc-example-bucket",
    "s3",
    "www",
    "storage",
    "container",
    "mycontainer",
    "my-container",
    "mystorageaccount",
    "account",
    "upload",
    "download",
    "batch",
    "b",
    "v1",
    "v2",
    "api",
];

pub fn bucket_ok(v: &str) -> bool {
    let lower = go_to_lower(v);
    lower.len() >= 3
        && !NOT_BUCKETS.contains(&lower.as_str())
        && !trim_cutset(&lower, DIGITS).is_empty()
}

pub fn ends_any(s: &str, words: &[&str], role: bool) -> bool {
    let mut s = s;
    if role {
        s = s.trim_end_matches([' ', '\t']);
        for separator in ["：", ":", "是", "为"] {
            if let Some(prefix) = s.strip_suffix(separator) {
                s = prefix.trim_end_matches([' ', '\t']);
                break;
            }
        }
    }
    words.iter().any(|word| s.ends_with(word))
}

pub fn starts_any(s: &str, words: &[&str]) -> bool {
    words.iter().any(|word| s.starts_with(word))
}

pub fn word_set(words: &[&'static str]) -> HashSet<&'static str> {
    words.iter().copied().collect()
}

static ARTICLES: LazyLock<HashSet<&str>> = LazyLock::new(|| word_set(&["the", "a", "an"]));
static LIST_JOINS: LazyLock<HashSet<&str>> =
    LazyLock::new(|| word_set(&["and", "or", "vs", "versus", "nor"]));
static NAME_BEFORE: LazyLock<HashSet<&str>> = LazyLock::new(|| {
    word_set(&[
        "colleague",
        "coworker",
        "co-worker",
        "teammate",
        "friend",
        "boss",
        "manager",
        "wife",
        "husband",
        "mom",
        "mum",
        "dad",
        "mother",
        "father",
        "son",
        "daughter",
        "brother",
        "sister",
        "aunt",
        "uncle",
        "cousin",
        "grandma",
        "grandpa",
        "boyfriend",
        "girlfriend",
        "fiance",
        "fiancee",
        "teacher",
        "student",
        "client",
        "customer",
        "mr",
        "mrs",
        "ms",
        "miss",
        "dr",
        "prof",
        "dear",
        "hi",
        "hello",
        "hey",
        "thanks",
        "thank",
        "cc",
        "ask",
        "tell",
        "told",
        "asked",
        "email",
        "emailed",
        "call",
        "called",
        "text",
        "texted",
        "meet",
        "met",
        "named",
        "by",
    ])
});
static NAME_AFTER: LazyLock<HashSet<&str>> = LazyLock::new(|| {
    word_set(&[
        "said",
        "says",
        "told",
        "tells",
        "asked",
        "asks",
        "wrote",
        "writes",
        "replied",
        "thinks",
        "thought",
        "wants",
        "wanted",
        "likes",
        "liked",
        "loves",
        "prefers",
        "recommends",
        "recommended",
        "suggested",
        "mentioned",
        "emailed",
        "texted",
        "called",
        "messaged",
        "lives",
        "works",
        "worked",
        "jr",
        "sr",
    ])
});
static THING_BEFORE: LazyLock<HashSet<&str>> = LazyLock::new(|| {
    word_set(&[
        "use",
        "uses",
        "using",
        "used",
        "install",
        "installed",
        "installing",
        "uninstall",
        "download",
        "downloaded",
        "downloading",
        "open",
        "opened",
        "launch",
        "launched",
        "buy",
        "bought",
        "try",
        "tried",
        "trying",
        "app",
        "apps",
        "tool",
        "tools",
        "vs",
        "versus",
    ])
});
static THING_VERBS: LazyLock<HashSet<&str>> = LazyLock::new(|| {
    word_set(&[
        "switch",
        "switched",
        "switching",
        "move",
        "moved",
        "moving",
        "migrate",
        "migrated",
        "migrating",
        "upgrade",
        "upgraded",
        "compare",
        "compared",
        "comparing",
        "import",
        "imported",
        "export",
        "exported",
    ])
});
static THING_AFTER: LazyLock<HashSet<&str>> = LazyLock::new(|| {
    word_set(&[
        "app",
        "apps",
        "application",
        "beta",
        "pro",
        "plus",
        "premium",
        "vs",
        "versus",
        "supports",
        "syncs",
        "costs",
        "lets",
        "offers",
        "runs",
        "crashes",
        "crashed",
        "integrates",
        "exports",
        "imports",
    ])
});
static THING_KINDS: LazyLock<HashSet<&str>> = LazyLock::new(|| {
    word_set(&[
        "app",
        "apps",
        "application",
        "applications",
        "tool",
        "tools",
        "software",
        "editors",
        "clients",
        "plugin",
        "plugins",
        "extension",
        "extensions",
        "alternatives",
        "options",
    ])
});
static PERSON_WORDS: LazyLock<HashSet<&str>> = LazyLock::new(|| {
    word_set(&[
        "he",
        "she",
        "him",
        "her",
        "his",
        "hers",
        "himself",
        "herself",
        "colleague",
        "colleagues",
        "coworker",
        "teammate",
        "friend",
        "boss",
        "manager",
        "wife",
        "husband",
        "mom",
        "mum",
        "dad",
        "mother",
        "father",
        "son",
        "daughter",
        "brother",
        "sister",
        "boyfriend",
        "girlfriend",
        "teacher",
        "client",
        "customer",
        "mr",
        "mrs",
        "ms",
        "dr",
        "dear",
        "hi",
        "hello",
        "hey",
        "thanks",
        "regards",
        "cc",
        "said",
        "says",
        "told",
        "tells",
        "asked",
        "emailed",
        "texted",
        "birthday",
        "married",
    ])
});
static THING_WORDS: LazyLock<HashSet<&str>> = LazyLock::new(|| {
    word_set(&[
        "app",
        "apps",
        "application",
        "applications",
        "software",
        "tool",
        "tools",
        "utility",
        "utilities",
        "plugin",
        "plugins",
        "extension",
        "extensions",
        "launcher",
        "widget",
        "widgets",
        "macos",
        "ios",
        "ipados",
        "android",
        "mac",
        "iphone",
        "ipad",
        "windows",
        "linux",
        "download",
        "install",
        "installed",
        "pricing",
        "subscription",
        "one-time",
        "trial",
        "license",
        "open-source",
        "features",
        "alternative",
        "alternatives",
        "vs",
        "versus",
        "icloud",
        "reader",
        "player",
        "browser",
        "note-taking",
        "markdown",
        "rss",
    ])
});

const ZH_PERSON_WORDS: &[&str] = &[
    "他", "她", "同事", "朋友", "老板", "先生", "女士", "老师", "说", "告诉",
];
const ZH_THING_AFTER: &[&str] = &[
    "这个软件",
    "这个应用",
    "这个工具",
    "这款",
    "应用",
    "软件",
    "客户端",
    "插件",
];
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
const ZH_TITLES: &[&str] = &[
    "先生", "女士", "小姐", "老师", "同学", "同志", "经理", "总监", "主任", "师傅", "医生", "律师",
    "教授", "博士",
];

pub fn latin_words(s: &str) -> Vec<String> {
    fields_func(&go_to_lower(s), |r| {
        r >= '\u{80}' || !(r.is_ascii_lowercase() || r.is_ascii_digit() || r == '-' || r == '\'')
    })
    .into_iter()
    .map(str::to_string)
    .collect()
}

pub fn words_before(before: &str) -> (String, String) {
    let text = trim_cutset_end(before, " \t*_`\"'“(");
    if text.is_empty() {
        return (String::new(), String::new());
    }
    let (r, _) = decode_last(text.as_bytes());
    if !(r < '\u{80}' && (r.is_alphabetic() || r.is_numeric())) {
        return (String::new(), String::new());
    }
    let mut words = latin_words(text);
    while words
        .last()
        .is_some_and(|word| ARTICLES.contains(word.as_str()))
    {
        words.pop();
    }
    match words.len() {
        0 => (String::new(), String::new()),
        1 => (words[0].clone(), String::new()),
        _ => (
            words[words.len() - 1].clone(),
            words[words.len() - 2].clone(),
        ),
    }
}

pub fn latin_after(after: &str) -> String {
    let text = trim_cutset_start(after, " \t*_`\"'”)");
    if text.starts_with("'s ") || text.starts_with("’s ") || text.is_empty() {
        return String::new();
    }
    let (r, _) = decode_first(text.as_bytes());
    if !(r < '\u{80}' && r.is_alphabetic()) {
        return String::new();
    }
    latin_words(text).into_iter().next().unwrap_or_default()
}

pub fn has_word(s: &str, set: &HashSet<&str>) -> bool {
    latin_words(s)
        .iter()
        .any(|word| set.contains(word.strip_suffix("'s").unwrap_or(word)))
}

pub fn list_marker(text: &str) -> usize {
    let bytes = text.as_bytes();
    let mut i = 0;
    while i < bytes.len() && bytes[i].is_ascii_digit() {
        i += 1;
    }
    if i > 0 && i < bytes.len() && matches!(bytes[i], b'.' | b')') {
        i += 1;
    } else if i == 0 && (text.starts_with("- ") || text.starts_with("* ")) {
        i = 1;
    } else if i == 0 && text.starts_with("• ") {
        i = "•".len();
    } else {
        return 0;
    }
    if i < bytes.len() && bytes[i] == b' ' {
        i + 1
    } else {
        0
    }
}

pub fn list_item(before: &str) -> bool {
    let text = before.trim_start_matches([' ', '\t']);
    let i = list_marker(text);
    i > 0 && trim_cutset(&text[i..], " *_`").is_empty()
}

pub fn list_of_things(s: &str, a: usize) -> bool {
    let ls = rfind_byte(window(s, 0, a), b'\n').map_or(0, |i| i + 1);
    if !list_item(str_window(s, ls, a).unwrap_or("")) {
        return false;
    }
    let bytes = s.as_bytes();
    let mut start = 0;
    while start < bytes.len() {
        let end = bytes[start..]
            .iter()
            .position(|&c| c == b'\n')
            .map_or(bytes.len(), |i| i + start);
        if start != ls {
            let text = trim_cutset_start(str_window(s, start, end).unwrap_or(""), " \t");
            let i = list_marker(text);
            if i > 0 {
                let lower = go_to_lower(&text[i..]);
                if has_word(&lower, &THING_WORDS) && !has_word(&lower, &PERSON_WORDS) {
                    return true;
                }
            }
        }
        start = end + 1;
    }
    false
}

pub fn clause_around(s: &str, a: usize, b: usize) -> (usize, usize) {
    let bytes = s.as_bytes();
    let mut cs = 0;
    let mut i = a;
    while i > 0 {
        i -= 1;
        let c = bytes[i];
        if matches!(c, b'\n' | b'?' | b'!' | b';')
            || c == b'.' && i + 1 < bytes.len() && bytes[i + 1] == b' '
        {
            cs = i + 1;
            break;
        }
        let (r, n) = decode_last(&bytes[..i + 1]);
        if n > 1 && "。！？；".contains(r) {
            cs = i + 1;
            break;
        }
    }
    let mut ce = bytes.len();
    let mut i = b;
    while i < bytes.len() {
        let c = bytes[i];
        if matches!(c, b'\n' | b'?' | b'!' | b';')
            || c == b'.' && (i + 1 == bytes.len() || bytes[i + 1] == b' ')
        {
            ce = i;
            break;
        }
        let (r, n) = decode_first(&bytes[i..]);
        if n > 1 && "。！？；".contains(r) {
            ce = i;
            break;
        }
        i += 1;
    }
    (cs, ce)
}

pub fn names_only(s: &str) -> bool {
    let mut text = s.to_string();
    for conjunction in ["和", "或", "、", "，", "与", "跟"] {
        text = text.replace(conjunction, " ");
    }
    let mut n = 0;
    for word in fields_func(&text, |r| {
        r < '\u{80}' && !r.is_alphabetic() && !r.is_numeric() && r != '\''
    }) {
        if LIST_JOINS.contains(go_to_lower(word).as_str()) {
            continue;
        }
        let (r, _) = decode_first(word.as_bytes());
        if !is_ascii(word) || !r.is_uppercase() {
            return false;
        }
        n += 1;
    }
    (2..=20).contains(&n)
}

pub fn thing_named(s: &str, a: usize, b: usize) -> bool {
    let tail = trim_cutset_start(&s[b..], "*_`\"'”)");
    if tail.starts_with("'s") || tail.starts_with("’s") {
        return false;
    }
    let (cs, ce) = clause_around(s, a, b);
    let (prev, prev2) = words_before(str_window(s, cs, a).unwrap_or(""));
    let next = latin_after(str_window(s, b, ce).unwrap_or(""));
    if matches!(prev.as_str(), "like" | "called" | "named") && THING_KINDS.contains(prev2.as_str())
    {
        return true;
    }
    if NAME_BEFORE.contains(prev.as_str())
        || NAME_AFTER.contains(next.as_str())
        || ends_any(
            trim_cutset_end(str_window(s, cs, a).unwrap_or(""), " "),
            ZH_ROLES,
            true,
        )
        || starts_any(
            trim_cutset_start(str_window(s, b, ce).unwrap_or(""), " "),
            ZH_TITLES,
        )
    {
        return false;
    }
    if THING_BEFORE.contains(prev.as_str())
        || matches!(prev.as_str(), "to" | "from" | "with" | "over")
            && THING_VERBS.contains(prev2.as_str())
        || THING_AFTER.contains(next.as_str())
        || starts_any(
            trim_cutset_start(str_window(s, b, ce).unwrap_or(""), " "),
            ZH_THING_AFTER,
        )
    {
        return true;
    }
    let clause = go_to_lower(&format!(
        "{} {}",
        str_window(s, cs, a).unwrap_or(""),
        str_window(s, b, ce).unwrap_or("")
    ));
    if has_word(&clause, &PERSON_WORDS) || contains_any(&clause, ZH_PERSON_WORDS) {
        return false;
    }
    list_of_things(s, a) || names_only(s)
}

static NAMED_VALUE: LazyLock<Regex> =
    LazyLock::new(|| go_regex(r"^[A-Za-z_][A-Za-z0-9_.-]*[ \t]*[=:][ \t]*()").expect("namedValue"));

pub fn split_name(v: &str) -> (&str, &str) {
    if let Some(captures) = NAMED_VALUE.captures(v) {
        if let Some(empty) = captures.get(1) {
            return (&v[..empty.start()], &v[empty.start()..]);
        }
    }
    ("", v)
}

const WALLET_CUES: &[&str] = &[
    "priv",
    "secret",
    "signer",
    "signing",
    "deployer",
    "wallet",
    "pk",
    "私钥",
    "私鑰",
    "秘密鍵",
    "개인키",
    "비밀키",
];
const NOT_KEY_WORDS: &[&str] = &[
    "hash",
    "sha",
    "digest",
    "sum",
    "pub",
    "addr",
    "tx",
    "fingerprint",
    "id",
];

fn lower_ascii_bytes(bytes: &[u8]) -> Vec<u8> {
    bytes
        .iter()
        .map(|c| {
            if c.is_ascii_uppercase() {
                c + b'a' - b'A'
            } else {
                *c
            }
        })
        .collect()
}

pub fn is_letter(c: u8) -> bool {
    c.is_ascii_alphabetic()
}

pub fn wallet_key_at(s: &str, a: usize, _b: usize) -> bool {
    let mut start = a.saturating_sub(48);
    if let Some(nl) = rfind_byte(window(s, start, a), b'\n') {
        start += nl + 1;
    }
    let before = lower_ascii_bytes(window(s, start, a));
    let mut cue: isize = -1;
    let mut end = 0usize;
    for &word in WALLET_CUES {
        let needle = word.as_bytes();
        let mut i = 0usize;
        loop {
            let Some(relative) = find_bytes_from(&before, needle, i) else {
                break;
            };
            let at = relative;
            i = at + needle.len();
            if word == "pk"
                && (at > 0 && is_letter(before[at - 1]) || i < before.len() && is_letter(before[i]))
            {
                continue;
            }
            if at as isize > cue {
                cue = at as isize;
                end = i;
            }
        }
    }
    if cue < 0 {
        return false;
    }
    let between = &before[end..];
    for &word in NOT_KEY_WORDS {
        if word == "id" {
            let tail = trim_byte_start(between, b"_- ");
            if tail.starts_with(b"id") && (tail.len() == 2 || !is_letter(tail[2])) {
                return false;
            }
            continue;
        }
        if find_bytes(between, word.as_bytes()).is_some() {
            return false;
        }
    }
    true
}

const B58_ALPHABET: &[u8; 58] = b"123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz";

fn b58_digit(c: u8) -> Option<u8> {
    B58_ALPHABET.iter().position(|&x| x == c).map(|i| i as u8)
}

/// Base-256 long multiplication by 58, replacing `big.Int` without a size cap.
pub fn base58(s: &str) -> Option<Vec<u8>> {
    let mut number: Vec<u8> = Vec::new(); // little-endian base 256
    for &c in s.as_bytes() {
        let digit = u32::from(b58_digit(c)?);
        let mut carry = digit;
        for byte in &mut number {
            let value = u32::from(*byte) * 58 + carry;
            *byte = value as u8;
            carry = value >> 8;
        }
        while carry != 0 {
            number.push(carry as u8);
            carry >>= 8;
        }
    }
    let zeros = s.as_bytes().iter().take_while(|&&c| c == b'1').count();
    number.reverse();
    let mut out = vec![0; zeros];
    out.extend(number);
    Some(out)
}

pub fn sha256(data: &[u8]) -> [u8; 32] {
    const K: [u32; 64] = [
        0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4,
        0xab1c5ed5, 0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe,
        0x9bdc06a7, 0xc19bf174, 0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f,
        0x4a7484aa, 0x5cb0a9dc, 0x76f988da, 0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7,
        0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967, 0x27b70a85, 0x2e1b2138, 0x4d2c6dfc,
        0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85, 0xa2bfe8a1, 0xa81a664b,
        0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070, 0x19a4c116,
        0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
        0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7,
        0xc67178f2,
    ];
    let mut state = [
        0x6a09e667u32,
        0xbb67ae85,
        0x3c6ef372,
        0xa54ff53a,
        0x510e527f,
        0x9b05688c,
        0x1f83d9ab,
        0x5be0cd19,
    ];
    let bit_len = (data.len() as u64).wrapping_mul(8);
    let mut message = data.to_vec();
    message.push(0x80);
    while message.len() % 64 != 56 {
        message.push(0);
    }
    message.extend_from_slice(&bit_len.to_be_bytes());
    for chunk in message.chunks_exact(64) {
        let mut w = [0u32; 64];
        for (i, word) in w[..16].iter_mut().enumerate() {
            *word = u32::from_be_bytes(chunk[i * 4..i * 4 + 4].try_into().expect("SHA-256 word"));
        }
        for i in 16..64 {
            let s0 = w[i - 15].rotate_right(7) ^ w[i - 15].rotate_right(18) ^ (w[i - 15] >> 3);
            let s1 = w[i - 2].rotate_right(17) ^ w[i - 2].rotate_right(19) ^ (w[i - 2] >> 10);
            w[i] = w[i - 16]
                .wrapping_add(s0)
                .wrapping_add(w[i - 7])
                .wrapping_add(s1);
        }
        let [mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut h] = state;
        for i in 0..64 {
            let s1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
            let choice = (e & f) ^ (!e & g);
            let t1 = h
                .wrapping_add(s1)
                .wrapping_add(choice)
                .wrapping_add(K[i])
                .wrapping_add(w[i]);
            let s0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
            let majority = (a & b) ^ (a & c) ^ (b & c);
            let t2 = s0.wrapping_add(majority);
            h = g;
            g = f;
            f = e;
            e = d.wrapping_add(t1);
            d = c;
            c = b;
            b = a;
            a = t1.wrapping_add(t2);
        }
        for (slot, value) in state.iter_mut().zip([a, b, c, d, e, f, g, h]) {
            *slot = slot.wrapping_add(value);
        }
    }
    let mut out = [0u8; 32];
    for (i, word) in state.iter().enumerate() {
        out[i * 4..i * 4 + 4].copy_from_slice(&word.to_be_bytes());
    }
    out
}

pub fn base58check(s: &str) -> Option<Vec<u8>> {
    let decoded = base58(s)?;
    if decoded.len() < 5 {
        return None;
    }
    let split = decoded.len() - 4;
    let payload = &decoded[..split];
    let checksum = &decoded[split..];
    let second = sha256(&sha256(payload));
    (second[..4] == *checksum).then(|| payload.to_vec())
}

pub fn wif_key(v: &str) -> bool {
    if !matches!(v.len(), 51 | 52) {
        return false;
    }
    base58check(v)
        .is_some_and(|payload| payload.len() == 33 || payload.len() == 34 && payload[33] == 1)
}

pub fn bip32_key(v: &str) -> bool {
    base58check(v).is_some_and(|payload| payload.len() == 78)
}

pub fn tron_address(v: &str) -> bool {
    if v.len() != 34 || !v.starts_with('T') {
        return false;
    }
    base58check(v).is_some_and(|payload| payload.len() == 21 && payload[0] == 0x41)
}

pub fn sha512(data: &[u8]) -> [u8; 64] {
    const K: [u64; 80] = [
        0x428a2f98d728ae22,
        0x7137449123ef65cd,
        0xb5c0fbcfec4d3b2f,
        0xe9b5dba58189dbbc,
        0x3956c25bf348b538,
        0x59f111f1b605d019,
        0x923f82a4af194f9b,
        0xab1c5ed5da6d8118,
        0xd807aa98a3030242,
        0x12835b0145706fbe,
        0x243185be4ee4b28c,
        0x550c7dc3d5ffb4e2,
        0x72be5d74f27b896f,
        0x80deb1fe3b1696b1,
        0x9bdc06a725c71235,
        0xc19bf174cf692694,
        0xe49b69c19ef14ad2,
        0xefbe4786384f25e3,
        0x0fc19dc68b8cd5b5,
        0x240ca1cc77ac9c65,
        0x2de92c6f592b0275,
        0x4a7484aa6ea6e483,
        0x5cb0a9dcbd41fbd4,
        0x76f988da831153b5,
        0x983e5152ee66dfab,
        0xa831c66d2db43210,
        0xb00327c898fb213f,
        0xbf597fc7beef0ee4,
        0xc6e00bf33da88fc2,
        0xd5a79147930aa725,
        0x06ca6351e003826f,
        0x142929670a0e6e70,
        0x27b70a8546d22ffc,
        0x2e1b21385c26c926,
        0x4d2c6dfc5ac42aed,
        0x53380d139d95b3df,
        0x650a73548baf63de,
        0x766a0abb3c77b2a8,
        0x81c2c92e47edaee6,
        0x92722c851482353b,
        0xa2bfe8a14cf10364,
        0xa81a664bbc423001,
        0xc24b8b70d0f89791,
        0xc76c51a30654be30,
        0xd192e819d6ef5218,
        0xd69906245565a910,
        0xf40e35855771202a,
        0x106aa07032bbd1b8,
        0x19a4c116b8d2d0c8,
        0x1e376c085141ab53,
        0x2748774cdf8eeb99,
        0x34b0bcb5e19b48a8,
        0x391c0cb3c5c95a63,
        0x4ed8aa4ae3418acb,
        0x5b9cca4f7763e373,
        0x682e6ff3d6b2b8a3,
        0x748f82ee5defb2fc,
        0x78a5636f43172f60,
        0x84c87814a1f0ab72,
        0x8cc702081a6439ec,
        0x90befffa23631e28,
        0xa4506cebde82bde9,
        0xbef9a3f7b2c67915,
        0xc67178f2e372532b,
        0xca273eceea26619c,
        0xd186b8c721c0c207,
        0xeada7dd6cde0eb1e,
        0xf57d4f7fee6ed178,
        0x06f067aa72176fba,
        0x0a637dc5a2c898a6,
        0x113f9804bef90dae,
        0x1b710b35131c471b,
        0x28db77f523047d84,
        0x32caab7b40c72493,
        0x3c9ebe0a15c9bebc,
        0x431d67c49c100d4c,
        0x4cc5d4becb3e42b6,
        0x597f299cfc657e2a,
        0x5fcb6fab3ad6faec,
        0x6c44198c4a475817,
    ];
    let mut state = [
        0x6a09e667f3bcc908u64,
        0xbb67ae8584caa73b,
        0x3c6ef372fe94f82b,
        0xa54ff53a5f1d36f1,
        0x510e527fade682d1,
        0x9b05688c2b3e6c1f,
        0x1f83d9abfb41bd6b,
        0x5be0cd19137e2179,
    ];
    let bit_len = (data.len() as u128).wrapping_mul(8);
    let mut message = data.to_vec();
    message.push(0x80);
    while message.len() % 128 != 112 {
        message.push(0);
    }
    message.extend_from_slice(&bit_len.to_be_bytes());
    for chunk in message.chunks_exact(128) {
        let mut w = [0u64; 80];
        for (i, word) in w[..16].iter_mut().enumerate() {
            *word = u64::from_be_bytes(chunk[i * 8..i * 8 + 8].try_into().expect("SHA-512 word"));
        }
        for i in 16..80 {
            let s0 = w[i - 15].rotate_right(1) ^ w[i - 15].rotate_right(8) ^ (w[i - 15] >> 7);
            let s1 = w[i - 2].rotate_right(19) ^ w[i - 2].rotate_right(61) ^ (w[i - 2] >> 6);
            w[i] = w[i - 16]
                .wrapping_add(s0)
                .wrapping_add(w[i - 7])
                .wrapping_add(s1);
        }
        let [mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut h] = state;
        for i in 0..80 {
            let s1 = e.rotate_right(14) ^ e.rotate_right(18) ^ e.rotate_right(41);
            let choice = (e & f) ^ (!e & g);
            let t1 = h
                .wrapping_add(s1)
                .wrapping_add(choice)
                .wrapping_add(K[i])
                .wrapping_add(w[i]);
            let s0 = a.rotate_right(28) ^ a.rotate_right(34) ^ a.rotate_right(39);
            let majority = (a & b) ^ (a & c) ^ (b & c);
            let t2 = s0.wrapping_add(majority);
            h = g;
            g = f;
            f = e;
            e = d.wrapping_add(t1);
            d = c;
            c = b;
            b = a;
            a = t1.wrapping_add(t2);
        }
        for (slot, value) in state.iter_mut().zip([a, b, c, d, e, f, g, h]) {
            *slot = slot.wrapping_add(value);
        }
    }
    let mut out = [0u8; 64];
    for (i, word) in state.iter().enumerate() {
        out[i * 8..i * 8 + 8].copy_from_slice(&word.to_be_bytes());
    }
    out
}

const FIELD_MASK: u64 = (1u64 << 51) - 1;

#[derive(Clone, Copy, Debug)]
struct FieldElement([u64; 5]);

impl FieldElement {
    const ZERO: Self = Self([0; 5]);
    const ONE: Self = Self([1, 0, 0, 0, 0]);
    const D: Self = Self([
        0x34dca135978a3,
        0x1a8283b156ebd,
        0x5e7a26001c029,
        0x739c663a03cbb,
        0x52036cee2b6ff,
    ]);

    fn reduce(mut limbs: [u128; 5]) -> Self {
        // Every operation is nonnegative; three passes also cover the p-wrap carry.
        for _ in 0..3 {
            for i in 0..4 {
                let carry = limbs[i] >> 51;
                limbs[i] &= u128::from(FIELD_MASK);
                limbs[i + 1] += carry;
            }
            let carry = limbs[4] >> 51;
            limbs[4] &= u128::from(FIELD_MASK);
            limbs[0] += carry * 19;
        }
        Self(limbs.map(|limb| limb as u64))
    }

    fn to_bytes(self) -> [u8; 32] {
        let reduced = Self::reduce(self.0.map(u128::from));
        let mut h = reduced.0;
        let mut q = (h[0] + 19) >> 51;
        for limb in &h[1..] {
            q = (limb + q) >> 51;
        }
        h[0] += 19 * q;
        for i in 0..4 {
            h[i + 1] += h[i] >> 51;
            h[i] &= FIELD_MASK;
        }
        h[4] &= FIELD_MASK;
        let mut out = [0u8; 32];
        for limb in 0..5 {
            for bit in 0..51 {
                let at = limb * 51 + bit;
                if h[limb] & (1u64 << bit) != 0 {
                    out[at / 8] |= 1 << (at % 8);
                }
            }
        }
        out
    }

    fn add(self, other: Self) -> Self {
        let mut limbs = [0u128; 5];
        for i in 0..5 {
            limbs[i] = u128::from(self.0[i]) + u128::from(other.0[i]);
        }
        Self::reduce(limbs)
    }

    fn sub(self, other: Self) -> Self {
        let mut limbs = [0u128; 5];
        limbs[0] = u128::from(self.0[0]) + 4 * u128::from(FIELD_MASK - 18) - u128::from(other.0[0]);
        for i in 1..5 {
            limbs[i] = u128::from(self.0[i]) + 4 * u128::from(FIELD_MASK) - u128::from(other.0[i]);
        }
        Self::reduce(limbs)
    }

    fn neg(self) -> Self {
        Self::ZERO.sub(self)
    }

    fn mul(self, other: Self) -> Self {
        let a = self.0.map(u128::from);
        let b = other.0.map(u128::from);
        let b1_19 = 19 * b[1];
        let b2_19 = 19 * b[2];
        let b3_19 = 19 * b[3];
        let b4_19 = 19 * b[4];
        Self::reduce([
            a[0] * b[0] + a[1] * b4_19 + a[2] * b3_19 + a[3] * b2_19 + a[4] * b1_19,
            a[0] * b[1] + a[1] * b[0] + a[2] * b4_19 + a[3] * b3_19 + a[4] * b2_19,
            a[0] * b[2] + a[1] * b[1] + a[2] * b[0] + a[3] * b4_19 + a[4] * b3_19,
            a[0] * b[3] + a[1] * b[2] + a[2] * b[1] + a[3] * b[0] + a[4] * b4_19,
            a[0] * b[4] + a[1] * b[3] + a[2] * b[2] + a[3] * b[1] + a[4] * b[0],
        ])
    }

    fn square(self) -> Self {
        self.mul(self)
    }

    fn invert(self) -> Self {
        // p - 2 = 2^255 - 21, little-endian eb ff ... ff 7f.
        let mut exponent = [0xffu8; 32];
        exponent[0] = 0xeb;
        exponent[31] = 0x7f;
        let mut result = Self::ONE;
        for byte in exponent.iter().rev() {
            for bit in (0..8).rev() {
                result = result.square();
                if byte & (1 << bit) != 0 {
                    result = result.mul(self);
                }
            }
        }
        result
    }
}

#[derive(Clone, Copy)]
struct EdwardsPoint {
    x: FieldElement,
    y: FieldElement,
    z: FieldElement,
    t: FieldElement,
}

impl EdwardsPoint {
    const IDENTITY: Self = Self {
        x: FieldElement::ZERO,
        y: FieldElement::ONE,
        z: FieldElement::ONE,
        t: FieldElement::ZERO,
    };
    fn base() -> Self {
        let x = FieldElement([
            0x62d608f25d51a,
            0x412a4b4f6592a,
            0x75b7171a4b31d,
            0x1ff60527118fe,
            0x216936d3cd6e5,
        ]);
        let y = FieldElement([
            0x6666666666658,
            0x4cccccccccccc,
            0x1999999999999,
            0x3333333333333,
            0x6666666666666,
        ]);
        Self {
            x,
            y,
            z: FieldElement::ONE,
            t: x.mul(y),
        }
    }

    fn add(self, other: Self) -> Self {
        let a = self.y.sub(self.x).mul(other.y.sub(other.x));
        let b = self.y.add(self.x).mul(other.y.add(other.x));
        let c = self
            .t
            .mul(FieldElement::D.add(FieldElement::D))
            .mul(other.t);
        let d = self.z.add(self.z).mul(other.z);
        let e = b.sub(a);
        let f = d.sub(c);
        let g = d.add(c);
        let h = b.add(a);
        Self {
            x: e.mul(f),
            y: g.mul(h),
            t: e.mul(h),
            z: f.mul(g),
        }
    }

    fn double(self) -> Self {
        let a = self.x.square();
        let b = self.y.square();
        let c = self.z.square().add(self.z.square());
        let d = a.neg();
        let e = self.x.add(self.y).square().sub(a).sub(b);
        let g = d.add(b);
        let f = g.sub(c);
        let h = d.sub(b);
        Self {
            x: e.mul(f),
            y: g.mul(h),
            t: e.mul(h),
            z: f.mul(g),
        }
    }

    fn compress(self) -> [u8; 32] {
        let inverse = self.z.invert();
        let x = self.x.mul(inverse);
        let y = self.y.mul(inverse);
        let mut out = y.to_bytes();
        out[31] |= (x.to_bytes()[0] & 1) << 7;
        out
    }
}

pub fn ed25519_public(seed: &[u8; 32]) -> [u8; 32] {
    let mut digest = sha512(seed);
    digest[0] &= 248;
    digest[31] &= 127;
    digest[31] |= 64;
    let mut scalar = [0u8; 32];
    scalar.copy_from_slice(&digest[..32]);
    let mut result = EdwardsPoint::IDENTITY;
    let mut base = EdwardsPoint::base();
    for i in 0..256 {
        if scalar[i / 8] & (1 << (i % 8)) != 0 {
            result = result.add(base);
        }
        base = base.double();
    }
    result.compress()
}

pub fn seed_and_public(bytes: &[u8]) -> bool {
    if bytes.len() != 64 {
        return false;
    }
    let seed: &[u8; 32] = bytes[..32].try_into().expect("32-byte seed");
    let public = ed25519_public(seed);
    bytes[32..] == public
}

pub fn solana_key(v: &str) -> bool {
    if !(85..=88).contains(&v.len()) {
        return false;
    }
    base58(v).is_some_and(|bytes| seed_and_public(&bytes))
}

pub fn solana_keypair(v: &str) -> bool {
    let parts: Vec<&str> = trim_cutset(v, "[] \t\r\n").split(',').collect();
    if parts.len() != 64 {
        return false;
    }
    let mut bytes = Vec::with_capacity(parts.len());
    for part in parts {
        let Ok(n) = part.trim().parse::<i64>() else {
            return false;
        };
        if n > 255 {
            return false;
        }
        bytes.push(n as u8);
    }
    seed_and_public(&bytes)
}

pub fn crc16_xmodem(bytes: &[u8]) -> u16 {
    let mut crc = 0u16;
    for &byte in bytes {
        crc ^= u16::from(byte) << 8;
        for _ in 0..8 {
            crc = if crc & 0x8000 != 0 {
                (crc << 1) ^ 0x1021
            } else {
                crc << 1
            };
        }
    }
    crc
}

fn base32_value(c: u8) -> Option<u8> {
    match c {
        b'A'..=b'Z' => Some(c - b'A'),
        b'2'..=b'7' => Some(c - b'2' + 26),
        _ => None,
    }
}

pub fn base32_no_padding(s: &str) -> Option<Vec<u8>> {
    let mut values = Vec::with_capacity(s.len());
    for &c in s.as_bytes() {
        if matches!(c, b'\r' | b'\n') {
            continue;
        }
        values.push(base32_value(c)?);
    }
    let mut out = Vec::with_capacity(values.len() * 5 / 8);
    for chunk in values.chunks(8) {
        // Go's NoPadding decoder emits only these complete quantum prefixes.
        // A final 1/3/6-symbol quantum is silently discarded; Go's decoder
        // does not require the final padding bits to be zero.
        let emit = match chunk.len() {
            8 => 5,
            7 => 4,
            5 => 3,
            4 => 2,
            2 => 1,
            _ => 0,
        };
        let mut accumulator = 0u64;
        for &value in chunk {
            accumulator = (accumulator << 5) | u64::from(value);
        }
        let bits = chunk.len() * 5;
        for i in 0..emit {
            out.push((accumulator >> (bits - 8 * (i + 1))) as u8);
        }
    }
    Some(out)
}

pub fn stellar_seed(v: &str) -> bool {
    let Some(bytes) = base32_no_padding(v) else {
        return false;
    };
    if bytes.len() != 35 || bytes[0] != 18 << 3 {
        return false;
    }
    let crc = crc16_xmodem(&bytes[..33]);
    bytes[33] == crc as u8 && bytes[34] == (crc >> 8) as u8
}

const BIP39_ENGLISH_TEXT: &str = include_str!("../../../internal/redact/bip39english.txt");
static BIP39_ENGLISH: LazyLock<HashSet<&'static str>> =
    LazyLock::new(|| BIP39_ENGLISH_TEXT.split_whitespace().collect());
const PHRASE_LENGTHS: &[usize] = &[25, 24, 21, 18, 15, 12];

pub fn seed_phrase_at(s: &str, a: usize, b: usize) -> (usize, usize, bool) {
    let bytes = s.as_bytes();
    let mut best_a = 0;
    let mut best_n = 0usize;
    let mut best_end = 0;
    let mut run_a: isize = -1;
    let mut run_n = 0usize;
    let mut ends: Vec<usize> = Vec::new();
    let mut i = a;
    while i < b {
        while i < b && matches!(bytes[i], b' ' | b'\t') {
            i += 1;
        }
        let mut j = i;
        while j < b && !matches!(bytes[j], b' ' | b'\t') {
            j += 1;
        }
        if i == j {
            break;
        }
        let word = go_to_lower_bytes(&bytes[i..j]);
        if BIP39_ENGLISH.contains(word.as_str()) {
            if run_a < 0 {
                run_a = i as isize;
                run_n = 0;
                ends.clear();
            }
            run_n += 1;
            ends.push(j);
            if run_n > best_n {
                best_a = run_a as usize;
                best_n = run_n;
                best_end = j;
                for &length in PHRASE_LENGTHS {
                    if run_n >= length {
                        best_end = ends[length - 1];
                        break;
                    }
                }
            }
        } else {
            run_a = -1;
        }
        i = j;
    }
    if best_n < 12 {
        return (0, 0, false);
    }
    (best_a, best_end, true)
}

pub fn b58_run(n: usize) -> impl Fn(&str) -> bool {
    move |s| {
        let mut run = 0usize;
        for &c in s.as_bytes() {
            if b58_digit(c).is_some() {
                run += 1;
                if run >= n {
                    return true;
                }
            } else {
                run = 0;
            }
        }
        false
    }
}

pub fn base32_run(n: usize) -> impl Fn(&str) -> bool {
    move |s| {
        let mut run = 0usize;
        for &c in s.as_bytes() {
            if c.is_ascii_uppercase() || matches!(c, b'2'..=b'7') {
                run += 1;
                if run >= n {
                    return true;
                }
            } else {
                run = 0;
            }
        }
        false
    }
}

pub fn b58_run_51(s: &str) -> bool {
    b58_run(51)(s)
}

pub fn b58_run_85(s: &str) -> bool {
    b58_run(85)(s)
}

pub fn base32_run_56(s: &str) -> bool {
    base32_run(56)(s)
}

// x/net/publicsuffix v0.56.0, PSL d6c92f1bbb7433e5db7b8405c25d4035fb8ff376.
// Single-label calls to PublicSuffix return icann=true for exactly these 1442
// labels: ordinary ICANN TLD rules, plus parent-only za, excluding wildcard-only
// ck, er, fk, jm, kh, mm, np and pg.
static MAIL_ICANN_TLDS: &[&str] = &[
    "aaa",
    "aarp",
    "abb",
    "abbott",
    "abbvie",
    "abc",
    "able",
    "abogado",
    "abudhabi",
    "ac",
    "academy",
    "accenture",
    "accountant",
    "accountants",
    "aco",
    "actor",
    "ad",
    "ads",
    "adult",
    "ae",
    "aeg",
    "aero",
    "aetna",
    "af",
    "afl",
    "africa",
    "ag",
    "agakhan",
    "agency",
    "ai",
    "aig",
    "airbus",
    "airforce",
    "airtel",
    "akdn",
    "al",
    "alibaba",
    "alipay",
    "allfinanz",
    "allstate",
    "ally",
    "alsace",
    "alstom",
    "am",
    "amazon",
    "americanexpress",
    "americanfamily",
    "amex",
    "amfam",
    "amica",
    "amsterdam",
    "analytics",
    "android",
    "anquan",
    "anz",
    "ao",
    "aol",
    "apartments",
    "app",
    "apple",
    "aq",
    "aquarelle",
    "ar",
    "arab",
    "aramco",
    "archi",
    "army",
    "arpa",
    "art",
    "arte",
    "as",
    "asda",
    "asia",
    "associates",
    "at",
    "athleta",
    "attorney",
    "au",
    "auction",
    "audi",
    "audible",
    "audio",
    "auspost",
    "author",
    "auto",
    "autos",
    "aw",
    "aws",
    "ax",
    "axa",
    "az",
    "azure",
    "ba",
    "baby",
    "baidu",
    "banamex",
    "band",
    "bank",
    "bar",
    "barcelona",
    "barclaycard",
    "barclays",
    "barefoot",
    "bargains",
    "baseball",
    "basketball",
    "bauhaus",
    "bayern",
    "bb",
    "bbc",
    "bbt",
    "bbva",
    "bcg",
    "bcn",
    "bd",
    "be",
    "beats",
    "beauty",
    "beer",
    "berlin",
    "best",
    "bestbuy",
    "bet",
    "bf",
    "bg",
    "bh",
    "bharti",
    "bi",
    "bible",
    "bid",
    "bike",
    "bing",
    "bingo",
    "bio",
    "biz",
    "bj",
    "black",
    "blackfriday",
    "blockbuster",
    "blog",
    "bloomberg",
    "blue",
    "bm",
    "bms",
    "bmw",
    "bn",
    "bnpparibas",
    "bo",
    "boats",
    "boehringer",
    "bofa",
    "bom",
    "bond",
    "boo",
    "book",
    "booking",
    "bosch",
    "bostik",
    "boston",
    "bot",
    "boutique",
    "box",
    "br",
    "bradesco",
    "bridgestone",
    "broadway",
    "broker",
    "brother",
    "brussels",
    "bs",
    "bt",
    "build",
    "builders",
    "business",
    "buy",
    "buzz",
    "bv",
    "bw",
    "by",
    "bz",
    "bzh",
    "ca",
    "cab",
    "cafe",
    "cal",
    "call",
    "calvinklein",
    "cam",
    "camera",
    "camp",
    "canon",
    "capetown",
    "capital",
    "capitalone",
    "car",
    "caravan",
    "cards",
    "care",
    "career",
    "careers",
    "cars",
    "casa",
    "case",
    "cash",
    "casino",
    "cat",
    "catering",
    "catholic",
    "cba",
    "cbn",
    "cbre",
    "cc",
    "cd",
    "center",
    "ceo",
    "cern",
    "cf",
    "cfa",
    "cfd",
    "cg",
    "ch",
    "chanel",
    "channel",
    "charity",
    "chase",
    "chat",
    "cheap",
    "chintai",
    "christmas",
    "chrome",
    "church",
    "ci",
    "cipriani",
    "circle",
    "cisco",
    "citadel",
    "citi",
    "citic",
    "city",
    "cl",
    "claims",
    "cleaning",
    "click",
    "clinic",
    "clinique",
    "clothing",
    "cloud",
    "club",
    "clubmed",
    "cm",
    "cn",
    "co",
    "coach",
    "codes",
    "coffee",
    "college",
    "cologne",
    "com",
    "commbank",
    "community",
    "company",
    "compare",
    "computer",
    "comsec",
    "condos",
    "construction",
    "consulting",
    "contact",
    "contractors",
    "cooking",
    "cool",
    "coop",
    "corsica",
    "country",
    "coupon",
    "coupons",
    "courses",
    "cpa",
    "cr",
    "credit",
    "creditcard",
    "creditunion",
    "cricket",
    "crown",
    "crs",
    "cruise",
    "cruises",
    "cu",
    "cuisinella",
    "cv",
    "cw",
    "cx",
    "cy",
    "cymru",
    "cyou",
    "cz",
    "dad",
    "dance",
    "data",
    "date",
    "dating",
    "datsun",
    "day",
    "dclk",
    "dds",
    "de",
    "deal",
    "dealer",
    "deals",
    "degree",
    "delivery",
    "dell",
    "deloitte",
    "delta",
    "democrat",
    "dental",
    "dentist",
    "desi",
    "design",
    "dev",
    "dhl",
    "diamonds",
    "diet",
    "digital",
    "direct",
    "directory",
    "discount",
    "discover",
    "dish",
    "diy",
    "dj",
    "dk",
    "dm",
    "dnp",
    "do",
    "docs",
    "doctor",
    "dog",
    "domains",
    "dot",
    "download",
    "drive",
    "dtv",
    "dubai",
    "dupont",
    "durban",
    "dvag",
    "dvr",
    "dz",
    "earth",
    "eat",
    "ec",
    "eco",
    "edeka",
    "edu",
    "education",
    "ee",
    "eg",
    "email",
    "emerck",
    "energy",
    "engineer",
    "engineering",
    "enterprises",
    "epson",
    "equipment",
    "ericsson",
    "erni",
    "es",
    "esq",
    "estate",
    "et",
    "eu",
    "eurovision",
    "eus",
    "events",
    "exchange",
    "expert",
    "exposed",
    "express",
    "extraspace",
    "fage",
    "fail",
    "fairwinds",
    "faith",
    "family",
    "fan",
    "fans",
    "farm",
    "farmers",
    "fashion",
    "fast",
    "fedex",
    "feedback",
    "ferrari",
    "ferrero",
    "fi",
    "fidelity",
    "fido",
    "film",
    "final",
    "finance",
    "financial",
    "fire",
    "firestone",
    "firmdale",
    "fish",
    "fishing",
    "fit",
    "fitness",
    "fj",
    "flickr",
    "flights",
    "flir",
    "florist",
    "flowers",
    "fly",
    "fm",
    "fo",
    "foo",
    "food",
    "football",
    "ford",
    "forex",
    "forsale",
    "forum",
    "foundation",
    "fox",
    "fr",
    "free",
    "fresenius",
    "frl",
    "frogans",
    "frontier",
    "ftr",
    "fujitsu",
    "fun",
    "fund",
    "furniture",
    "futbol",
    "fyi",
    "ga",
    "gal",
    "gallery",
    "gallo",
    "gallup",
    "game",
    "games",
    "gap",
    "garden",
    "gay",
    "gb",
    "gbiz",
    "gd",
    "gdn",
    "ge",
    "gea",
    "gent",
    "genting",
    "george",
    "gf",
    "gg",
    "ggee",
    "gh",
    "gi",
    "gift",
    "gifts",
    "gives",
    "giving",
    "gl",
    "glass",
    "gle",
    "global",
    "globo",
    "gm",
    "gmail",
    "gmbh",
    "gmo",
    "gmx",
    "gn",
    "godaddy",
    "gold",
    "goldpoint",
    "golf",
    "goo",
    "goodyear",
    "goog",
    "google",
    "gop",
    "got",
    "gov",
    "gp",
    "gq",
    "gr",
    "grainger",
    "graphics",
    "gratis",
    "green",
    "gripe",
    "grocery",
    "group",
    "gs",
    "gt",
    "gu",
    "gucci",
    "guge",
    "guide",
    "guitars",
    "guru",
    "gw",
    "gy",
    "hair",
    "hamburg",
    "hangout",
    "haus",
    "hbo",
    "hdfc",
    "hdfcbank",
    "health",
    "healthcare",
    "help",
    "helsinki",
    "here",
    "hermes",
    "hiphop",
    "hisamitsu",
    "hitachi",
    "hiv",
    "hk",
    "hkt",
    "hm",
    "hn",
    "hockey",
    "holdings",
    "holiday",
    "homedepot",
    "homegoods",
    "homes",
    "homesense",
    "honda",
    "horse",
    "hospital",
    "host",
    "hosting",
    "hot",
    "hotel",
    "hotels",
    "hotmail",
    "house",
    "how",
    "hr",
    "hsbc",
    "ht",
    "hu",
    "hughes",
    "hyatt",
    "hyundai",
    "ibm",
    "icbc",
    "ice",
    "icu",
    "id",
    "ie",
    "ieee",
    "ifm",
    "ikano",
    "il",
    "im",
    "imamat",
    "imdb",
    "immo",
    "immobilien",
    "in",
    "inc",
    "industries",
    "infiniti",
    "info",
    "ing",
    "ink",
    "institute",
    "insurance",
    "insure",
    "int",
    "international",
    "intuit",
    "investments",
    "io",
    "ipiranga",
    "iq",
    "ir",
    "irish",
    "is",
    "ismaili",
    "ist",
    "istanbul",
    "it",
    "itau",
    "itv",
    "jaguar",
    "java",
    "jcb",
    "je",
    "jeep",
    "jetzt",
    "jewelry",
    "jio",
    "jll",
    "jmp",
    "jnj",
    "jo",
    "jobs",
    "joburg",
    "jot",
    "joy",
    "jp",
    "jpmorgan",
    "jprs",
    "juegos",
    "juniper",
    "kaufen",
    "kddi",
    "ke",
    "kerryhotels",
    "kerryproperties",
    "kfh",
    "kg",
    "ki",
    "kia",
    "kids",
    "kim",
    "kindle",
    "kitchen",
    "kiwi",
    "km",
    "kn",
    "koeln",
    "komatsu",
    "kosher",
    "kp",
    "kpmg",
    "kpn",
    "kr",
    "krd",
    "kred",
    "kuokgroup",
    "kw",
    "ky",
    "kyoto",
    "kz",
    "la",
    "lacaixa",
    "lamborghini",
    "lamer",
    "land",
    "landrover",
    "lanxess",
    "lasalle",
    "lat",
    "latino",
    "latrobe",
    "law",
    "lawyer",
    "lb",
    "lc",
    "lds",
    "lease",
    "leclerc",
    "lefrak",
    "legal",
    "lego",
    "lexus",
    "lgbt",
    "li",
    "lidl",
    "life",
    "lifeinsurance",
    "lifestyle",
    "lighting",
    "like",
    "lilly",
    "limited",
    "limo",
    "lincoln",
    "link",
    "live",
    "living",
    "lk",
    "llc",
    "llp",
    "loan",
    "loans",
    "locker",
    "locus",
    "lol",
    "london",
    "lotte",
    "lotto",
    "love",
    "lpl",
    "lplfinancial",
    "lr",
    "ls",
    "lt",
    "ltd",
    "ltda",
    "lu",
    "lundbeck",
    "luxe",
    "luxury",
    "lv",
    "ly",
    "ma",
    "madrid",
    "maif",
    "maison",
    "makeup",
    "man",
    "management",
    "mango",
    "map",
    "market",
    "marketing",
    "markets",
    "marriott",
    "marshalls",
    "mattel",
    "mba",
    "mc",
    "mckinsey",
    "md",
    "me",
    "med",
    "media",
    "meet",
    "melbourne",
    "meme",
    "memorial",
    "men",
    "menu",
    "merck",
    "merckmsd",
    "mg",
    "mh",
    "miami",
    "microsoft",
    "mil",
    "mini",
    "mint",
    "mit",
    "mitsubishi",
    "mk",
    "ml",
    "mlb",
    "mls",
    "mma",
    "mn",
    "mo",
    "mobi",
    "mobile",
    "moda",
    "moe",
    "moi",
    "mom",
    "monash",
    "money",
    "monster",
    "mormon",
    "mortgage",
    "moscow",
    "moto",
    "motorcycles",
    "mov",
    "movie",
    "mp",
    "mq",
    "mr",
    "ms",
    "msd",
    "mt",
    "mtn",
    "mtr",
    "mu",
    "museum",
    "music",
    "mv",
    "mw",
    "mx",
    "my",
    "mz",
    "na",
    "nab",
    "nagoya",
    "name",
    "navy",
    "nba",
    "nc",
    "ne",
    "nec",
    "net",
    "netbank",
    "netflix",
    "network",
    "neustar",
    "new",
    "news",
    "next",
    "nextdirect",
    "nexus",
    "nf",
    "nfl",
    "ng",
    "ngo",
    "nhk",
    "ni",
    "nico",
    "nike",
    "nikon",
    "ninja",
    "nissan",
    "nissay",
    "nl",
    "no",
    "nokia",
    "norton",
    "now",
    "nowruz",
    "nowtv",
    "nr",
    "nra",
    "nrw",
    "ntt",
    "nu",
    "nyc",
    "nz",
    "obi",
    "observer",
    "office",
    "okinawa",
    "olayan",
    "olayangroup",
    "ollo",
    "om",
    "omega",
    "one",
    "ong",
    "onion",
    "onl",
    "online",
    "ooo",
    "open",
    "oracle",
    "orange",
    "org",
    "organic",
    "origins",
    "osaka",
    "otsuka",
    "ott",
    "ovh",
    "pa",
    "page",
    "panasonic",
    "paris",
    "pars",
    "partners",
    "parts",
    "party",
    "pay",
    "pccw",
    "pe",
    "pet",
    "pf",
    "pfizer",
    "ph",
    "pharmacy",
    "phd",
    "philips",
    "phone",
    "photo",
    "photography",
    "photos",
    "physio",
    "pics",
    "pictet",
    "pictures",
    "pid",
    "pin",
    "ping",
    "pink",
    "pioneer",
    "pizza",
    "pk",
    "pl",
    "place",
    "play",
    "playstation",
    "plumbing",
    "plus",
    "pm",
    "pn",
    "pnc",
    "pohl",
    "poker",
    "politie",
    "porn",
    "post",
    "pr",
    "praxi",
    "press",
    "prime",
    "pro",
    "prod",
    "productions",
    "prof",
    "progressive",
    "promo",
    "properties",
    "property",
    "protection",
    "pru",
    "prudential",
    "ps",
    "pt",
    "pub",
    "pw",
    "pwc",
    "py",
    "qa",
    "qpon",
    "quebec",
    "quest",
    "racing",
    "radio",
    "re",
    "read",
    "realestate",
    "realtor",
    "realty",
    "recipes",
    "red",
    "redumbrella",
    "rehab",
    "reise",
    "reisen",
    "reit",
    "reliance",
    "ren",
    "rent",
    "rentals",
    "repair",
    "report",
    "republican",
    "rest",
    "restaurant",
    "review",
    "reviews",
    "rexroth",
    "rich",
    "richardli",
    "ricoh",
    "ril",
    "rio",
    "rip",
    "ro",
    "rocks",
    "rodeo",
    "rogers",
    "room",
    "rs",
    "rsvp",
    "ru",
    "rugby",
    "ruhr",
    "run",
    "rw",
    "rwe",
    "ryukyu",
    "sa",
    "saarland",
    "safe",
    "safety",
    "sakura",
    "sale",
    "salon",
    "samsclub",
    "samsung",
    "sandvik",
    "sandvikcoromant",
    "sanofi",
    "sap",
    "sarl",
    "sas",
    "save",
    "saxo",
    "sb",
    "sbi",
    "sbs",
    "sc",
    "scb",
    "schaeffler",
    "schmidt",
    "scholarships",
    "school",
    "schule",
    "schwarz",
    "science",
    "scot",
    "sd",
    "se",
    "search",
    "seat",
    "secure",
    "security",
    "seek",
    "select",
    "sener",
    "services",
    "seven",
    "sew",
    "sex",
    "sexy",
    "sfr",
    "sg",
    "sh",
    "shangrila",
    "sharp",
    "shell",
    "shia",
    "shiksha",
    "shoes",
    "shop",
    "shopping",
    "shouji",
    "show",
    "si",
    "silk",
    "sina",
    "singles",
    "site",
    "sj",
    "sk",
    "ski",
    "skin",
    "sky",
    "skype",
    "sl",
    "sling",
    "sm",
    "smart",
    "smile",
    "sn",
    "sncf",
    "so",
    "soccer",
    "social",
    "softbank",
    "software",
    "sohu",
    "solar",
    "solutions",
    "song",
    "sony",
    "soy",
    "spa",
    "space",
    "sport",
    "spot",
    "sr",
    "srl",
    "ss",
    "st",
    "stada",
    "staples",
    "star",
    "statebank",
    "statefarm",
    "stc",
    "stcgroup",
    "stockholm",
    "storage",
    "store",
    "stream",
    "studio",
    "study",
    "style",
    "su",
    "sucks",
    "supplies",
    "supply",
    "support",
    "surf",
    "surgery",
    "suzuki",
    "sv",
    "swatch",
    "swiss",
    "sx",
    "sy",
    "sydney",
    "systems",
    "sz",
    "tab",
    "taipei",
    "talk",
    "taobao",
    "target",
    "tatamotors",
    "tatar",
    "tattoo",
    "tax",
    "taxi",
    "tc",
    "tci",
    "td",
    "tdk",
    "team",
    "tech",
    "technology",
    "tel",
    "temasek",
    "tennis",
    "teva",
    "tf",
    "tg",
    "th",
    "thd",
    "theater",
    "theatre",
    "tiaa",
    "tickets",
    "tienda",
    "tips",
    "tires",
    "tirol",
    "tj",
    "tjmaxx",
    "tjx",
    "tk",
    "tkmaxx",
    "tl",
    "tm",
    "tmall",
    "tn",
    "to",
    "today",
    "tokyo",
    "tools",
    "top",
    "toray",
    "toshiba",
    "total",
    "tours",
    "town",
    "toyota",
    "toys",
    "tr",
    "trade",
    "trading",
    "training",
    "travel",
    "travelers",
    "travelersinsurance",
    "trust",
    "trv",
    "tt",
    "tube",
    "tui",
    "tunes",
    "tushu",
    "tv",
    "tvs",
    "tw",
    "tz",
    "ua",
    "ubank",
    "ubs",
    "ug",
    "uk",
    "unicom",
    "university",
    "uno",
    "uol",
    "ups",
    "us",
    "uy",
    "uz",
    "va",
    "vacations",
    "vana",
    "vanguard",
    "vc",
    "ve",
    "vegas",
    "ventures",
    "verisign",
    "versicherung",
    "vet",
    "vg",
    "vi",
    "viajes",
    "video",
    "vig",
    "viking",
    "villas",
    "vin",
    "vip",
    "virgin",
    "visa",
    "vision",
    "viva",
    "vivo",
    "vlaanderen",
    "vn",
    "vodka",
    "volvo",
    "vote",
    "voting",
    "voto",
    "voyage",
    "vu",
    "wales",
    "walmart",
    "walter",
    "wang",
    "wanggou",
    "watch",
    "watches",
    "weather",
    "weatherchannel",
    "webcam",
    "weber",
    "website",
    "wed",
    "wedding",
    "weibo",
    "weir",
    "wf",
    "whoswho",
    "wien",
    "wiki",
    "williamhill",
    "win",
    "windows",
    "wine",
    "winners",
    "wme",
    "wolterskluwer",
    "woodside",
    "work",
    "works",
    "world",
    "wow",
    "ws",
    "wtc",
    "wtf",
    "xbox",
    "xerox",
    "xihuan",
    "xin",
    "xn--11b4c3d",
    "xn--1ck2e1b",
    "xn--1qqw23a",
    "xn--2scrj9c",
    "xn--30rr7y",
    "xn--3bst00m",
    "xn--3ds443g",
    "xn--3e0b707e",
    "xn--3hcrj9c",
    "xn--3pxu8k",
    "xn--42c2d9a",
    "xn--45br5cyl",
    "xn--45brj9c",
    "xn--45q11c",
    "xn--4dbrk0ce",
    "xn--4gbrim",
    "xn--54b7fta0cc",
    "xn--55qw42g",
    "xn--55qx5d",
    "xn--5su34j936bgsg",
    "xn--5tzm5g",
    "xn--6frz82g",
    "xn--6qq986b3xl",
    "xn--80adxhks",
    "xn--80ao21a",
    "xn--80aqecdr1a",
    "xn--80asehdb",
    "xn--80aswg",
    "xn--8y0a063a",
    "xn--90a3ac",
    "xn--90ae",
    "xn--90ais",
    "xn--9dbq2a",
    "xn--9et52u",
    "xn--9krt00a",
    "xn--b4w605ferd",
    "xn--bck1b9a5dre4c",
    "xn--c1avg",
    "xn--c2br7g",
    "xn--cck2b3b",
    "xn--cckwcxetd",
    "xn--cg4bki",
    "xn--clchc0ea0b2g2a9gcd",
    "xn--czr694b",
    "xn--czrs0t",
    "xn--czru2d",
    "xn--d1acj3b",
    "xn--d1alf",
    "xn--e1a4c",
    "xn--eckvdtc9d",
    "xn--efvy88h",
    "xn--fct429k",
    "xn--fhbei",
    "xn--fiq228c5hs",
    "xn--fiq64b",
    "xn--fiqs8s",
    "xn--fiqz9s",
    "xn--fjq720a",
    "xn--flw351e",
    "xn--fpcrj9c3d",
    "xn--fzc2c9e2c",
    "xn--fzys8d69uvgm",
    "xn--g2xx48c",
    "xn--gckr3f0f",
    "xn--gecrj9c",
    "xn--gk3at1e",
    "xn--h2breg3eve",
    "xn--h2brj9c",
    "xn--h2brj9c8c",
    "xn--hxt814e",
    "xn--i1b6b1a6a2e",
    "xn--imr513n",
    "xn--io0a7i",
    "xn--j1aef",
    "xn--j1amh",
    "xn--j6w193g",
    "xn--jlq480n2rg",
    "xn--jvr189m",
    "xn--kcrx77d1x4a",
    "xn--kprw13d",
    "xn--kpry57d",
    "xn--kput3i",
    "xn--l1acc",
    "xn--lgbbat1ad8j",
    "xn--mgb2ddes",
    "xn--mgb9awbf",
    "xn--mgba3a3ejt",
    "xn--mgba3a4f16a",
    "xn--mgba3a4fra",
    "xn--mgba7c0bbn0a",
    "xn--mgbaam7a8h",
    "xn--mgbab2bd",
    "xn--mgbah1a3hjkrd",
    "xn--mgbai9a5eva00b",
    "xn--mgbai9azgqp6j",
    "xn--mgbayh7gpa",
    "xn--mgbbh1a",
    "xn--mgbbh1a71e",
    "xn--mgbc0a9azcg",
    "xn--mgbca7dzdo",
    "xn--mgbcpq6gpa1a",
    "xn--mgberp4a5d4a87g",
    "xn--mgberp4a5d4ar",
    "xn--mgbgu82a",
    "xn--mgbi4ecexp",
    "xn--mgbpl2fh",
    "xn--mgbqly7c0a67fbc",
    "xn--mgbqly7cvafr",
    "xn--mgbt3dhd",
    "xn--mgbtf8fl",
    "xn--mgbtx2b",
    "xn--mgbx4cd0ab",
    "xn--mix082f",
    "xn--mix891f",
    "xn--mk1bu44c",
    "xn--mxtq1m",
    "xn--ngbc5azd",
    "xn--ngbe9e0a",
    "xn--ngbrx",
    "xn--nnx388a",
    "xn--node",
    "xn--nqv7f",
    "xn--nqv7fs00ema",
    "xn--nyqy26a",
    "xn--o3cw4h",
    "xn--ogbpf8fl",
    "xn--otu796d",
    "xn--p1acf",
    "xn--p1ai",
    "xn--pgbs0dh",
    "xn--pssy2u",
    "xn--q7ce6a",
    "xn--q9jyb4c",
    "xn--qcka1pmc",
    "xn--qxa6a",
    "xn--qxam",
    "xn--rhqv96g",
    "xn--rovu88b",
    "xn--rvc1e0am3e",
    "xn--s9brj9c",
    "xn--ses554g",
    "xn--t60b56a",
    "xn--tckwe",
    "xn--tiq49xqyj",
    "xn--unup4y",
    "xn--vermgensberater-ctb",
    "xn--vermgensberatung-pwb",
    "xn--vhquv",
    "xn--vuq861b",
    "xn--w4r85el8fhu5dnra",
    "xn--w4rs40l",
    "xn--wgbh1c",
    "xn--wgbl6a",
    "xn--xhq521b",
    "xn--xkc2al3hye2a",
    "xn--xkc2dl3a5ee0h",
    "xn--y9a3aq",
    "xn--yfro4i67o",
    "xn--ygbi2ammx",
    "xn--zfr164b",
    "xxx",
    "xyz",
    "yachts",
    "yahoo",
    "yamaxun",
    "yandex",
    "ye",
    "yodobashi",
    "yoga",
    "yokohama",
    "you",
    "youtube",
    "yt",
    "yun",
    "za",
    "zappos",
    "zara",
    "zero",
    "zip",
    "zm",
    "zone",
    "zuerich",
    "zw",
];

/// HMAC-SHA256 (RFC 2104) over the SHA-256 above -- Go's `hmac.New(sha256...)`.
pub fn hmac_sha256(key: &[u8], data: &[u8]) -> [u8; 32] {
    let mut k = [0u8; 64];
    if key.len() > 64 {
        k[..32].copy_from_slice(&sha256(key));
    } else {
        k[..key.len()].copy_from_slice(key);
    }
    let mut ipad = [0x36u8; 64];
    let mut opad = [0x5cu8; 64];
    for i in 0..64 {
        ipad[i] ^= k[i];
        opad[i] ^= k[i];
    }
    let mut inner = Vec::with_capacity(64 + data.len());
    inner.extend_from_slice(&ipad);
    inner.extend_from_slice(data);
    let ih = sha256(&inner);
    let mut outer = Vec::with_capacity(96);
    outer.extend_from_slice(&opad);
    outer.extend_from_slice(&ih);
    sha256(&outer)
}
