//! Port of `internal/redact/dateword.go` and its direct word helpers in
//! `internal/redact/redact.go`.
//!
//! UNCERTAIN: Go RE2 and Rust `regex` do not have identical Unicode semantics
//! (notably for `\d` and case-insensitive matching). All Go regular-expression
//! source text is retained verbatim rather than rewritten for those differences.
//! UNCERTAIN: Unicode property data comes from the Rust `regex` crate and may
//! be a different Unicode version from the Go toolchain's `unicode` tables.

use crate::re_utils::go_regex;
use std::collections::HashMap;
use std::sync::{Arc, LazyLock, Mutex};

use regex::Regex;

use crate::engine::{BY_WORD, Span};
use crate::predicates::go_to_lower;

// dateSep is what stands between a date's numbers.
const DATE_SEP: &str = r"(?:[ \t]*[-/.、／－][ \t]*|[ \t])";

static DATE_YMD: LazyLock<Regex> = LazyLock::new(|| {
    go_regex(
        &[
            r"^(\d{4})",
            DATE_SEP,
            r"(\d{1,2})",
            DATE_SEP,
            r"(\d{1,2})\.?$",
        ]
        .concat(),
    )
    .expect("dateYMD")
});
static DATE_CJK: LazyLock<Regex> = LazyLock::new(|| {
    go_regex(r"^(\d{4})[ \t]*[年년][ \t]*(\d{1,2})[ \t]*[月월][ \t]*(\d{1,2})[ \t]*[日号號일]?$")
        .expect("dateCJK")
});
static DATE_DMY: LazyLock<Regex> = LazyLock::new(|| {
    go_regex(&[r"^(\d{1,2})", DATE_SEP, r"(\d{1,2})", DATE_SEP, r"(\d{4})$"].concat())
        .expect("dateDMY")
});
static DATE_NAME_F: LazyLock<Regex> = LazyLock::new(|| {
    go_regex(r"^([A-Za-z]+)\.?[ \t]+(\d{1,2})(?:st|nd|rd|th)?,?[ \t]+(\d{4})$").expect("dateNameF")
});
static DATE_NAME_B: LazyLock<Regex> = LazyLock::new(|| {
    go_regex(r"^(\d{1,2})(?:st|nd|rd|th)?(?:[ \t]+|-)([A-Za-z]+)\.?,?(?:[ \t]+|-)(\d{4})$")
        .expect("dateNameB")
});

const MONTH_NAMES: &[&str; 12] = &[
    "January",
    "February",
    "March",
    "April",
    "May",
    "June",
    "July",
    "August",
    "September",
    "October",
    "November",
    "December",
];

static GO_LETTER: LazyLock<Regex> =
    LazyLock::new(|| go_regex(r"^\p{L}$").expect("Go unicode.IsLetter"));
static GO_DIGIT: LazyLock<Regex> =
    LazyLock::new(|| go_regex(r"^\p{Nd}$").expect("Go unicode.IsDigit"));
static WORD_NO_SPACE_SCRIPT: LazyLock<Regex> =
    LazyLock::new(|| go_regex(r"^[\p{Han}\p{Hiragana}\p{Katakana}]$").expect("wordRune scripts"));
static DATE_NO_SPACE_SCRIPT: LazyLock<Regex> = LazyLock::new(|| {
    go_regex(r"^[\p{Han}\p{Hiragana}\p{Katakana}\p{Hangul}]$").expect("dateWhole scripts")
});

fn rune_matches(re: &Regex, r: char) -> bool {
    let mut encoded = [0; 4];
    re.is_match(r.encode_utf8(&mut encoded))
}

fn go_letter(r: char) -> bool {
    rune_matches(&GO_LETTER, r)
}

fn go_digit(r: char) -> bool {
    rune_matches(&GO_DIGIT, r)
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

// monthOf is the month a name or its first three letters say, 0 for none.
fn month_of(name: &str) -> i32 {
    let lower = go_to_lower(name);
    if lower == "sept" {
        return 9;
    }
    for (i, month) in MONTH_NAMES.iter().enumerate() {
        let month_lower = go_to_lower(month);
        if lower == month_lower || lower.len() == 3 && month_lower.starts_with(&lower) {
            return i as i32 + 1;
        }
    }
    0
}

// realDate says y-m-d is a day of the calendar.
fn real_date(y: i32, m: i32, d: i32) -> bool {
    if !(1000..=2999).contains(&y) || !(1..=12).contains(&m) || d < 1 {
        return false;
    }
    let leap = y % 4 == 0 && (y % 100 != 0 || y % 400 == 0);
    let days = match m {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        2 if leap => 29,
        2 => 28,
        _ => return false,
    };
    d <= days
}

// parseDateWord is the date the word w is, where it is one.
fn parse_date_word(w: &str) -> (i32, i32, i32, bool) {
    let n = |s: &str| s.parse::<i32>().unwrap_or(0);
    let (mut y, mut m, mut d) = (0, 0, 0);
    if let Some(g) = DATE_YMD.captures(w) {
        y = n(g.get(1).map(|v| v.as_str()).unwrap_or(""));
        m = n(g.get(2).map(|v| v.as_str()).unwrap_or(""));
        d = n(g.get(3).map(|v| v.as_str()).unwrap_or(""));
    } else if let Some(g) = DATE_CJK.captures(w) {
        y = n(g.get(1).map(|v| v.as_str()).unwrap_or(""));
        m = n(g.get(2).map(|v| v.as_str()).unwrap_or(""));
        d = n(g.get(3).map(|v| v.as_str()).unwrap_or(""));
    } else if let Some(g) = DATE_DMY.captures(w) {
        let p = n(g.get(1).map(|v| v.as_str()).unwrap_or(""));
        let q = n(g.get(2).map(|v| v.as_str()).unwrap_or(""));
        y = n(g.get(3).map(|v| v.as_str()).unwrap_or(""));
        if p == q {
            m = p;
            d = q;
        } else if p > 12 && q <= 12 {
            d = p;
            m = q;
        } else if q > 12 && p <= 12 {
            m = p;
            d = q;
        } else {
            // 05/12/1990: May 12th or December 5th.
            return (0, 0, 0, false);
        }
    } else if let Some(g) = DATE_NAME_F.captures(w) {
        m = month_of(g.get(1).map(|v| v.as_str()).unwrap_or(""));
        d = n(g.get(2).map(|v| v.as_str()).unwrap_or(""));
        y = n(g.get(3).map(|v| v.as_str()).unwrap_or(""));
    } else if let Some(g) = DATE_NAME_B.captures(w) {
        d = n(g.get(1).map(|v| v.as_str()).unwrap_or(""));
        m = month_of(g.get(2).map(|v| v.as_str()).unwrap_or(""));
        y = n(g.get(3).map(|v| v.as_str()).unwrap_or(""));
    } else {
        return (0, 0, 0, false);
    }
    (y, m, d, real_date(y, m, d))
}

// dateForms is a pattern for the date y-m-d in each form a date word
// matches, and the word itself as written.
fn date_forms(y: i32, m: i32, d: i32, w: &str) -> String {
    fn num(v: i32) -> String {
        // 5 or 05; 12.
        if v < 10 {
            return format!("0?{v}");
        }
        v.to_string()
    }

    let year = y.to_string();
    let month = num(m);
    let day = num(d);
    let full = MONTH_NAMES[(m - 1) as usize];
    let abbr = if m == 9 { "Sept|Sep" } else { &full[..3] };
    let name = format!(r"(?i:{full}|(?:{abbr})\.?)");
    let ord = r"(?:st|nd|rd|th)?";
    let mut forms = vec![
        format!("{year}{DATE_SEP}{month}{DATE_SEP}{day}"),
        format!(r"{year}[ \t]*年[ \t]*{month}[ \t]*月[ \t]*{day}(?:[ \t]*[日号號])?"),
        format!(r"{year}[ \t]*년[ \t]*{month}[ \t]*월[ \t]*{day}(?:[ \t]*일)?"),
        format!(
            "{year}{}{}",
            &(100 + m).to_string()[1..],
            &(100 + d).to_string()[1..]
        ),
        format!(r"{name}[ \t]+{day}{ord},?[ \t]+{year}"),
        format!(r"{day}{ord}(?:[ \t]+|-){name},?(?:[ \t]+|-){year}"),
    ];
    // Day-first and month-first only where no other date reads the same.
    if d > 12 || d == m {
        forms.push(format!("{day}{DATE_SEP}{month}{DATE_SEP}{year}"));
        if d != m {
            forms.push(format!("{month}{DATE_SEP}{day}{DATE_SEP}{year}"));
        }
    }
    format!("(?:{}|{})", forms.join("|"), regex::escape(w))
}

static DATE_WORDS: LazyLock<Mutex<HashMap<String, Option<Arc<Regex>>>>> =
    LazyLock::new(|| Mutex::new(HashMap::new()));

// dateWord is the pattern for the date the masked word w is, nil where it
// is no date.
fn date_word(w: &str) -> Option<Arc<Regex>> {
    if let Some(re) = DATE_WORDS
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
        .get(w)
        .cloned()
    {
        return re;
    }
    let re = match parse_date_word(w) {
        (y, m, d, true) => Some(Arc::new(
            go_regex(&date_forms(y, m, d, w)).expect("dateForms"),
        )),
        _ => None,
    };
    DATE_WORDS
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
        .insert(w.to_string(), re.clone());
    re
}

// dateWhole says the date at s[a:b] is no part of a longer number.
fn date_whole(s: &str, a: usize, b: usize) -> bool {
    let bytes = s.as_bytes();
    if a >= b || b > bytes.len() {
        return false;
    }
    let is_digit = |c: u8| c.is_ascii_digit();
    if a > 0 {
        if is_digit(bytes[a - 1]) || bytes[a - 1] == b'.' && a > 1 && is_digit(bytes[a - 2]) {
            return false;
        }
        let (r, _) = decode_last(&bytes[..a]);
        if go_letter(bytes[a] as char) && go_letter(r) && !rune_matches(&DATE_NO_SPACE_SCRIPT, r) {
            return false;
        }
    }
    if b < bytes.len()
        && (is_digit(bytes[b]) || bytes[b] == b'.' && b + 1 < bytes.len() && is_digit(bytes[b + 1]))
    {
        return false;
    }
    true
}

/// dateSpans are where `s` has the date the masked word `w` is, with false
/// where `w` is no date. All indices are UTF-8 byte indices.
pub fn date_spans(s: &str, w: &str) -> (Vec<Span>, bool) {
    let Some(re) = date_word(w) else {
        return (Vec::new(), false);
    };
    let mut out = Vec::new();
    for m in re.find_iter(s) {
        if date_whole(s, m.start(), m.end()) {
            out.push(Span {
                start: m.start(),
                end: m.end(),
                kind: "TERM".to_string(),
                by: BY_WORD,
                score: 0.0,
                bare: false,
            });
        }
    }
    (out, true)
}

static ANY_CASES: LazyLock<Mutex<HashMap<String, Arc<Regex>>>> =
    LazyLock::new(|| Mutex::new(HashMap::new()));

/// anyCase finds `w` as written but in any case.
pub fn any_case(w: &str) -> Arc<Regex> {
    if let Some(re) = ANY_CASES
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
        .get(w)
        .cloned()
    {
        return re;
    }
    let re = Arc::new(go_regex(&format!("(?i){}", regex::escape(w))).expect("anyCase"));
    ANY_CASES
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
        .insert(w.to_string(), Arc::clone(&re));
    re
}

/// wordRune says `r` is a letter, a digit or `_` of a script that puts
/// spaces between words.
pub fn word_rune(r: char) -> bool {
    if r == '_' {
        return true;
    }
    if !go_letter(r) && !go_digit(r) {
        return false;
    }
    !rune_matches(&WORD_NO_SPACE_SCRIPT, r)
}

/// wholeWord says `s[a:b]`, a word the user asked to mask, is a word of its
/// own in `s`. Indices are bytes; invalid windows are rejected without slicing.
pub fn whole_word(s: &str, a: usize, b: usize) -> bool {
    let bytes = s.as_bytes();
    let Some(window) = bytes.get(a..b) else {
        return false;
    };
    let (first, _) = decode_first(window);
    let (last, _) = decode_last(window);
    if word_rune(first) && a > 0 {
        let (r, n) = decode_last(&bytes[..a]);
        if word_rune(r) {
            return false;
        }
        if go_digit(first) && r == '.' {
            let (p, _) = decode_last(&bytes[..a.saturating_sub(n)]);
            if go_digit(p) {
                return false;
            }
        }
    }
    if word_rune(last) && b < bytes.len() {
        let (r, n) = decode_first(&bytes[b..]);
        if word_rune(r) {
            return false;
        }
        if go_digit(last) && r == '.' {
            let (f, _) = decode_first(&bytes[b + n..]);
            if go_digit(f) {
                return false;
            }
        }
    }
    true
}
