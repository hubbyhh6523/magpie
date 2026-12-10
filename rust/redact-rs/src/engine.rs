//! Port of the mask engine of `internal/redact/redact.go`: `mask`, `ruleSpans`,
//! `apply`, the Words finder, the escaped-JSON handling, and `Options`. The
//! rules (rules_data.rs), the predicates (predicates.rs), the known values
//! (known.rs), the shapes (shape.rs), the dates (dateword.rs), the ids
//! (ids_extra.rs) and the model's finds (model_merge.rs) are used here.
//!
//! Rust's `Model func` and `Seen func` do not cross: the model runs on the Go
//! side and its `found` arrives as data in `Options`; the hits `apply` makes
//! are returned so Go can call `Seen` with them.

use std::collections::HashMap;

use regex::Regex;

use crate::allowkept::{keep_masked, kept_text, masked_before};
use crate::dateword::{any_case, date_spans, whole_word};
use crate::ids_extra::no_ids;
use crate::known::{known_spans, note_scores, sent_spans};
use crate::model_merge::model_spans;
use crate::predicates::{lower_ascii, split_name};
use crate::rules_data::{ALNUM, MIN_CUSTOM_LEN, Rule, all_rules};
use crate::shape::{ip_stand_ins, outside_shapes, shaped_with, stand_in, stand_in_of};
use crate::values::{placeholder, tag};

pub const BY_RULE: &str = "rule";
pub const BY_YOURS: &str = "yours";
pub const BY_WORD: &str = "word";
pub const BY_MODEL: &str = "model";
pub const BY_KNOWN: &str = "known";

pub const CAT_PERSONAL: &str = "personal";

/// `bslice` is Go's `s[a:b]` over bytes: a span may fall inside a UTF-8
/// character (Go indexes bytes), where `&s[a..b]` panics. A boundary-less
/// slice is read lossily; the bytes are what Go compared.
fn floor_boundary(s: &str, a: usize) -> usize {
    let mut i = a.min(s.len());
    while i > 0 && !s.is_char_boundary(i) {
        i -= 1;
    }
    i
}

fn ceil_boundary(s: &str, b: usize) -> usize {
    let mut i = b.min(s.len());
    while i < s.len() && !s.is_char_boundary(i) {
        i += 1;
    }
    i
}

fn bslice(s: &str, a: usize, b: usize) -> std::borrow::Cow<'_, str> {
    let bytes = s.as_bytes();
    if a > b || b > bytes.len() {
        return std::borrow::Cow::Borrowed("");
    }
    match std::str::from_utf8(&bytes[a..b]) {
        Ok(x) => std::borrow::Cow::Borrowed(x),
        Err(_) => std::borrow::Cow::Owned(String::from_utf8_lossy(&bytes[a..b]).into_owned()),
    }
}

/// Which custom categories (Options.Kinds ids) are on before the user chose
/// (Go's `categoryOn`).
fn category_on(id: &str) -> bool {
    matches!(
        id,
        "ssn" | "passport" | "iban" | "birthday" | "mac" | "serial"
    )
}

#[derive(Clone)]
pub struct Span {
    pub start: usize,
    pub end: usize,
    pub kind: String,
    pub by: &'static str,
    pub score: f64,
    pub bare: bool,
}

impl Span {
    fn new(start: usize, end: usize, kind: &str, by: &'static str) -> Span {
        Span {
            start,
            end,
            kind: kind.to_string(),
            by,
            score: 0.0,
            bare: false,
        }
    }
}

/// The model's find in a text (Go's `Found`).
#[derive(Clone, serde::Deserialize)]
#[serde(rename_all = "snake_case")]
pub struct Found {
    pub start: isize,
    pub end: isize,
    pub label: String,
    pub score: f64,
}

/// A rule the user wrote (Go's `Rule`).
#[derive(Clone, serde::Deserialize)]
pub struct CustomRule {
    pub kind: String,
    pub prefix: String,
    pub regex: String,
}

/// One found value (Go's `Hit`): never the value itself.
pub struct Hit {
    pub kind: String,
    pub by: String,
    pub placeholder: String,
    pub action: String,
    pub head: String,
    pub len: i64,
}

/// Options says what to mask (Go's `Options` plus the internal flags). The
/// model's `found` is data here, not a callback.
#[derive(Clone, Default, serde::Deserialize)]
#[serde(default)]
pub struct Options {
    pub secrets: bool,
    pub personal: bool,
    pub words: Vec<String>,
    pub words_any_case: bool,
    pub words_whole: bool,
    pub rules: Vec<CustomRule>,
    pub kinds: HashMap<String, bool>,
    pub actions: HashMap<String, String>,
    pub allow: Vec<String>,
    pub shape: bool,
    pub found: HashMap<String, Vec<Found>>,
    pub model_present: bool,
    pub model_generation: String,
    pub route: String,
    pub min_score: f64,
    pub names_by_model: bool,
    pub sent: bool,
    pub args: bool,
    /// Go's dateClock at the call, unix seconds and its zone offset: the
    /// birthday rule's "today" is Go's local today, not this process's UTC.
    pub now_unix: i64,
    pub now_offset: i64,
}

impl Options {
    /// Go's `covers`: o masks what a rule of category cat finds.
    pub fn covers(&self, cat: &str) -> bool {
        match cat {
            "" => self.secrets,
            CAT_PERSONAL => self.personal,
            _ => {
                if !self.personal {
                    return false;
                }
                match self.kinds.get(cat) {
                    Some(on) => *on,
                    None => category_on(cat),
                }
            }
        }
    }

    /// Go's `put`: placeholder, or with Shape a made-up key of its form.
    fn put(&self) -> Box<dyn Fn(&str, &str) -> String> {
        if self.shape {
            let p = |kind: &str, v: &str| -> String { placeholder(kind, v) };
            Box::new(stand_in(move |kind, v| shaped_with(kind, v, p)))
        } else {
            Box::new(stand_in(|kind: &str, v: &str| placeholder(kind, v)))
        }
    }

    /// Go's `allows`: the user lets v, found as kind, go as written.
    fn allows(&self, kind: &str, v: &str) -> bool {
        for a in &self.allow {
            let a = a.trim();
            if a.is_empty() {
                continue;
            }
            if eq_fold(a, v) {
                return true;
            }
            if wildcard(a) && wild_kind(kind) && wildcard_equal(a, v) {
                return true;
            }
        }
        false
    }
}

const MIN_LITERAL: usize = 4;

fn wildcard(a: &str) -> bool {
    a.contains('*') && a.chars().filter(|c| *c != '*').count() >= MIN_LITERAL
}

fn wild_kind(kind: &str) -> bool {
    kind_cats_lookup(kind) || kind == "SECRET"
}

fn kind_cats_lookup(kind: &str) -> bool {
    crate::known::kind_cats().contains_key(kind)
}

fn wildcard_equal(pattern: &str, v: &str) -> bool {
    let parts: Vec<String> = pattern
        .to_lowercase()
        .split('*')
        .map(str::to_string)
        .collect();
    let v = v.to_lowercase();
    let first = &parts[0];
    let last = &parts[parts.len() - 1];
    if v.len() < first.len() + last.len()
        || !v.starts_with(first.as_str())
        || !v.ends_with(last.as_str())
    {
        return false;
    }
    let mut mid = &v[first.len()..v.len() - last.len()];
    for p in &parts[1..parts.len() - 1] {
        let k = match mid.find(p.as_str()) {
            Some(k) => k,
            None => return false,
        };
        mid = &mid[k + p.len()..];
    }
    true
}

fn eq_fold(a: &str, b: &str) -> bool {
    a.to_lowercase() == b.to_lowercase()
}

// ---- masking --------------------------------------------------------------------

/// Mask is Go's `Mask`: s, masked, and the hits (the caller tells Seen).
pub fn mask(s: &str, o: &Options) -> (String, i64, Vec<Hit>) {
    let mut o = o.clone();
    o.sent = true;
    let put = o.put();
    mask_with(s, &o, &*put, false)
}

/// Preview is Go's `Preview`: what each value would go as, nothing
/// remembered for Restore or as a value seen before.
pub fn preview(s: &str, o: &Options) -> (String, Vec<Hit>) {
    let tag_or_shape = if o.shape {
        Box::new(|kind: &str, v: &str| -> String {
            let (name, k) = split_name(v);
            if let Some(f) = crate::shape::shape_of(kind, &k) {
                return format!("{name}{f}");
            }
            tag(kind, v)
        }) as Box<dyn Fn(&str, &str) -> String>
    } else {
        Box::new(|kind: &str, v: &str| -> String { tag(kind, v) })
    };
    let put = move |kind: &str, v: &str| -> String {
        if kind == "USERNAME" {
            return stand_in_of(v);
        }
        if kind == "IP" {
            if let Some((f, _)) = ip_stand_ins(v) {
                return f(0);
            }
        }
        tag_or_shape(kind, v)
    };
    let (out, _, hits) = mask_with(s, o, &put, false);
    (out, hits)
}

/// MaskJSON is P2.3; this is its engine entry in terms of one text.
pub fn mask_text(raw: &str, o: &Options, escaped: bool) -> (String, i64, Vec<Hit>) {
    let put = o.put();
    mask_with(raw, o, &*put, escaped)
}

fn mask_with(
    raw: &str,
    o: &Options,
    put: &dyn Fn(&str, &str) -> String,
    escaped: bool,
) -> (String, i64, Vec<Hit>) {
    if raw.len() < 3 {
        return (raw.to_string(), 0, Vec::new());
    }
    let owned_s;
    let s: &str = if escaped {
        owned_s = unescaped_view(raw);
        &owned_s
    } else {
        raw
    };
    let put_unescaped;
    let put: &dyn Fn(&str, &str) -> String = if escaped {
        put_unescaped = unescaped_put(put);
        &put_unescaped
    } else {
        put
    };

    let mut found: Vec<Span> = Vec::new();
    for w0 in &o.words {
        let w = w0.trim();
        if w.len() < 2 {
            continue;
        }
        if let (spans, true) = date_spans(s, w) {
            found.extend(spans);
            continue;
        }
        let any = if o.words_any_case {
            Some(any_case(w))
        } else {
            None
        };
        let mut i = 0usize;
        loop {
            if i > s.len() {
                break;
            }
            let (a, b) = if let Some(re) = &any {
                match re.find(&s[i..]) {
                    Some(m) => (i + m.start(), i + m.end()),
                    None => (usize::MAX, 0),
                }
            } else {
                match s[i..].find(w) {
                    Some(j) => (i + j, i + j + w.len()),
                    None => (usize::MAX, 0),
                }
            };
            if a == usize::MAX {
                break;
            }
            if o.words_whole && !whole_word(s, a, b) {
                let n = s[a..]
                    .chars()
                    .next()
                    .map(|c| c.len_utf8())
                    .unwrap_or(1)
                    .max(1);
                i = a + n;
                continue;
            }
            found.push(Span::new(a, b, "TERM", BY_WORD));
            i = b.max(a + 1);
        }
    }
    found.extend(rule_spans(s, o));

    if o.sent {
        let now = model_spans(raw, o);
        let kept = sent_spans(1, raw, o, || now.clone());
        learn_late(raw, &now, &kept, o, escaped);
        found.extend(kept);
        found.extend(sent_spans(2, s, o, || known_spans(s, o)));
    } else {
        found.extend(model_spans(raw, o));
        found.extend(known_spans(s, o));
    }

    if escaped {
        found = in_strings(raw, outside_escapes(raw, found));
    }
    found = no_numbers(s, no_ids(s, found));
    if o.sent {
        note_scores(raw, &found);
    }
    apply(raw, found, put, o)
}

/// learnLate makes known what the model finds in raw now that it did not the
/// first time raw was sent (known.go); nothing is told.
fn learn_late(raw: &str, now: &[Span], kept: &[Span], o: &Options, escaped: bool) {
    let mut late: Vec<Span> = Vec::new();
    for f in now {
        let same = kept
            .iter()
            .any(|k| k.start == f.start && k.end == f.end && k.kind == f.kind);
        if !same {
            late.push(f.clone());
        }
    }
    if late.is_empty() {
        return;
    }
    if escaped {
        late = outside_escapes(raw, late);
    }
    note_scores(raw, &late);
    let put = o.put();
    let put: &dyn Fn(&str, &str) -> String = if escaped {
        &unescaped_put(&*put)
    } else {
        &*put
    };
    let mut o2 = o.clone();
    o2.sent = false;
    let _ = apply(raw, late, put, &o2);
}

// ---- the rules ------------------------------------------------------------------

/// A rule to run: a built-in one or the user's, in one shape.
struct ActiveRule {
    kind: String,
    re: Regex,
    markers: Vec<String>,
    fold: Vec<String>,
    bound: String,
    ok: Option<crate::rules_data::OkFn>,
    at: Option<crate::rules_data::AtFn>,
    fix: Option<crate::rules_data::FixFn>,
    back: usize,
    ahead: usize,
    cat: String,
    field: bool,
    yours: bool,
    any_group: bool,
    groups: Vec<String>,
    group_ok: Vec<crate::rules_data::OkFn>,
    may: Option<crate::rules_data::MayFn>,
}

impl ActiveRule {
    fn from_static(r: &Rule) -> ActiveRule {
        ActiveRule {
            kind: r.kind.to_string(),
            re: (*r.re).clone(),
            markers: r.markers.iter().map(|s| s.to_string()).collect(),
            fold: r.fold.iter().map(|s| s.to_string()).collect(),
            bound: r.bound.to_string(),
            ok: r.ok,
            at: r.at,
            fix: r.fix,
            back: r.back,
            ahead: r.ahead,
            cat: r.cat.to_string(),
            field: r.field,
            yours: false,
            any_group: r.any_group,
            groups: r.groups.iter().map(|s| s.to_string()).collect(),
            group_ok: r.group_ok.to_vec(),
            may: r.may,
        }
    }

    fn by(&self) -> &'static str {
        if self.yours { BY_YOURS } else { BY_RULE }
    }

    fn takes(&self, s: &str, a: usize, b: usize, ok: Option<crate::rules_data::OkFn>) -> bool {
        if b <= a {
            return false;
        }
        if !self.bound.is_empty()
            && (a > 0 && self.bound.as_bytes().contains(&s.as_bytes()[a - 1])
                || b < s.len() && self.bound.as_bytes().contains(&s.as_bytes()[b]))
        {
            return false;
        }
        if let Some(f) = ok {
            if !f(bslice(s, a, b).as_ref()) {
                return false;
            }
        }
        match self.at {
            None => true,
            Some(f) => f(s, a, b),
        }
    }

    fn find_all(&self, s: &str) -> Vec<Vec<Option<usize>>> {
        if self.field {
            return crate::predicates::field_matches(&self.re, s)
                .into_iter()
                .map(|m| {
                    m.into_iter()
                        .map(|x| if x < 0 { None } else { Some(x as usize) })
                        .collect()
                })
                .collect();
        }
        let mut out = Vec::new();
        for m in self.re.captures_iter(s) {
            let mut v = Vec::new();
            v.push(m.get(0).map(|x| x.start()));
            v.push(m.get(0).map(|x| x.end()));
            for i in 1..m.len() {
                v.push(m.get(i).map(|x| x.start()));
                v.push(m.get(i).map(|x| x.end()));
            }
            out.push(v);
        }
        out
    }

    fn matches(&self, s: &str, lower: &str) -> Vec<Vec<Option<usize>>> {
        if self.ahead == 0 {
            return self.find_all(s);
        }
        let mut wins: Vec<(usize, usize)> = Vec::new();
        for f in &self.fold {
            let mut i = 0usize;
            loop {
                let j = match lower[i..].find(f.as_str()) {
                    Some(j) => j,
                    None => break,
                };
                let at = i + j;
                i = at + f.len();
                let mut start = at.saturating_sub(self.back);
                if let Some(nl) = s[floor_boundary(s, start)..floor_boundary(s, at)].rfind('\n') {
                    start += nl + 1;
                } else if start > 0 {
                    while start < at
                        && (ALNUM.as_bytes().contains(&s.as_bytes()[start - 1])
                            || b"_.-".contains(&s.as_bytes()[start - 1])
                            || s.as_bytes()[start] & 0xc0 == 0x80)
                    {
                        start += 1;
                    }
                    if start == at
                        && (ALNUM.as_bytes().contains(&s.as_bytes()[at - 1])
                            || s.as_bytes()[at - 1] == b'_')
                    {
                        continue;
                    }
                }
                wins.push((start, (i + self.ahead).min(s.len())));
            }
        }
        wins.sort_by_key(|w| w.0);
        let mut out = Vec::new();
        let mut k = 0;
        while k < wins.len() {
            let mut w = wins[k];
            while k + 1 < wins.len() && wins[k + 1].0 <= w.1 {
                k += 1;
                w.1 = w.1.max(wins[k].1);
            }
            let wa = floor_boundary(s, w.0);
            let wb = ceil_boundary(s, w.1);
            for mut m in self.find_all(&s[wa..wb]) {
                for x in m.iter_mut() {
                    if let Some(v) = x {
                        *v += wa;
                    }
                }
                out.push(m);
            }
            k += 1;
        }
        out
    }
}

/// ruleSpans are what the rules, magpie's and the user's own, find in s,
/// remembered for a long text (Go's memoRules): an agent sends its whole
/// history on every turn, so without it every turn ran each rule over
/// every message before it again. What they find depends on the text,
/// what o covers, the user's own rules and the day, and on nothing a
/// request changes, so it is kept by a hash of those; only the hash and
/// the places found are kept, nothing of a value.
fn rule_spans(s: &str, o: &Options) -> Vec<Span> {
    const RULE_MEMO_MIN: usize = 256;
    const RULE_MEMO_ENTRIES: usize = 1 << 16;
    if s.len() < RULE_MEMO_MIN {
        return rule_spans_run(s, o);
    }
    use std::collections::HashMap;
    use std::sync::{LazyLock, Mutex};
    static MEMO: LazyLock<Mutex<(HashMap<[u8; 32], Vec<Span>>, HashMap<[u8; 32], Vec<Span>>)>> =
        LazyLock::new(|| Mutex::new((HashMap::new(), HashMap::new())));
    let day = (o.now_unix + o.now_offset).div_euclid(86400);
    let mut kinds: Vec<String> = o
        .kinds
        .iter()
        .map(|(k, on)| format!("{k:?}={on}"))
        .collect();
    kinds.sort();
    let mut key_src = format!(
        "{day}\0{}\0{}\0{}\0",
        o.secrets,
        o.personal,
        kinds.join(",")
    );
    if o.secrets {
        for r in &o.rules {
            key_src.push_str(&format!("{:?}:{:?}:{:?};", r.kind, r.prefix, r.regex));
        }
    }
    key_src.push('\0');
    let mut buf = key_src.into_bytes();
    buf.extend_from_slice(s.as_bytes());
    let k = crate::predicates::sha256(&buf);
    if let Ok(mut memo) = MEMO.lock() {
        if let Some(sp) = memo.0.get(&k) {
            return sp.clone();
        }
        if let Some(sp) = memo.1.get(&k).cloned() {
            // still in use: kept past the next turnover
            if memo.0.len() >= RULE_MEMO_ENTRIES {
                memo.1 = std::mem::take(&mut memo.0);
            }
            memo.0.insert(k, sp.clone());
            return sp;
        }
    }
    let sp = rule_spans_run(s, o);
    if let Ok(mut memo) = MEMO.lock() {
        if memo.0.len() >= RULE_MEMO_ENTRIES {
            memo.1 = std::mem::take(&mut memo.0);
        }
        memo.0.insert(k, sp.clone());
    }
    sp
}

fn rule_spans_run(s: &str, o: &Options) -> Vec<Span> {
    // The built-in rules in ActiveRule shape, built once: cloning them
    // (their strings and lists) on every call cost more than matching.
    static BUILTIN: std::sync::LazyLock<Vec<ActiveRule>> =
        std::sync::LazyLock::new(|| all_rules().iter().map(ActiveRule::from_static).collect());
    let custom: Vec<ActiveRule> = if o.secrets && !o.rules.is_empty() {
        custom_rules(&o.rules)
    } else {
        Vec::new()
    };
    let all: Vec<&ActiveRule> = custom.iter().chain(BUILTIN.iter()).collect();
    let mut found: Vec<Span> = Vec::new();
    let mut lower: Option<String> = None;
    let mut split: Vec<Span> = Vec::new();
    for r in all {
        if !o.covers(&r.cat) {
            continue;
        }
        if !r.markers.is_empty() && !r.markers.iter().any(|m| s.contains(m.as_str())) {
            continue;
        }
        if let Some(may) = r.may {
            if !may(s) {
                continue;
            }
        }
        let lower_s: &str = if !r.fold.is_empty() {
            lower.get_or_insert_with(|| lower_ascii(s));
            lower.as_deref().unwrap()
        } else {
            ""
        };
        if !r.fold.is_empty() && !r.fold.iter().any(|m| lower_s.contains(m.as_str())) {
            continue;
        }
        for m in r.matches(s, lower_s) {
            let get = |i: usize| m.get(i).copied().flatten();
            if !r.groups.is_empty() {
                let mut took = false;
                for (g, kind) in r.groups.iter().enumerate() {
                    let a = get(2 * g + 2);
                    let b = get(2 * g + 3);
                    if let (Some(a), Some(b)) = (a, b) {
                        let ok = r.group_ok.get(g).copied();
                        if r.takes(s, a, b, ok) {
                            found.push(Span::new(a, b, kind, r.by()));
                            took = true;
                        }
                    }
                }
                if took {
                    // Go's split span: the first group's start to the match's end
                    if let (Some(ms), Some(me)) = (get(2), get(1)) {
                        split.push(Span::new(ms, me, "", ""));
                    }
                }
                continue;
            }
            let (mut a, mut b) = (get(0).unwrap_or(0), get(1).unwrap_or(0));
            let mut g = 1;
            while 2 * g + 1 < m.len() {
                if let Some(x) = get(2 * g) {
                    a = x;
                    b = get(2 * g + 1).unwrap_or(x);
                    break;
                }
                if !r.any_group {
                    break;
                }
                g += 1;
            }
            let mut ok = r.ok;
            if let Some(fix) = r.fix {
                let (na, nb, good) = fix(s, a, b);
                if !good {
                    continue;
                }
                a = na;
                b = nb;
                ok = None;
            }
            if r.takes(s, a, b, ok) {
                found.push(Span::new(a, b, &r.kind, r.by()));
            }
        }
    }
    for sp in &split {
        found.retain(|f| !(f.kind == "EMAIL" && f.start == sp.start && f.end <= sp.end));
    }
    found
}

/// customRules turns the user's Rule list into rules, the invalid ones left out.
fn custom_rules(input: &[CustomRule]) -> Vec<ActiveRule> {
    let mut out = Vec::new();
    for r in input {
        if r.prefix.trim().is_empty() && r.regex.trim().is_empty() || r.regex.len() > 300 {
            continue;
        }
        let pattern = if !r.prefix.trim().is_empty() {
            let mut p = regex::escape(&r.prefix);
            p.push_str("[A-Za-z0-9_\\-]{8,}");
            p
        } else {
            r.regex.clone()
        };
        let re = match crate::re_utils::go_regex(&pattern) {
            Ok(re) => re,
            Err(_) => continue,
        };
        if re.is_match("") {
            continue;
        }
        let mut c = ActiveRule {
            kind: crate::port::rule_kind_str(&r.kind),
            re,
            markers: Vec::new(),
            fold: Vec::new(),
            bound: String::new(),
            ok: Some(custom_ok),
            at: None,
            fix: None,
            back: 0,
            ahead: 0,
            cat: String::new(),
            field: false,
            yours: true,
            any_group: false,
            groups: Vec::new(),
            group_ok: Vec::new(),
            may: None,
        };
        if !r.prefix.is_empty() {
            c.markers.push(r.prefix.clone());
        }
        out.push(c);
    }
    out
}

fn custom_ok(v: &str) -> bool {
    v.len() >= MIN_CUSTOM_LEN
}

// ---- apply ----------------------------------------------------------------------

/// apply swaps each of found in s for what put makes of its value, the first
/// and longest where they overlap, nothing inside a placeholder.
fn apply(
    s: &str,
    mut found: Vec<Span>,
    put: &dyn Fn(&str, &str) -> String,
    o: &Options,
) -> (String, i64, Vec<Hit>) {
    if found.is_empty() {
        return (s.to_string(), 0, Vec::new());
    }
    found = outside_shapes(s, found);
    if s.contains("{{") {
        static RE: std::sync::LazyLock<Regex> = std::sync::LazyLock::new(|| {
            Regex::new(r"\{\{[A-Z][A-Z0-9_]*_[a-z2-7]{8}\}\}").unwrap()
        });
        let places: Vec<(usize, usize)> = RE.find_iter(s).map(|m| (m.start(), m.end())).collect();
        found.retain(|f| !places.iter().any(|p| f.start < p.1 && f.end > p.0));
        if found.is_empty() {
            return (s.to_string(), 0, Vec::new());
        }
    }
    found.sort_by(|a, b| {
        if a.start != b.start {
            a.start.cmp(&b.start)
        } else {
            b.end.cmp(&a.end)
        }
    });
    let mut b: Vec<u8> = Vec::with_capacity(s.len());
    let mut last = 0usize;
    let mut next = 0usize;
    let mut n: i64 = 0;
    let mut kept = 0usize;
    let remember = o.sent && !o.route.is_empty();
    let mut text: u64 = 0;
    let mut next_by: &'static str = "";
    let mut hits: Vec<Hit> = Vec::new();
    for mut f in found {
        if f.start < next {
            match past_users(s, &f, next, next_by) {
                Some(a) => f.start = a,
                None => continue,
            }
        }
        if f.start < kept && f.by != BY_WORD {
            continue;
        }
        let v_cow = bslice(s, f.start, f.end);
        let v: &str = &v_cow;
        let mut kind = f.kind.clone();
        if f.by == BY_YOURS {
            kind = String::new();
        }
        if f.by != BY_WORD
            && o.allows(&kind, v)
            && (!remember || !masked_before(text_of(s, o, &mut text), v))
        {
            kept = kept.max(f.end);
            continue;
        }
        next = f.end;
        next_by = f.by;
        let act = match o.actions.get(&f.kind) {
            Some(a) if a == "warn" || a == "block" => a.clone(),
            _ => String::new(),
        };
        let (head, len) = hint_parts(&f.kind, v);
        let mut hit = Hit {
            kind: f.kind.clone(),
            by: f.by.to_string(),
            placeholder: String::new(),
            action: act.clone(),
            head,
            len,
        };
        if act == "warn" {
            hit.placeholder = tag(&f.kind, v);
            hits.push(hit);
            continue;
        }
        b.extend_from_slice(&s.as_bytes()[last..f.start]);
        hit.placeholder = put(&f.kind, v);
        if f.bare {
            b.push(b'"');
            b.extend_from_slice(hit.placeholder.as_bytes());
            b.push(b'"');
        } else {
            b.extend_from_slice(hit.placeholder.as_bytes());
        }
        if remember {
            keep_masked(text_of(s, o, &mut text), v);
        }
        hits.push(hit);
        last = f.end;
        n += 1;
    }
    b.extend_from_slice(&s.as_bytes()[last..]);
    (String::from_utf8_lossy(&b).into_owned(), n, hits)
}

fn text_of(s: &str, o: &Options, text: &mut u64) -> u64 {
    if *text == 0 {
        *text = kept_text(&o.route, s) | 1;
    }
    *text
}

/// Go's `Hint` (port.rs has the same): the head kept of a value and its length.
fn hint_parts(kind: &str, v: &str) -> (String, i64) {
    crate::port::hint_pair(kind, v)
}

/// pastUsers is where the part of f, a value that starts before next, the end
/// of the value masked before it (found by winner), starts past that value.
fn past_users(s: &str, f: &Span, next: usize, winner: &str) -> Option<usize> {
    let users = |by: &str| by == BY_YOURS || by == BY_WORD;
    if f.end <= next || (!users(f.by) && !users(winner) && f.by != BY_KNOWN) {
        return None;
    }
    let mut a = next;
    while a < f.end && s.as_bytes()[a] < 0x80 && !word_byte(s.as_bytes()[a]) {
        a += 1;
    }
    if f.end - a >= MIN_CUSTOM_LEN {
        Some(a)
    } else {
        None
    }
}

fn word_byte(c: u8) -> bool {
    c.is_ascii_alphanumeric() || c == b'_'
}

// ---- the escaped-JSON helpers ---------------------------------------------------

/// unescapedView is s, JSON text, read as the vendor reads it once unescaped.
fn unescaped_view(s: &str) -> String {
    if !s.as_bytes().contains(&b'\\') {
        return s.to_string();
    }
    let mut b = s.as_bytes().to_vec();
    let mut i = 0;
    while i + 1 < b.len() {
        if b[i] != b'\\' {
            i += 1;
            continue;
        }
        i += 1;
        match b[i] {
            b'n' | b'b' | b'f' => b[i] = b'\n',
            b'r' => b[i] = b'\r',
            b't' => b[i] = b'\t',
            b'u' => {
                let mut j = i;
                while j < i + 5 && j < b.len() {
                    b[j] = b'\n';
                    j += 1;
                }
                i += 4;
            }
            _ => {}
        }
        i += 1;
    }
    String::from_utf8_lossy(&b).into_owned()
}

/// unescapedPut is put given each value unescaped.
fn unescaped_put(put: &dyn Fn(&str, &str) -> String) -> Box<dyn Fn(&str, &str) -> String + '_> {
    Box::new(move |kind: &str, v: &str| {
        if v.as_bytes().contains(&b'\\') {
            let quoted = format!("\"{v}\"");
            if let Ok(u) = serde_json::from_str::<String>(&quoted) {
                return put(kind, &u);
            }
        }
        put(kind, v)
    })
}

/// outsideEscapes is found with no value starting or ending inside a JSON escape.
fn outside_escapes(s: &str, found: Vec<Span>) -> Vec<Span> {
    if found.is_empty() || !s.as_bytes().contains(&b'\\') {
        return found;
    }
    let bytes = s.as_bytes();
    let mut esc = vec![(0usize, 0usize); s.len() + 1];
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] != b'\\' {
            i += 1;
            continue;
        }
        let mut n = 2;
        if i + 1 < bytes.len() && bytes[i + 1] == b'u' {
            n = 6;
        }
        let end = (i + n).min(bytes.len());
        for j in i + 1..end {
            esc[j] = (i + 1, end + 1);
        }
        i = end;
    }
    let mut out = Vec::new();
    for mut f in found {
        if esc[f.start].1 > 0 {
            f.start = esc[f.start].1 - 1;
        }
        if esc[f.end].0 > 0 {
            f.end = esc[f.end].0 - 1;
        }
        if f.start < f.end {
            out.push(f);
        }
    }
    out
}

/// inStrings is found with each value inside the one JSON string it starts in.
fn in_strings(s: &str, found: Vec<Span>) -> Vec<Span> {
    if found.is_empty() || !json_valid(s) {
        return found;
    }
    let bytes = s.as_bytes();
    let mut inside = vec![0i32; s.len()];
    let mut n = 0i32;
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] != b'"' {
            i += 1;
            continue;
        }
        n += 1;
        let mut j = i + 1;
        while j < bytes.len() && bytes[j] != b'"' {
            inside[j] = n;
            if bytes[j] == b'\\' && j + 1 < bytes.len() {
                j += 1;
                inside[j] = n;
            }
            j += 1;
        }
        i = j + 1;
    }
    let mut out = Vec::new();
    for mut f in found {
        // Go's sweep keeps an empty span strictly inside a string
        // (strA < start == end < strB); one at the string's first byte
        // or its closing quote is dropped, as the bare check below does.
        if f.start == f.end {
            let p = f.start;
            if p > 0 && p < s.len() && inside[p - 1] != 0 && inside[p - 1] == inside[p] {
                out.push(f);
            } else if bare_value(s, f.start, f.end) {
                f.bare = true;
                out.push(f);
            }
            continue;
        }
        let mut a = f.start;
        while a < f.end && inside[a] == 0 {
            a += 1;
        }
        if a == f.end {
            if bare_value(s, f.start, f.end) {
                f.bare = true;
                out.push(f);
            }
            continue;
        }
        let mut b = a;
        while b < f.end && inside[b] == inside[a] {
            b += 1;
        }
        f.start = a;
        f.end = b;
        out.push(f);
    }
    out
}

fn json_valid(s: &str) -> bool {
    serde_json::from_str::<serde_json::Value>(s).is_ok()
}

fn bare_value(s: &str, a: usize, b: usize) -> bool {
    let seg = match s.get(a..b) {
        Some(x) => x,
        None => return false,
    };
    if a >= b || seg.contains([' ', '\t', '\r', '\n', '{', '}', '[', ']', '"', ',', ':']) {
        return false;
    }
    let bytes = s.as_bytes();
    let mut i = a as isize - 1;
    while i >= 0 && is_space_byte(bytes[i as usize]) {
        i -= 1;
    }
    let mut k = b;
    while k < bytes.len() && is_space_byte(bytes[k]) {
        k += 1;
    }
    i >= 0
        && matches!(bytes[i as usize], b':' | b'[' | b',')
        && (k == bytes.len() || matches!(bytes[k], b',' | b'}' | b']'))
}

fn is_space_byte(c: u8) -> bool {
    matches!(c, b' ' | b'\t' | b'\r' | b'\n')
}

/// noNumbers is found without what is a piece of a decimal or a bare JSON number.
fn no_numbers(s: &str, found: Vec<Span>) -> Vec<Span> {
    found
        .into_iter()
        .filter(|f| {
            let personal = kind_cats_lookup(&f.kind);
            !(personal
                && f.by != BY_WORD
                && f.by != BY_YOURS
                && (in_decimal(s, f.start, f.end) || json_number(s, f.start, f.end)))
        })
        .collect()
}

fn json_number(s: &str, a: usize, b: usize) -> bool {
    let bytes = s.as_bytes();
    if a >= b || !bytes[a..b].iter().all(|c| c.is_ascii_digit()) {
        return false;
    }
    let space = |c: u8| matches!(c, b' ' | b'\t' | b'\n' | b'\r');
    let mut k = b;
    while k < bytes.len() && space(bytes[k]) {
        k += 1;
    }
    if k < bytes.len() && !matches!(bytes[k], b',' | b'}' | b']') {
        return false;
    }
    let mut i = a as isize - 1;
    while i >= 0 && space(bytes[i as usize]) {
        i -= 1;
    }
    if i < 0 {
        return false;
    }
    match bytes[i as usize] {
        b':' => {
            i -= 1;
            while i >= 0 && space(bytes[i as usize]) {
                i -= 1;
            }
            i >= 0 && bytes[i as usize] == b'"'
        }
        b'[' | b',' => {
            while i >= 0 {
                if bytes[i as usize] == b'[' {
                    return true;
                }
                let c = bytes[i as usize];
                if !(c.is_ascii_digit() || matches!(c, b',' | b'.' | b'-' | b'+' | b'e' | b'E'))
                    && !space(c)
                {
                    return false;
                }
                i -= 1;
            }
            false
        }
        _ => false,
    }
}

fn in_decimal(s: &str, a: usize, b: usize) -> bool {
    let bytes = s.as_bytes();
    let is_digit =
        |i: isize| i >= 0 && (i as usize) < bytes.len() && bytes[i as usize].is_ascii_digit();
    (is_digit(a as isize) && a >= 2 && bytes[a - 1] == b'.' && is_digit(a as isize - 2))
        || (is_digit(b as isize - 1)
            && b + 1 < bytes.len()
            && bytes[b] == b'.'
            && is_digit(b as isize + 1))
}

// ---- P2.3 shims -----------------------------------------------------------------
//
// `MaskJSON`/`RestoreJSON`/`Scrub` (jsonwalk.rs, scrub.rs) need three things the
// engine keeps private: `mask` with a caller's own `put` (Go's
// `mask(s, o, put, escaped)`), `o.put()` as a value, and `apply` for the signed
// text's remask. These thin wrappers expose exactly those, changing no behavior.

/// Go's `mask(s, o, put, escaped)` with the caller's `put`.
pub fn mask_put(
    s: &str,
    o: &Options,
    escaped: bool,
    put: &dyn Fn(&str, &str) -> String,
) -> (String, i64, Vec<Hit>) {
    mask_with(s, o, put, escaped)
}

/// Go's `o.put()`, made as a value so a caller can wrap it.
pub fn put_of(o: &Options) -> Box<dyn Fn(&str, &str) -> String> {
    o.put()
}

/// Go's `apply(s, found, put, o)` for MaskJSON's signed-text remask.
pub fn apply_put(
    s: &str,
    found: Vec<Span>,
    put: &dyn Fn(&str, &str) -> String,
    o: &Options,
) -> (String, i64, Vec<Hit>) {
    apply(s, found, put, o)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn opts() -> Options {
        Options {
            secrets: true,
            personal: true,
            ..Default::default()
        }
    }

    #[test]
    fn masks_an_email() {
        let (out, n, hits) = mask("write to jo@quill.dev now", &opts());
        assert!(out.contains("{{EMAIL_"), "got {out}");
        assert_eq!(n, 1);
        assert_eq!(hits.len(), 1);
        assert_eq!(hits[0].kind, "EMAIL");
    }

    #[test]
    fn words_are_masked() {
        let mut o = opts();
        o.words = vec!["Nightjar".to_string()];
        let (out, n, _) = mask("the Nightjar flies", &o);
        assert!(out.contains("{{TERM_"), "got {out}");
        assert_eq!(n, 1);
    }

    #[test]
    fn in_strings_empty_span() {
        // {"a":"xyz"}: the string's interior is bytes 6..9.
        let s = "{\"a\":\"xyz\"}";
        let kept = in_strings(s, vec![Span::new(7, 7, "TERM", BY_RULE)]);
        assert_eq!(kept.len(), 1, "strictly inside: kept");
        for p in [6, 9] {
            let kept = in_strings(s, vec![Span::new(p, p, "TERM", BY_RULE)]);
            assert!(kept.is_empty(), "at {p}: dropped");
        }
    }

    #[test]
    fn placeholder_restores() {
        let (out, _, _) = mask("key AKIAIOSFODNN7EXAMPLE end", &opts());
        assert!(out.contains("{{"), "got {out}");
        let p = &out[out.find("{{").unwrap()..out.find("}}").unwrap() + 2];
        assert!(
            crate::values::values_read(p).is_some(),
            "placeholder {p} not kept"
        );
    }
}
