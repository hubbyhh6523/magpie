//! Port of `internal/redact/known.go`.
//!
//! A value masked once is masked again wherever it occurs in a request. Rules
//! find a value by its surroundings; matching it as known also recognizes it
//! when a later request repeats the original value without those surroundings.
//!
//! UNCERTAIN: Go guards `values`, `shapes`, `known`, and `scores` with one
//! RWMutex. This file has a private RwLock and takes a `values_entries` snapshot
//! before locking it, so values.rs must ultimately merge the locks or provide a
//! callback/snapshot boundary that prevents a concurrent reindex/add from being
//! lost. In particular, values.rs must not call `reindex_known` while holding a
//! non-reentrant lock that `values_entries` also needs.
//!
//! UNCERTAIN: shape.go's `shapes` map has no shared Rust interface yet. Until
//! values.rs supplies that mapping, `kind_of` handles ordinary placeholders and
//! cannot recover the kind of a made-up key/name/address whose text is not a
//! placeholder.

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{LazyLock, Mutex, RwLock};

use crate::engine::{BY_KNOWN, Options, Span};
use crate::model_merge::{
    assigned_secret, code_name, credential_at, model_cat, model_kind, package_at, words_only,
};
use crate::predicates::hmac_sha256;
use crate::rules_data::{ALNUM, DIGITS, rules};
use crate::values::{key, sent_changed, sent_load, values_entries};

/// The shortest value matched as known. Shorter values would occur throughout
/// ordinary text; eight is also the assignment rule's password-value minimum.
const MIN_KNOWN: usize = 8;
const KNOWN_BIT_WORDS: usize = 1 << 14;
/// Kept in step with redact.go's maxValues for the score map.
const MAX_VALUES: usize = 200_000;
/// A value's score where no model found it.
const RULE_FOUND: f64 = 2.0;
const BY_MODEL: &str = "model";

struct KnownValue {
    v: String,
    p: String,
    kind: String,
}

struct KnownState {
    /// Values matched as known, keyed by their first MIN_KNOWN bytes. An array
    /// key preserves Go's arbitrary byte-string behavior even at a UTF-8 boundary.
    known: HashMap<[u8; MIN_KNOWN], Vec<KnownValue>>,
    /// A bit for the first four bytes of each known value, letting most input
    /// positions skip the map lookup.
    known_bits: Box<[u64; KNOWN_BIT_WORDS]>,
    /// Values found, with the model's best score for each (RULE_FOUND where
    /// anything else found it).
    scores: HashMap<String, f64>,
}

impl Default for KnownState {
    fn default() -> Self {
        Self {
            known: HashMap::new(),
            known_bits: Box::new([0; KNOWN_BIT_WORDS]),
            scores: HashMap::new(),
        }
    }
}

static KNOWN: LazyLock<RwLock<KnownState>> = LazyLock::new(|| RwLock::new(KnownState::default()));
/// Changes whenever the known index does. Scrub memories are valid only at the
/// generation at which they were made.
static KNOWN_GEN: AtomicU64 = AtomicU64::new(0);

fn gram(s: &[u8], i: usize) -> u32 {
    let g = u32::from(s[i])
        | u32::from(s[i + 1]) << 8
        | u32::from(s[i + 2]) << 16
        | u32::from(s[i + 3]) << 24;
    g.wrapping_mul(2_654_435_761) >> 12 // 20 bits
}

fn known_head(v: &str) -> [u8; MIN_KNOWN] {
    v.as_bytes()[..MIN_KNOWN]
        .try_into()
        .expect("known_head caller checked MIN_KNOWN")
}

/// `kind_of` is the kind in a placeholder: SECRET of {{SECRET_abcdefgh}}, or a
/// made-up key's kind (shape.go).
fn kind_of(p: &str) -> String {
    if let Some(k) = crate::values::shapes_read(p) {
        return k;
    }
    if let Some(i) = p.rfind('_') {
        if i > 2 {
            return p[2..i].to_string();
        }
    }
    String::new()
}

/// Add the value of placeholder `p`. The user's own words are left to
/// Options.Words, which already matches them anywhere and permits two letters.
pub fn add_known(p: &str, v: &str) {
    let mut state = KNOWN.write().unwrap_or_else(|e| e.into_inner());
    add_known_locked(&mut state, p, v);
}

/// `add_known_locked` is `add_known` with the private known-state write lock held.
fn add_known_locked(state: &mut KnownState, p: &str, v: &str) {
    let kind = kind_of(p);
    if kind == "TERM" || v.len() < MIN_KNOWN || v.len() > crate::values::MAX_VALUE_BYTES {
        return;
    }
    let head = known_head(v);
    if let Some(entries) = state.known.get_mut(&head) {
        for i in 0..entries.len() {
            if entries[i].v == v {
                // One value under two kinds: the same one wins whichever came
                // first, so it is the same after reindex_known.
                if p < entries[i].p.as_str() {
                    entries[i] = KnownValue {
                        v: v.to_string(),
                        p: p.to_string(),
                        kind,
                    };
                    KNOWN_GEN.fetch_add(1, Ordering::SeqCst);
                }
                return;
            }
        }
    }
    state.known.entry(head).or_default().push(KnownValue {
        v: v.to_string(),
        p: p.to_string(),
        kind,
    });
    let g = gram(v.as_bytes(), 0) as usize;
    state.known_bits[g / 64] |= 1u64 << (g % 64);
    KNOWN_GEN.fetch_add(1, Ordering::SeqCst);
}

/// Make the known index again from values after some were let go.
pub fn reindex_known() {
    // Take the snapshot outside KNOWN's lock. UNCERTAIN: values.rs must make this
    // snapshot plus replacement atomic with its own eviction, or merge the locks.
    let values = values_entries();
    let mut state = KNOWN.write().unwrap_or_else(|e| e.into_inner());
    state.known = HashMap::new();
    state.known_bits = Box::new([0; KNOWN_BIT_WORDS]);
    KNOWN_GEN.fetch_add(1, Ordering::SeqCst);
    for (p, v) in values {
        add_known_locked(&mut state, &p, &v);
    }
}

pub fn known_gen() -> u64 {
    KNOWN_GEN.load(Ordering::SeqCst)
}

/// modelKinds' fixed label set, kept explicit rather than iterated from a map.
const MODEL_LABELS: &[&str] = &[
    "private_person",
    "private_address",
    "private_phone",
    "private_email",
    "account_number",
    "secret",
];

/// Categories under which each kind of personal data is found (Options.covers).
/// A kind absent from this map is a secret's kind, including user-rule kinds.
static KIND_CATS: LazyLock<HashMap<&'static str, Vec<&'static str>>> = LazyLock::new(|| {
    // BTree sets both deduplicate and sort every category list. Sorting the model
    // labels is intentional: Go's map iteration can change only the order of
    // appends to independent map keys, not the resulting kind-to-categories map.
    let mut sets = BTreeMap::<&'static str, BTreeSet<&'static str>>::new();
    for r in rules() {
        let kinds: &[&'static str] = if r.groups.is_empty() {
            std::slice::from_ref(&r.kind)
        } else {
            r.groups
        };
        for &k in kinds {
            if !r.cat.is_empty() {
                sets.entry(k).or_default().insert(r.cat);
            }
        }
    }
    // And the model's: a name it found is personal data, not a secret.
    let mut labels = MODEL_LABELS.to_vec();
    labels.sort_unstable();
    labels.dedup();
    for label in labels {
        let k = model_kind(label);
        if !k.is_empty() {
            let c = model_cat(k);
            if !c.is_empty() {
                sets.entry(k).or_default().insert(c);
            }
        }
    }
    sets.into_iter()
        .map(|(kind, cats)| (kind, cats.into_iter().collect()))
        .collect()
});

/// Whether `o` masks a known value of `kind`: a personal one when any of its
/// categories is on, any other when `o` masks secrets.
fn covers_kind(o: &Options, kind: &str) -> bool {
    let Some(cats) = KIND_CATS.get(kind) else {
        return o.secrets;
    };
    for c in cats {
        if o.covers(c) {
            return true;
        }
    }
    false
}

/// Keep what score each value in `found` had in `s`. A model-only value remains
/// known at that score; anything another finder found gets RULE_FOUND.
pub fn note_scores(s: &str, found: &[Span]) {
    if found.is_empty() {
        return;
    }
    let mut state = KNOWN.write().unwrap_or_else(|e| e.into_inner());
    if state.scores.len() >= MAX_VALUES {
        // Once forgotten, a value is known whatever the slider says, as all
        // values were before scores were tracked.
        state.scores = HashMap::new();
    }
    for f in found {
        if f.by == BY_KNOWN
            || f.end.saturating_sub(f.start) < MIN_KNOWN
            || f.end.saturating_sub(f.start) > crate::values::MAX_VALUE_BYTES
        {
            continue;
        }
        let v = &s[f.start..f.end];
        let mut sc = RULE_FOUND;
        if f.by == BY_MODEL && f.score > 0.0 {
            sc = f.score;
        }
        if state.scores.get(v).is_none_or(|&old| sc > old) {
            state.scores.insert(v.to_string(), sc);
        }
    }
}

/// Where `s` has a known value that `o` masks. Where two values start at the
/// same place, choose the longer. One starting inside another and running past
/// it is returned too, so apply can mask its tail (pastUsers).
pub fn known_spans(s: &str, o: &Options) -> Vec<Span> {
    if (!o.secrets && !o.personal) || s.len() < MIN_KNOWN {
        return Vec::new();
    }
    let state = KNOWN.read().unwrap_or_else(|e| e.into_inner());
    if state.known.is_empty() {
        return Vec::new();
    }
    let bytes = s.as_bytes();
    let mut out = Vec::new();
    let mut end = 0usize; // where the values found so far end
    let mut i = 0usize;
    while i + MIN_KNOWN <= bytes.len() {
        let g = gram(bytes, i) as usize;
        if state.known_bits[g / 64] & (1u64 << (g % 64)) == 0 {
            i += 1;
            continue;
        }
        let head: [u8; MIN_KNOWN] = bytes[i..i + MIN_KNOWN]
            .try_into()
            .expect("known_spans checked MIN_KNOWN");
        let mut best: Option<&KnownValue> = None;
        if let Some(entries) = state.known.get(&head) {
            for k in entries {
                if !covers_kind(o, &k.kind) {
                    continue;
                }
                let (sc, scored) = state
                    .scores
                    .get(&k.v)
                    .map_or((0.0, false), |&sc| (sc, true));
                if scored && sc < o.min_score {
                    continue; // the model's alone, under the slider
                }
                if scored
                    && sc < RULE_FOUND
                    && k.kind == "SECRET"
                    && words_only(&k.v)
                    && !assigned_secret(s, i)
                {
                    // Words the model alone took for a secret, as modelFits now
                    // lets go, including what an older magpie remembered.
                    continue;
                }
                if scored
                    && sc < RULE_FOUND
                    && k.kind == "SECRET"
                    && code_name(&k.v)
                    && !credential_at(s, i)
                {
                    // A code name the model alone took for a secret is likewise
                    // no longer masked wherever it appears.
                    continue;
                }
                if best.is_some_and(|b| k.v.len() <= b.v.len())
                    || !bytes[i..].starts_with(k.v.as_bytes())
                    || !stands_alone(&k.kind, s, i, i + k.v.len())
                {
                    continue;
                }
                if package_at(s, i, i + k.v.len()) {
                    // A module an import loads or a manifest's dependency is no
                    // secret, whatever masked its name before.
                    continue;
                }
                best = Some(k);
            }
        }
        if let Some(best) = best {
            if i + best.v.len() > end {
                out.push(Span {
                    start: i,
                    end: i + best.v.len(),
                    kind: best.kind.clone(),
                    by: BY_KNOWN,
                    score: 0.0,
                    bare: false,
                });
                end = i + best.v.len();
            }
        }
        // Deliberately advance one byte, not to the end of a match: a later
        // known value may begin inside this one and run beyond it.
        i += 1;
    }
    out
}

fn byte_in(c: u8, set: &str) -> bool {
    c != 0 && set.as_bytes().contains(&c)
}

/// Whether s[a:b] is the known value itself, not a piece of a longer one.
fn stands_alone(kind: &str, s: &str, a: usize, b: usize) -> bool {
    let bytes = s.as_bytes();
    let before = if a > 0 { bytes[a - 1] } else { 0 };
    let after = if b < bytes.len() { bytes[b] } else { 0 };
    match kind {
        "PHONE" | "BANK_CARD" | "ID_CARD" | "IBAN" | "SSN" | "PASSPORT" | "SERIAL" => {
            !byte_in(before, ALNUM) && !byte_in(after, ALNUM)
        }
        "IP" | "MAC" => {
            // Not a piece of a longer address or a version: 1.2.3.45, 1.2.3.4.5.
            if byte_in(before, ALNUM)
                || byte_in(before, ".:")
                || byte_in(after, ALNUM)
                || byte_in(after, ":")
            {
                return false;
            }
            after != b'.' || b + 1 >= bytes.len() || !byte_in(bytes[b + 1], DIGITS)
        }
        "USERNAME" => name_alone(s, a, b),
        "EMAIL" => {
            if byte_in(before, ALNUM)
                || byte_in(before, "._%+-")
                || byte_in(after, ALNUM)
                || byte_in(after, "_%+")
            {
                return false;
            }
            // a.b@c.com.cn is another address; a.b@c.com. ends a sentence.
            !byte_in(after, ".-") || b + 1 >= bytes.len() || !byte_in(bytes[b + 1], ALNUM)
        }
        _ => {
            !(byte_in(before, ALNUM) && byte_in(bytes[a], ALNUM))
                && !(byte_in(after, ALNUM) && byte_in(bytes[b - 1], ALNUM))
        }
    }
}

fn word_byte(c: u8) -> bool {
    c == b'_' || c.is_ascii_alphanumeric()
}

/// The ASCII RE2 equivalent of more.go's `paramRest` prefix regexp:
/// `^(?:[,):]|[*\[\]]*[A-Za-z_][\w.*\[\]]*[ \t]*[,)])`.
fn param_rest(bytes: &[u8]) -> bool {
    if bytes.first().is_some_and(|c| b",):".contains(c)) {
        return true;
    }
    let mut i = 0usize;
    while i < bytes.len() && matches!(bytes[i], b'*' | b'[' | b']') {
        i += 1;
    }
    if i >= bytes.len() || !(bytes[i].is_ascii_alphabetic() || bytes[i] == b'_') {
        return false;
    }
    i += 1;
    while i < bytes.len()
        && (bytes[i].is_ascii_alphanumeric()
            || matches!(bytes[i], b'_' | b'.' | b'*' | b'[' | b']'))
    {
        i += 1;
    }
    while i < bytes.len() && matches!(bytes[i], b' ' | b'\t') {
        i += 1;
    }
    i < bytes.len() && matches!(bytes[i], b',' | b')')
}

const DECL_WORDS: &[&str] = &[
    "const",
    "let",
    "var",
    "val",
    "def",
    "func",
    "fn",
    "function",
    "class",
    "struct",
    "interface",
    "enum",
    "return",
    "import",
    "typeof",
];

fn trim_left_ascii(mut at: usize, bytes: &[u8]) -> usize {
    while at < bytes.len() && matches!(bytes[at], b' ' | b'\t') {
        at += 1;
    }
    at
}

fn trim_right_ascii(mut end: usize, bytes: &[u8]) -> usize {
    while end > 0 && matches!(bytes[end - 1], b' ' | b'\t') {
        end -= 1;
    }
    end
}

/// Private port of more.go's nameAlone (predicates.rs has no such function).
/// It distinguishes a user name standing alone in text from the same word used
/// as an identifier, declaration, assignment, call, JSON key, or parameter.
fn name_alone(s: &str, a: usize, b: usize) -> bool {
    let bytes = s.as_bytes();
    let ident_byte = |c: u8| word_byte(c) || c == b'$';
    if (a > 0 && ident_byte(bytes[a - 1])) || (b < bytes.len() && ident_byte(bytes[b])) {
        return false;
    }
    if (a > 1 && matches!(bytes[a - 1], b'.' | b'-') && ident_byte(bytes[a - 2]))
        || (b + 1 < bytes.len() && matches!(bytes[b], b'.' | b'-') && ident_byte(bytes[b + 1]))
    {
        return false;
    }
    let quoted = a > 0
        && b < bytes.len()
        && matches!(bytes[a - 1], b'"' | b'\'')
        && bytes[b] == bytes[a - 1];
    if quoted {
        // A key: "developer": …, with only spaces between quote and colon.
        let rest = trim_left_ascii(b + 1, bytes);
        return rest >= bytes.len() || bytes[rest] != b':';
    }
    if a > 0 && matches!(bytes[a - 1], b'"' | b'\'' | b'`') {
        return true; // a string's first word
    }
    let rest_at = trim_left_ascii(b, bytes);
    let rest = &bytes[rest_at..];
    if !rest.is_empty() && (matches!(rest[0], b'(' | b'[' | b'=') || rest.starts_with(b":=")) {
        return false;
    }
    let head_end = trim_right_ascii(a, bytes);
    let head = &bytes[..head_end];
    if head_end < a {
        // A space before it: a keyword that declares it.
        for kw in DECL_WORDS {
            let kw = kw.as_bytes();
            if head.ends_with(kw)
                && (head.len() == kw.len() || !ident_byte(head[head.len() - kw.len() - 1]))
            {
                return false;
            }
        }
    }
    if head.ends_with(b" =") || head.ends_with(b"\t=") || head.ends_with(b":=") {
        // What an assignment gives: x = developer. --author=developer and
        // USER=developer remain a command's and an environment's written name.
        return false;
    }
    if !head.is_empty() && matches!(head[head.len() - 1], b'(' | b',') && param_rest(rest) {
        // But uid=501(developer) gid=20(staff): id's output names the user.
        return head[head.len() - 1] == b'('
            && head.len() > 1
            && head[head.len() - 2].is_ascii_digit();
    }
    true
}

/// A text sent before goes again as it went: the model's finds and known values
/// remembered for its route are the ones masked there from then on. A value that
/// became known since is masked in new text only.
pub const SENT_ENTRIES: usize = 1 << 17; // model finds and known values are two entries
pub const SENT_MODEL: u8 = 1;
pub const SENT_KNOWN: u8 = 2;

#[derive(Default)]
struct SentMemo {
    cur: Option<HashMap<[u8; 16], Vec<Span>>>,
    old: Option<HashMap<[u8; 16], Vec<Span>>>,
}

static SENT_MEMO: LazyLock<Mutex<SentMemo>> = LazyLock::new(|| Mutex::new(SentMemo::default()));

fn go_bool(v: bool) -> &'static str {
    if v { "true" } else { "false" }
}

/// Go strconv.Quote's common double-quoted string semantics.
///
/// UNCERTAIN: this preserves all printable non-ASCII text and uses Rust's
/// `char::is_control`; Go's unicode.IsPrint tables additionally escape some
/// non-control, non-printing runes (for example certain separators/format runes).
/// Invalid UTF-8 cannot occur in a Rust &str, so Go's `\xNN` handling for invalid
/// input bytes has no representation here. ASCII controls, quotes, backslashes,
/// and the named escapes match strconv.Quote.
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
                out.push_str(&format!("\\x{:02x}", c as u32));
            }
            c if c.is_control() => {
                let u = c as u32;
                if u < 0x10000 {
                    out.push_str(&format!("\\u{u:04x}"));
                } else {
                    out.push_str(&format!("\\U{u:08x}"));
                }
            }
            c => out.push(c),
        }
    }
    out.push('"');
    out
}

/// Go fmt's `%g` for float64 (shortest round-trip digits, exponent below -4 or
/// at least 6, a signed exponent of at least two digits).
///
/// UNCERTAIN: this takes its shortest significand from Rust's LowerExp formatter;
/// it assumes those round-trip tie choices are identical to Go's Ryu formatter.
fn go_float_g(v: f64) -> String {
    if v.is_nan() {
        return "NaN".to_string();
    }
    if v == f64::INFINITY {
        return "+Inf".to_string();
    }
    if v == f64::NEG_INFINITY {
        return "-Inf".to_string();
    }
    if v == 0.0 {
        return if v.is_sign_negative() { "-0" } else { "0" }.to_string();
    }
    let negative = v.is_sign_negative();
    let scientific = format!("{:e}", v.abs());
    let (mantissa, exponent) = scientific
        .split_once('e')
        .expect("LowerExp always emits an exponent");
    let exponent: i32 = exponent.parse().expect("LowerExp exponent is an integer");
    let digits = mantissa.replace('.', "");
    let mut out = String::new();
    if negative {
        out.push('-');
    }
    if !(-4..6).contains(&exponent) {
        out.push(digits.as_bytes()[0] as char);
        if digits.len() > 1 {
            out.push('.');
            out.push_str(&digits[1..]);
        }
        out.push('e');
        if exponent < 0 {
            out.push('-');
        } else {
            out.push('+');
        }
        out.push_str(&format!("{:02}", exponent.unsigned_abs()));
        return out;
    }
    let decimal_point = exponent + 1;
    if decimal_point <= 0 {
        out.push_str("0.");
        out.push_str(&"0".repeat((-decimal_point) as usize));
        out.push_str(&digits);
    } else if decimal_point as usize >= digits.len() {
        out.push_str(&digits);
        out.push_str(&"0".repeat(decimal_point as usize - digits.len()));
    } else {
        let at = decimal_point as usize;
        out.push_str(&digits[..at]);
        out.push('.');
        out.push_str(&digits[at..]);
    }
    out
}

fn push_part(out: &mut Vec<u8>, part: &str) {
    out.extend_from_slice(part.as_bytes());
    out.push(0);
}

/// Go's `sentKey`: the first half of the text's keyed hash (128 bits keep
/// the texts remembered apart as well as 256 do).
fn sent_key(what: u8, s: &str, o: &Options) -> [u8; 16] {
    let mut input = Vec::new();
    // Exact fmt.Fprintf input: "%d\0%q\0%t\0%t\0".
    push_part(&mut input, &what.to_string());
    push_part(&mut input, &go_quote(&o.route));
    push_part(&mut input, go_bool(o.secrets));
    push_part(&mut input, go_bool(o.personal));
    if what == SENT_MODEL {
        // "%t\0%t\0%g\0%q\0".
        push_part(&mut input, go_bool(o.model_present));
        push_part(&mut input, go_bool(o.names_by_model));
        push_part(&mut input, &go_float_g(o.min_score));
        push_part(&mut input, &go_quote(&o.model_generation));
    }
    let mut kinds: Vec<String> = o
        .kinds
        .iter()
        .map(|(k, on)| format!("{k}={}", go_bool(*on)))
        .collect();
    kinds.sort_unstable();
    // "%s\0", followed by the original text without another separator.
    push_part(&mut input, &kinds.join(","));
    input.extend_from_slice(s.as_bytes());
    let h = hmac_sha256(&key(), &input);
    h[..16].try_into().expect("16-byte sent key")
}

/// The spans produced by `find` (model_spans or known_spans, according to
/// `what`) for text going to a vendor: the same spans first masked for this
/// route under the same options.
pub fn sent_spans<F>(what: u8, s: &str, o: &Options, find: F) -> Vec<Span>
where
    F: FnOnce() -> Vec<Span>,
{
    if (!o.secrets && !o.personal) || (what == SENT_KNOWN && s.len() < MIN_KNOWN) {
        if what == SENT_KNOWN {
            return Vec::new();
        }
        return find();
    }
    if what == SENT_MODEL && (!o.model_present || o.route.is_empty()) {
        // No model: nothing to remember. No route: use what the model finds now.
        return find();
    }
    let k = sent_key(what, s, o);
    let cached = {
        let mut memo = SENT_MEMO.lock().unwrap_or_else(|e| e.into_inner());
        // UNCERTAIN: sent_load/sent_changed are persistence hooks only at this
        // interface stage. values.rs still needs a callback through which loaded
        // entries populate SENT_MEMO.cur while this mutex is held.
        sent_load();
        if memo.cur.as_ref().and_then(|cur| cur.get(&k)).is_none() {
            if let Some(sp) = memo.old.as_ref().and_then(|old| old.get(&k)).cloned() {
                sent_add(&mut memo, k, sp); // still in use: keep it past next turnover
            }
        }
        memo.cur
            .as_ref()
            .and_then(|cur| cur.get(&k))
            .and_then(|sp| {
                // Span offsets are usize, so Go's x.start < 0 case is
                // unrepresentable. Validate every cached span, then clone it.
                sp.iter()
                    .all(|x| x.end <= s.len() && x.start <= x.end)
                    .then(|| sp.clone())
            })
    };
    if let Some(sp) = cached {
        return sp;
    }
    let sp = find();
    // Go's sentPlaces: a span the memo can't keep (a place past 4 GB, or
    // start past end) leaves the text unremembered.
    if sp
        .iter()
        .all(|x| x.start <= x.end && x.end <= u32::MAX as usize)
    {
        let mut memo = SENT_MEMO.lock().unwrap_or_else(|e| e.into_inner());
        sent_add(&mut memo, k, sp.clone());
        sent_changed(); // a text new to the file, written for the next start
    }
    sp
}

/// Add to the current generation with SENT_MEMO held. When the newer map is
/// full, it becomes the older one.
fn sent_add(memo: &mut SentMemo, k: [u8; 16], sp: Vec<Span>) {
    if memo.cur.is_none()
        || memo
            .cur
            .as_ref()
            .is_some_and(|cur| cur.len() >= SENT_ENTRIES)
    {
        memo.old = memo.cur.take();
        memo.cur = Some(HashMap::new());
    }
    memo.cur
        .as_mut()
        .expect("sent_add initialized cur")
        .insert(k, sp);
}

/// Forget the known index and the sent memo: Go's Forget, over Reset.
pub fn reset_all() {
    {
        let mut state = KNOWN.write().unwrap_or_else(|e| e.into_inner());
        *state = KnownState::default();
    }
    KNOWN_GEN.fetch_add(1, Ordering::SeqCst);
    reset_sent();
}

/// Forget texts sent (a test starts from nothing).
pub fn reset_sent() {
    let mut memo = SENT_MEMO.lock().unwrap_or_else(|e| e.into_inner());
    memo.cur = None;
    memo.old = None;
    crate::allowkept::reset_kept();
}

/// kindCats: the categories each kind of personal data is found under, as
/// Go builds it from the rules (cat set) and the model's labels.
pub fn kind_cats() -> &'static HashMap<&'static str, Vec<&'static str>> {
    static KC: LazyLock<HashMap<&'static str, Vec<&'static str>>> = LazyLock::new(|| {
        let mut m: HashMap<&'static str, Vec<&'static str>> = HashMap::new();
        for r in crate::rules_data::all_rules() {
            if r.cat.is_empty() {
                continue;
            }
            let kinds: Vec<&'static str> = if !r.groups.is_empty() {
                r.groups.to_vec()
            } else {
                vec![r.kind]
            };
            for k in kinds {
                let e = m.entry(k).or_default();
                if !e.contains(&r.cat) {
                    e.push(r.cat);
                }
            }
        }
        for (_label, kind) in crate::model_merge::MODEL_KINDS {
            let c = crate::model_merge::model_cat(kind);
            if !c.is_empty() {
                let e = m.entry(*kind).or_default();
                if !e.contains(&c) {
                    e.push(c);
                }
            }
        }
        m
    });
    &KC
}

// ---- sent memo across processes (Go's SetSentPath/FlushSent) -------------------

fn by_static(s: &str) -> &'static str {
    match s {
        "rule" => crate::engine::BY_RULE,
        "yours" => crate::engine::BY_YOURS,
        "word" => crate::engine::BY_WORD,
        "model" => crate::engine::BY_MODEL,
        _ => crate::engine::BY_KNOWN,
    }
}

fn dump_gen(m: &Option<HashMap<[u8; 16], Vec<Span>>>) -> serde_json::Value {
    let mut obj = serde_json::Map::new();
    if let Some(m) = m {
        for (k, sp) in m {
            let hex: String = k.iter().map(|b| format!("{b:02x}")).collect();
            let arr: Vec<serde_json::Value> = sp
                .iter()
                .map(|s| {
                    serde_json::json!({
                        "start": s.start, "end": s.end, "kind": s.kind,
                        "by": s.by, "score": s.score, "bare": s.bare,
                    })
                })
                .collect();
            obj.insert(hex, serde_json::Value::Array(arr));
        }
    }
    serde_json::Value::Object(obj)
}

fn parse_gen(node: &serde_json::Value) -> Option<HashMap<[u8; 16], Vec<Span>>> {
    let obj = node.as_object()?;
    let mut m = HashMap::new();
    for (hex, arr) in obj {
        if hex.len() != 32 {
            continue;
        }
        let mut k = [0u8; 16];
        let mut ok = true;
        for i in 0..16 {
            match u8::from_str_radix(&hex[2 * i..2 * i + 2], 16) {
                Ok(b) => k[i] = b,
                Err(_) => {
                    ok = false;
                    break;
                }
            }
        }
        if !ok {
            continue;
        }
        let spans: Vec<Span> = arr
            .as_array()?
            .iter()
            .filter_map(|s| {
                Some(Span {
                    start: s.get("start")?.as_u64()? as usize,
                    end: s.get("end")?.as_u64()? as usize,
                    kind: s.get("kind")?.as_str()?.to_string(),
                    by: by_static(s.get("by")?.as_str()?),
                    score: s.get("score").and_then(|x| x.as_f64()).unwrap_or(0.0),
                    bare: s.get("bare").and_then(|x| x.as_bool()).unwrap_or(false),
                })
            })
            .collect();
        m.insert(k, spans);
    }
    Some(m)
}

/// `export_sent` is what the Go side writes for `SetSentPath`/`FlushSent`:
/// both generations of the sent memo.
pub fn export_sent() -> serde_json::Value {
    let memo = SENT_MEMO.lock().unwrap_or_else(|e| e.into_inner());
    serde_json::json!({ "cur": dump_gen(&memo.cur), "old": dump_gen(&memo.old) })
}

/// `import_sent` fills the sent memo from what a previous run wrote.
pub fn import_sent(v: &serde_json::Value) {
    let cur = v.get("cur").and_then(parse_gen);
    let old = v.get("old").and_then(parse_gen);
    let mut memo = SENT_MEMO.lock().unwrap_or_else(|e| e.into_inner());
    memo.cur = cur;
    memo.old = old;
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sent_hex_is_32_chars() {
        let mut m: HashMap<[u8; 16], Vec<Span>> = HashMap::new();
        m.insert(
            [0xabu8; 16],
            vec![Span {
                start: 1,
                end: 4,
                kind: "EMAIL".to_string(),
                by: crate::engine::BY_KNOWN,
                score: 0.0,
                bare: false,
            }],
        );
        let dumped = dump_gen(&Some(m));
        let obj = dumped.as_object().unwrap();
        assert_eq!(obj.keys().collect::<Vec<_>>(), [&"ab".repeat(16)]);
        let parsed = parse_gen(&dumped).unwrap();
        assert_eq!(parsed.len(), 1);
        assert_eq!(parsed[&[0xabu8; 16]][0].kind, "EMAIL");
        // A 64-char key of the old 32-byte form is not read.
        let old = serde_json::json!({ "ab".repeat(32): [] });
        assert!(parse_gen(&old).unwrap().is_empty());
    }

    #[test]
    fn sent_spans_does_not_remember_an_unkeepable_span() {
        let o = Options {
            secrets: true,
            route: "test-unkeepable-span".to_string(),
            ..Default::default()
        };
        let calls = std::cell::Cell::new(0);
        for _ in 0..2 {
            let sp = sent_spans(SENT_KNOWN, "a text long enough", &o, || {
                calls.set(calls.get() + 1);
                vec![Span {
                    start: 5,
                    end: 2,
                    kind: "EMAIL".to_string(),
                    by: crate::engine::BY_KNOWN,
                    score: 0.0,
                    bare: false,
                }]
            });
            assert_eq!(sp.len(), 1);
        }
        assert_eq!(calls.get(), 2, "an unkeepable span was remembered");
    }
}
