//! Port of `internal/redact/json.go`: the JSON walker (`walk`), the request scan
//! that finds sealed / args / defs objects (`scan`), `MaskJSON`, `RestoreJSON`,
//! and the helpers they need.
//!
//! The walker is a byte-level parser, as Go's is: it keeps everything that is
//! not a masked string byte for byte, and writes a masked string back with
//! `jsonEscape`. A body that is not JSON falls back to text masking.
//!
//! Dependencies this file needs from the rest of the port:
//!   * `engine::{Options, mask, mask_put, put_of, apply_put, Span}`;
//!   * `known::{sent_spans, known_spans, SENT_KNOWN}`;
//!   * `values::{values_read, values_len, kinds_snapshot}`;
//!   * `shape::{has_shapes, restore_shapes}`.
//!
//! UNCERTAIN: Go's `MaskJSON` asks `o.Model` once for all the request's texts
//! (`withModel`). In this port the model's `found` is already data on
//! `Options::found`, so that pre-ask loop is not ported and `defsO.Model = nil`
//! becomes "clear `found`, and set `model_present = false`".
//!
//! UNCERTAIN: Go's `mask`/`walk` operate on `[]byte` and preserve invalid UTF-8.
//! Rust strings are UTF-8, so the rare invalid body falls back through
//! `String::from_utf8_lossy`, which can change bytes an invalid body had.
//!
//! UNCERTAIN: `restore` lives in redact.go, not in the two files of this task,
//! and had no Rust port yet. It is ported here (with `braces`/`widen`, the
//! `url.PathEscape`/`html.EscapeString` branches and `jsonEscape`) because
//! `RestoreJSON` cannot work without it.

use std::cell::RefCell;
use std::collections::{HashMap, HashSet};

use regex::Regex;
use serde_json::{Map, Value};

use crate::engine::{self, Hit, Options};
use crate::known::{self, SENT_KNOWN};
use crate::port;
use crate::predicates::{go_to_upper, not_a_variable, timestamp_value};
use crate::re_utils::go_regex;
use crate::shape;
use crate::values;

// ---- scan: sealed, args, defs ---------------------------------------------------

/// Go's `kept`: keys whose strings are left alone.
fn kept(key: &str) -> bool {
    matches!(
        key,
        "signature"
            | "encrypted_content"
            | "data"
            | "thoughtSignature"
            | "thought_signature"
            | "reasoning_opaque"
            | "model"
            | "id"
            | "tool_use_id"
            | "call_id"
            | "item_id"
            | "type"
            | "role"
            | "name"
            | "namespace"
            | "server_label"
            | "server_name"
            | "previous_response_id"
            | "prompt_cache_key"
            | "media_type"
            | "mime_type"
            | "mimeType"
            | "url"
            | "image_url"
            | "file_id"
            | "reasoning_effort"
            | "effort"
            | "stop_reason"
            | "finish_reason"
            | "status"
            | "object"
            | "event"
    )
}

/// Go's `signatureKeys`.
const SIGNATURE_KEYS: &[&str] = &[
    "signature",
    "thoughtSignature",
    "thought_signature",
    "encrypted_content",
];

/// Go's `defKeys`.
const DEF_KEYS: &[&str] = &[
    "tools",
    "tool_choice",
    "functions",
    "function_call",
    "toolConfig",
    "tool_config",
    "response_format",
    "text",
    "reasoning",
    "include",
    "output_format",
    "output_config",
    "generationConfig",
    "generation_config",
    "stream_options",
    "client_metadata",
];

/// Go's `defItems`.
const DEF_ITEMS: &[&str] = &["additional_tools", "tool_search_output"];

/// Go's `join`: keys and indexes joined by dots.
pub fn join(path: &str, k: &str) -> String {
    if path.is_empty() {
        k.to_string()
    } else {
        format!("{path}.{k}")
    }
}

/// Go's `under`: path is in one of the objects at roots. The prefix
/// test allocates nothing, as Go's: roots grow with a session's tool
/// calls and every string value is tested against all of them.
pub fn under(path: &str, roots: &[String]) -> bool {
    for r in roots {
        if r.is_empty()
            || path == r
            || (path.len() > r.len() && path.starts_with(r.as_str()) && path.as_bytes()[r.len()] == b'.')
        {
            return true;
        }
    }
    false
}

/// Go's `dataURL`: s is a file's encoded data, a base64 data: URL
/// (data:image/png;base64,iVBOR…), which goes as written. Only that: a
/// string that merely starts with "data:", a tool's output of a stream's
/// events ("data: {…}") or a line the user wrote, is masked like any other.
pub(crate) fn data_url(s: &str) -> bool {
    let b = s.as_bytes();
    if !b.starts_with(b"data:") {
        return false;
    }
    let mut comma = None;
    for i in 5..b.len() {
        let c = b[i];
        if c == b',' {
            comma = Some(i);
            break;
        }
        if !media_type_byte(c) {
            return false;
        }
    }
    let Some(comma) = comma else {
        return false;
    };
    if !b[5..comma].ends_with(b";base64") {
        return false;
    }
    b[comma + 1..].iter().all(|&c| base64_byte(c))
}

fn media_type_byte(c: u8) -> bool {
    c.is_ascii_alphanumeric() || b"!#$&^_.+-/;=".contains(&c)
}

/// Go's `base64Byte`: a byte of standard or URL-safe base64, padding too.
fn base64_byte(c: u8) -> bool {
    c.is_ascii_alphanumeric() || matches!(c, b'+' | b'/' | b'=' | b'-' | b'_')
}

/// Go's `keepIn`.
fn keep_in(path: &str, key: &str, s: &str, args: &[String], defs: &[String]) -> bool {
    if data_url(s) {
        return true;
    }
    if under(path, args) {
        return false;
    }
    if under(path, defs) {
        return key != "description";
    }
    kept(key) || is_id(key)
}

/// Go's `isID`.
fn is_id(key: &str) -> bool {
    key == "id"
        || key == "ids"
        || key.ends_with("_id")
        || key.ends_with("_ids")
        || key.ends_with("Id")
        || key.ends_with("Ids")
}

/// Go's `toolArgs`.
fn tool_args(t: &str, key: &str, k: &str) -> bool {
    if t.ends_with("tool_use") {
        return k == "input";
    }
    if t.ends_with("_call") {
        return k == "arguments" || k == "input" || k == "action" || k == "operation";
    }
    if key == "function" || key == "functionCall" || key == "function_call" {
        return k == "arguments" || k == "args";
    }
    false
}

/// Go's `sealed`.
fn sealed(x: &Map<String, Value>) -> bool {
    let t = x.get("type").and_then(Value::as_str).unwrap_or("");
    for k in SIGNATURE_KEYS {
        let s = match x.get(*k).and_then(Value::as_str) {
            Some(s) if !s.is_empty() => s,
            _ => continue,
        };
        let _ = s;
        if *k == "thoughtSignature"
            || *k == "thought_signature"
            || t == "thinking"
            || t == "reasoning"
            || t.starts_with("reasoning.")
        {
            return true;
        }
    }
    false
}

/// Go's `definitions`: the paths at which the agent defines rather than says.
fn definitions(v: &Value) -> Vec<String> {
    let m = match v.as_object() {
        Some(m) => m,
        None => return Vec::new(),
    };
    let mut defs: Vec<String> = Vec::new();
    for k in DEF_KEYS {
        if !m.contains_key(*k) {
            continue;
        }
        if *k == "text" {
            if !m.get(*k).is_some_and(Value::is_object) {
                continue;
            }
        }
        defs.push((*k).to_string());
    }
    if let Some(Value::Array(items)) = m.get("input") {
        for (i, it) in items.iter().enumerate() {
            if let Some(im) = it.as_object() {
                if let Some(t) = im.get("type").and_then(Value::as_str) {
                    if DEF_ITEMS.contains(&t) {
                        defs.push(join(&join("input", &i.to_string()), "tools"));
                    }
                }
            }
        }
    }
    defs
}

fn body_contains(hay: &[u8], needle: &[u8]) -> bool {
    if needle.is_empty() {
        return true;
    }
    hay.windows(needle.len()).any(|w| w == needle)
}

/// Go's `scan`: finds sealed, args and defs in body.
fn scan(body: &[u8]) -> (Vec<String>, Vec<String>, Vec<String>) {
    let mut found = false;
    let mut keys: Vec<&str> = SIGNATURE_KEYS.to_vec();
    keys.extend([
        "reasoning_opaque",
        "functionCall",
        "function_call",
        "functionResponse",
        "function_response",
        "arguments",
    ]);
    for k in keys {
        if body_contains(body, format!("\"{k}\"").as_bytes()) {
            found = true;
        }
    }
    found = found || body_contains(body, b"tool_use\"") || body_contains(body, b"_call\"");
    // An escaped key ("sign\u0061ture") decodes to a mark the raw bytes
    // don't hold; Go's scanMarks carry \u for it, and serde_json decodes
    // the keys below.
    found = found || body_contains(body, b"\\u");
    for k in DEF_KEYS {
        if body_contains(body, format!("\"{k}\"").as_bytes()) {
            found = true;
        }
    }
    if !found {
        return (Vec::new(), Vec::new(), Vec::new());
    }
    let v: Value = match serde_json::from_slice(body) {
        Ok(v) => v,
        Err(_) => return (Vec::new(), Vec::new(), Vec::new()),
    };
    let defs = definitions(&v);
    let mut signed: Vec<String> = Vec::new();
    let mut args: Vec<String> = Vec::new();
    visit("", "", &v, &mut signed, &mut args);
    (signed, args, defs)
}

/// Go's `visit` inside `scan`.
fn visit(path: &str, key: &str, v: &Value, signed: &mut Vec<String>, args: &mut Vec<String>) {
    match v {
        Value::Object(m) => {
            if sealed(m) {
                signed.push(path.to_string());
                return;
            }
            if let Some(s) = m.get("reasoning_opaque").and_then(Value::as_str) {
                if !s.is_empty() && m.contains_key("reasoning_text") {
                    signed.push(join(path, "reasoning_text"));
                }
            }
            let t = m.get("type").and_then(Value::as_str).unwrap_or("");
            for (k, c) in m {
                if tool_args(t, key, k)
                    || (k == "response"
                        && (key == "functionResponse" || key == "function_response"))
                {
                    args.push(join(path, k));
                    continue;
                }
                visit(&join(path, k), k, c, signed, args);
            }
        }
        Value::Array(a) => {
            for (i, c) in a.iter().enumerate() {
                visit(&join(path, &i.to_string()), key, c, signed, args);
            }
        }
        _ => {}
    }
}

// ---- the byte-level walker ------------------------------------------------------

/// Go's `walk`: calls `f` with every string value in b (its path and the key it
/// is under) and writes what f returns in its place. Everything else is kept
/// byte for byte; if b isn't JSON, ok is false.
pub fn walk<F>(b: &[u8], f: F) -> (Vec<u8>, bool)
where
    F: FnMut(&str, &str, &str) -> String,
{
    let mut w = Walker {
        inp: b,
        out: Vec::new(),
        last: 0,
        f,
    };
    let start = w.ws(0);
    let (i, good) = w.value(start, "", "");
    if !good || w.ws(i) != b.len() {
        return (b.to_vec(), false);
    }
    if w.last == 0 {
        return (b.to_vec(), true);
    }
    w.out.extend_from_slice(&b[w.last..]);
    // Go clones when cap(out)-len(out) > len(out)/8 (#3383); a Rust Vec has no
    // such over-allocation to hold, so the bytes are the same without it.
    (w.out, true)
}

struct Walker<'a, F> {
    inp: &'a [u8],
    out: Vec<u8>,
    last: usize,
    f: F,
}

impl<F> Walker<'_, F>
where
    F: FnMut(&str, &str, &str) -> String,
{
    /// Go's `ws`: skip JSON whitespace.
    fn ws(&self, mut i: usize) -> usize {
        while i < self.inp.len() && matches!(self.inp[i], b' ' | b'\t' | b'\n' | b'\r') {
            i += 1;
        }
        i
    }

    /// Go's `str`: the end of the string literal that starts at i.
    fn str_at(&self, i: usize) -> (usize, bool, bool) {
        let mut escaped = false;
        let mut j = i + 1;
        while j < self.inp.len() {
            match self.inp[j] {
                b'\\' => {
                    escaped = true;
                    j += 2;
                    continue;
                }
                b'"' => return (j + 1, escaped, true),
                _ => j += 1,
            }
        }
        (0, false, false)
    }

    /// Go's `value`.
    fn value(&mut self, i: usize, path: &str, key: &str) -> (usize, bool) {
        if i >= self.inp.len() {
            return (i, false);
        }
        match self.inp[i] {
            b'{' => {
                let mut i = self.ws(i + 1);
                if i < self.inp.len() && self.inp[i] == b'}' {
                    return (i + 1, true);
                }
                loop {
                    if i >= self.inp.len() || self.inp[i] != b'"' {
                        return (i, false);
                    }
                    let (end, esc, ok) = self.str_at(i);
                    if !ok {
                        return (i, false);
                    }
                    let k = if esc {
                        match serde_json::from_slice::<String>(&self.inp[i..end]) {
                            Ok(s) => s,
                            Err(_) => return (i, false),
                        }
                    } else {
                        String::from_utf8_lossy(&self.inp[i + 1..end - 1]).into_owned()
                    };
                    i = self.ws(end);
                    if i >= self.inp.len() || self.inp[i] != b':' {
                        return (i, false);
                    }
                    let (ni, ok) = self.value(self.ws(i + 1), &join(path, &k), &k);
                    if !ok {
                        return (ni, false);
                    }
                    i = self.ws(ni);
                    if i < self.inp.len() && self.inp[i] == b',' {
                        i = self.ws(i + 1);
                        continue;
                    }
                    if i < self.inp.len() && self.inp[i] == b'}' {
                        return (i + 1, true);
                    }
                    return (i, false);
                }
            }
            b'[' => {
                let mut i = self.ws(i + 1);
                if i < self.inp.len() && self.inp[i] == b']' {
                    return (i + 1, true);
                }
                let mut n = 0usize;
                loop {
                    let (ni, ok) = self.value(i, &join(path, &n.to_string()), key);
                    if !ok {
                        return (ni, false);
                    }
                    i = self.ws(ni);
                    if i < self.inp.len() && self.inp[i] == b',' {
                        i = self.ws(i + 1);
                        n += 1;
                        continue;
                    }
                    if i < self.inp.len() && self.inp[i] == b']' {
                        return (i + 1, true);
                    }
                    return (i, false);
                }
            }
            b'"' => {
                let (end, esc, ok) = self.str_at(i);
                if !ok {
                    return (i, false);
                }
                let s = if esc {
                    match serde_json::from_slice::<String>(&self.inp[i..end]) {
                        Ok(s) => s,
                        Err(_) => return (i, false),
                    }
                } else {
                    String::from_utf8_lossy(&self.inp[i + 1..end - 1]).into_owned()
                };
                let t = (self.f)(path, key, &s);
                if t != s {
                    self.out.extend_from_slice(&self.inp[self.last..i]);
                    self.out.push(b'"');
                    self.out.extend_from_slice(json_escape(&t).as_bytes());
                    self.out.push(b'"');
                    self.last = end;
                }
                (end, true)
            }
            _ => {
                let mut j = i;
                while j < self.inp.len() && !b",]} \t\r\n".contains(&self.inp[j]) {
                    j += 1;
                }
                if j == i {
                    return (i, false);
                }
                // Go's `bare` callback (a number, true, false, null) is never set
                // by json.go's callers, so it is not carried here.
                (j, true)
            }
        }
    }
}

// ---- jsonEscape -----------------------------------------------------------------

/// Go's `jsonEscape`: s as it goes between the quotes of a JSON string, with
/// `SetEscapeHTML(false)`. This matches Go's `writeJSONEscaped`: `"` and `\` get
/// their escapes; control bytes use `\b`, `\f`, `\n`, `\r`, `\t` or `\u00XX`; U+2028 and
/// U+2029 are escaped as `\u2028`/`\u2029`; other runes go as UTF-8. `<`, `>`
/// and `&` are *not* escaped (escape HTML is off).
pub fn json_escape(s: &str) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(s.len() + 2);
    for ch in s.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\u{08}' => out.push_str("\\b"),
            '\u{0c}' => out.push_str("\\f"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => {
                let b = c as u32;
                out.push_str("\\u00");
                out.push(HEX[((b >> 4) & 0xf) as usize] as char);
                out.push(HEX[(b & 0xf) as usize] as char);
            }
            '\u{2028}' => out.push_str("\\u2028"),
            '\u{2029}' => out.push_str("\\u2029"),
            c => out.push(c),
        }
    }
    out
}

// ---- namedSecret -----------------------------------------------------------------

/// Go's `namedSecret`: a string under a field named for a secret holds one.
fn named_secret(key: &str, s: &str) -> bool {
    !key.is_empty()
        && s.len() >= 8
        && not_a_variable(s)
        && !timestamp_value(s)
        && port::secret_name(key.to_string()).unwrap_or(false)
}

// ---- MaskJSON -------------------------------------------------------------------

/// Go's `masked`: !keepIn && (no signed or not under signed).
fn masked_at(
    path: &str,
    key: &str,
    s: &str,
    args: &[String],
    defs: &[String],
    signed: &[String],
) -> bool {
    !keep_in(path, key, s, args, defs) && (signed.is_empty() || !under(path, signed))
}

/// Go's `asJSON`: a string under key holds JSON text of its own.
fn as_json(key: &str, event_type: &str) -> bool {
    key == "arguments"
        || key == "partial_json"
        || (key == "delta" && event_type.contains("arguments"))
}

/// Go's `MaskJSON`: masks the strings of a request body, and says how many
/// values it masked. A body that isn't JSON is masked as text.
pub fn mask_json(body: &[u8], o: &Options) -> (Vec<u8>, i64, Vec<Hit>) {
    let mut o = o.clone();
    o.sent = true;
    let (signed, args, defs) = scan(body);

    // UNCERTAIN: Go's model pre-ask (`withModel`) is not ported; the model's
    // finds are already `Options::found` data.
    // defsO := o; defsO.Model = nil
    let defs_o = {
        let mut d = o.clone();
        d.found.clear();
        d.model_present = false;
        d
    };

    let seen: RefCell<Vec<String>> = RefCell::new(Vec::new());
    let hits: RefCell<Vec<Hit>> = RefCell::new(Vec::new());
    let base = engine::put_of(&o);
    // Go's recording `put`: remember what each value went as, for the signed
    // text's remask.
    let put = |kind: &str, v: &str| -> String {
        let p = base(kind, v);
        let mut list = seen.borrow_mut();
        list.push(v.to_string());
        list.push(p.clone());
        p
    };

    let mut total: i64 = 0;
    let mut ok;

    // the main pass
    let out1: Vec<u8> = {
        let f = |path: &str, key: &str, s: &str| -> String {
            if data_url(s) || (!signed.is_empty() && under(path, &signed)) {
                return s.to_string();
            }
            if o.secrets && under(path, &args) && named_secret(key, s) {
                total += 1;
                return put("SECRET", s);
            }
            if !masked_at(path, key, s, &args, &defs, &signed) || under(path, &defs) {
                return s.to_string();
            }
            let mut so = o.clone();
            so.args = under(path, &args) || key == "arguments";
            let (t, n, hs) = engine::mask_put(s, &so, as_json(key, ""), &put);
            hits.borrow_mut().extend(hs);
            total += n;
            t
        };
        let (out, good) = walk(body, f);
        ok = good;
        out
    };

    // the definitions after the rest
    let out2 = if ok && !defs.is_empty() {
        let f = |path: &str, key: &str, s: &str| -> String {
            if !masked_at(path, key, s, &args, &defs, &signed) || !under(path, &defs) {
                return s.to_string();
            }
            let (t, n, hs) = engine::mask_put(s, &defs_o, as_json(key, ""), &put);
            hits.borrow_mut().extend(hs);
            total += n;
            t
        };
        let (out, good) = walk(&out1, f);
        ok = good;
        out
    } else {
        out1
    };

    if !ok {
        let text = String::from_utf8_lossy(body);
        let (t, n, hs) = engine::mask(&text, &o);
        return (t.into_bytes(), n, hs);
    }
    if signed.is_empty() {
        return (out2, total, hits.into_inner());
    }

    // the sealed objects: put back exactly what the vendor wrote
    let remask = {
        let list = seen.borrow();
        if list.is_empty() {
            None
        } else {
            Some(replacer_of(&list))
        }
    };
    let out3 = {
        let f = |path: &str, key: &str, s: &str| -> String {
            if keep_in(path, key, s, &args, &defs) || !under(path, &signed) {
                return s.to_string();
            }
            let mut t = s.to_string();
            if let Some(r) = &remask {
                let rep = r.replace(s);
                if rep != s {
                    total += 1;
                }
                t = rep;
            }
            let ko = Options {
                secrets: o.secrets,
                route: o.route.clone(),
                ..Default::default()
            };
            let found = known::sent_spans(SENT_KNOWN, &t, &ko, || known::known_spans(&t, &ko));
            let b = engine::put_of(&o);
            let (t2, n, hs) = engine::apply_put(&t, found, &*b, &o);
            hits.borrow_mut().extend(hs);
            total += n;
            t2
        };
        let (out, _good) = walk(&out2, f);
        out
    };
    (out3, total, hits.into_inner())
}

// ---- replacerOf -----------------------------------------------------------------

/// Go's `replacerOf`: swaps each value of pairs (value, placeholder, …) for its
/// placeholder, the longest value first where two start at the same place.
struct Replacer {
    pairs: Vec<(String, String)>,
}

fn replacer_of(pairs: &[String]) -> Replacer {
    let mut have: HashSet<&str> = HashSet::new();
    let mut ps: Vec<(String, String)> = Vec::new();
    let mut i = 0;
    while i + 1 < pairs.len() {
        if have.insert(pairs[i].as_str()) {
            ps.push((pairs[i].clone(), pairs[i + 1].clone()));
        }
        i += 2;
    }
    // sort.SliceStable by len desc (Rust's sort_by is stable)
    ps.sort_by(|a, b| b.0.len().cmp(&a.0.len()));
    Replacer { pairs: ps }
}

impl Replacer {
    /// strings.Replacer's effect for our sorted, deduped pairs: at each
    /// position the first (longest) pattern that matches wins.
    fn replace(&self, s: &str) -> String {
        let bytes = s.as_bytes();
        let mut out = String::with_capacity(s.len());
        let mut i = 0usize;
        while i < bytes.len() {
            let mut hit: Option<(&str, &str)> = None;
            for (old, new) in &self.pairs {
                if !old.is_empty() && bytes[i..].starts_with(old.as_bytes()) {
                    hit = Some((old.as_str(), new.as_str()));
                    break;
                }
            }
            if let Some((old, new)) = hit {
                out.push_str(new);
                i += old.len();
            } else {
                let ch = s[i..].chars().next().expect("index is a boundary");
                out.push(ch);
                i += ch.len_utf8();
            }
        }
        out
    }
}

// ---- typeOf ---------------------------------------------------------------------

/// Go's `typeOf`: the type a JSON object says it is, wherever its "type" is.
fn type_of(data: &[u8]) -> String {
    let typ = RefCell::new(String::new());
    let _ = walk(data, |path, _key, s| {
        if path == "type" {
            *typ.borrow_mut() = s.to_string();
        }
        s.to_string()
    });
    typ.into_inner()
}

// ---- RestoreJSON ----------------------------------------------------------------

/// Go's `RestoreJSON`: puts the values back in a response body.
pub fn restore_json(body: &[u8]) -> Vec<u8> {
    restore_json_counted(body, None, None)
}

/// Go's `restoreJSON`: RestoreJSON, counting in put and unresolved as restore does.
fn restore_json_counted(
    body: &[u8],
    put: Option<&mut HashMap<String, usize>>,
    unresolved: Option<&mut i64>,
) -> Vec<u8> {
    if !held_in(body)
        && !shape::has_shapes(body)
        && (unresolved.is_none() || !body_contains(body, b"{{"))
    {
        return body.to_vec();
    }
    let typ = type_of(body);
    let put_cell = RefCell::new(put);
    let unres_cell = RefCell::new(unresolved);
    let (out, ok) = walk(body, |_path, key, s| {
        let mut put_ref = put_cell.borrow_mut();
        let mut unres_ref = unres_cell.borrow_mut();
        restore(
            s,
            as_json(key, &typ),
            put_ref.as_deref_mut(),
            unres_ref.as_deref_mut(),
        )
    });
    if !ok {
        let mut put_ref = put_cell.borrow_mut();
        let mut unres_ref = unres_cell.borrow_mut();
        let text = String::from_utf8_lossy(body);
        return restore(
            &text,
            false,
            put_ref.as_deref_mut(),
            unres_ref.as_deref_mut(),
        )
        .into_bytes();
    }
    out
}

/// Go's `heldIn`: b may have a placeholder of a value held.
pub fn held_in(b: &[u8]) -> bool {
    if values::values_len() == 0 {
        return false;
    }
    let kinds = values::kinds_snapshot();
    let mut i = 0usize;
    loop {
        let j = match b[i..].iter().position(|&c| c == b'_') {
            Some(j) => j,
            None => return false,
        };
        i += j + 1;
        let z = i + 8;
        if z > b.len() || (z < b.len() && is_word_byte(b[z])) || !base32_lower(&b[i..z]) {
            continue;
        }
        let hash = String::from_utf8_lossy(&b[i..z]).to_lowercase();
        for k in &kinds {
            let n = k.len();
            if i >= 1 && i - 1 >= n && eq_fold_ascii(&b[i - 1 - n..i - 1], k) {
                let mut key = String::from("{{");
                key.push_str(&go_to_upper(k));
                key.push('_');
                key.push_str(&hash);
                key.push_str("}}");
                if values::values_read(&key).is_some() {
                    return true;
                }
            }
        }
    }
}

/// Go's `base32Lower`: b is of the letters a placeholder's hash has, either case.
fn base32_lower(b: &[u8]) -> bool {
    b.iter()
        .all(|&c| c.is_ascii_lowercase() || c.is_ascii_uppercase() || (b'2'..=b'7').contains(&c))
}

fn is_word_byte(c: u8) -> bool {
    c.is_ascii_alphanumeric() || c == b'_'
}

fn eq_fold_ascii(a: &[u8], b: &str) -> bool {
    a.len() == b.len()
        && a.iter()
            .zip(b.as_bytes())
            .all(|(x, y)| x.eq_ignore_ascii_case(y))
}

// ---- restore (redact.go) --------------------------------------------------------

const OPEN_BRACES: &[&str] = &[
    "\\{", "{", "%7B", "%7b", "&#123;", "&#x7b;", "&#x7B;", "&lbrace;", "&lcub;",
];
const CLOSE_BRACES: &[&str] = &[
    "\\}", "}", "%7D", "%7d", "&#125;", "&#x7d;", "&#x7D;", "&rbrace;", "&rcub;",
];
const BRACE_SPACES: &[&str] = &[" ", "\t", "%20"];

fn placeholder_body_re() -> &'static Regex {
    static RE: std::sync::LazyLock<Regex> =
        std::sync::LazyLock::new(|| go_regex(r"[A-Za-z][A-Za-z0-9_]*_[A-Za-z2-7]{8}").unwrap());
    &RE
}

fn placeholder_re() -> &'static Regex {
    static RE: std::sync::LazyLock<Regex> =
        std::sync::LazyLock::new(|| go_regex(r"\{\{[A-Z][A-Z0-9_]*_[a-z2-7]{8}\}\}").unwrap());
    &RE
}

/// Go's `restore`: puts the values back in s; escaped is for text that is
/// itself JSON, where a value goes in escaped.
fn restore(
    s: &str,
    escaped: bool,
    mut put: Option<&mut HashMap<String, usize>>,
    unresolved: Option<&mut i64>,
) -> String {
    if let Some(u) = unresolved {
        *u += unresolved_in(s);
    }
    if values::values_len() == 0 {
        return s.to_string();
    }
    let s = shape::restore_shapes(s, put.as_deref_mut());
    if !s.contains('_') {
        return s;
    }
    let mut b = String::new();
    let mut last = 0usize;
    for m in placeholder_body_re().find_iter(&s) {
        let mut a = m.start();
        let z = m.end();
        if a >= 2
            && s.as_bytes()[a - 2] == b'%'
            && s.as_bytes()[a - 1] == b'7'
            && (s.as_bytes()[a] == b'B' || s.as_bytes()[a] == b'b')
            && a + 1 < z
            && s.as_bytes()[a + 1].is_ascii_alphabetic()
        {
            a += 1; // found from the B of a link's %7B
        }
        if a < last
            || (a > 0 && is_word_byte(s.as_bytes()[a - 1]) && !encoded_before(&s[..a]))
            || (z < s.len() && is_word_byte(s.as_bytes()[z]))
        {
            continue;
        }
        let p = canonical(&s[a..z]);
        let v = match values::values_read(&p) {
            Some(v) => v,
            None => continue,
        };
        let (a, z, enc) = braces(&s, a, z);
        if a < last {
            continue;
        }
        if let Some(pt) = put.as_deref_mut() {
            *pt.entry(p.clone()).or_insert(0) += 1;
        }
        b.push_str(&s[last..a]);
        let mut v = v;
        match enc {
            b'%' => v = url_path_escape(&v),
            b'&' => v = html_escape(&v),
            _ => {}
        }
        if escaped {
            v = json_escape(&v);
        }
        b.push_str(&v);
        last = z;
    }
    if last == 0 {
        return s;
    }
    b.push_str(&s[last..]);
    b
}

/// Go's `unresolvedIn`: placeholders in s that values has no value for.
fn unresolved_in(s: &str) -> i64 {
    if !s.contains("{{") || !s.contains('_') {
        return 0;
    }
    let mut n = 0i64;
    for m in placeholder_re().find_iter(s) {
        if values::values_read(m.as_str()).is_none() {
            n += 1;
        }
    }
    n
}

/// Go's `canonical`: the placeholder Mask wrote for body, whatever its case.
fn canonical(body: &str) -> String {
    let cut = body.len() - 8;
    let mut out = String::from("{{");
    out.push_str(&to_ascii_upper(&body[..cut]));
    out.push_str(&to_ascii_lower(&body[cut..]));
    out.push_str("}}");
    out
}

fn to_ascii_upper(s: &str) -> String {
    s.to_ascii_uppercase()
}

fn to_ascii_lower(s: &str) -> String {
    s.to_ascii_lowercase()
}

/// Go's `encodedBefore`.
fn encoded_before(mut pre: &str) -> bool {
    while pre.ends_with("%20") {
        pre = &pre[..pre.len() - 3];
    }
    pre.len() >= 3 && pre[pre.len() - 3..].eq_ignore_ascii_case("%7B")
}

/// Go's `braces`.
fn braces(s: &str, a: usize, z: usize) -> (usize, usize, u8) {
    let (mut la, mut l, mut lenc, lmd) = widen(s, a, -1, OPEN_BRACES);
    let (mut rz, mut r, mut renc, rmd) = widen(s, z, 1, CLOSE_BRACES);
    if lmd && !rmd {
        let (x, y, e, _) = widen(s, a, -1, &OPEN_BRACES[1..]);
        la = x;
        l = y;
        lenc = e;
    }
    if rmd && !lmd {
        let (x, y, e, _) = widen(s, z, 1, &CLOSE_BRACES[1..]);
        rz = x;
        r = y;
        renc = e;
    }
    let mut enc = 0u8;
    let mut aa = a;
    let mut zz = z;
    if l == 2 || (l == 1 && r >= 1) {
        aa = la;
        enc = lenc;
    }
    if r == 2 || (r == 1 && l >= 1) {
        zz = rz;
        enc = enc.max(renc);
    }
    (aa, zz, enc)
}

/// Go's `widen`: go from i back (dir -1) or on (1) over the spaces inside a
/// placeholder's braces and then up to two braces. Returns (end, n, enc, md).
fn widen(s: &str, i: usize, dir: i32, bs: &[&str]) -> (usize, usize, u8, bool) {
    let mut i = i as isize;
    let mut enc = 0u8;
    let mut md = false;

    let matches_at = |i: isize, t: &str| -> bool {
        if dir < 0 {
            let i = i as usize;
            t.len() <= i && s[..i].ends_with(t)
        } else {
            let i = i as usize;
            i <= s.len() && s[i..].starts_with(t)
        }
    };
    let next = |i: isize, ts: &[&str]| -> Option<String> {
        for t in ts {
            if matches_at(i, t) {
                return Some((*t).to_string());
            }
        }
        None
    };

    while let Some(t) = next(i, BRACE_SPACES) {
        i += (dir as isize) * (t.len() as isize);
        if t.len() > 1 {
            enc = b'%';
        }
    }
    let mut n = 0usize;
    while n < 2 {
        match next(i, bs) {
            Some(t) => {
                i += (dir as isize) * (t.len() as isize);
                enc = enc.max(encoded_as(&t));
                md = md || t.as_bytes()[0] == b'\\';
                n += 1;
            }
            None => break,
        }
    }
    (i as usize, n, enc, md)
}

/// Go's `encodedAs`: how a brace written as t is encoded: '%', '&' or 0.
fn encoded_as(t: &str) -> u8 {
    match t.as_bytes()[0] {
        b'%' => b'%',
        b'&' => b'&',
        _ => 0,
    }
}

/// Go's `url.PathEscape` (the `enc == '%'` branch). Unreserved marks stay;
/// of the reserved set only `/`, `;`, `,`, `?` are escaped in a path segment.
fn url_path_escape(s: &str) -> String {
    const HEX: &[u8; 16] = b"0123456789ABCDEF";
    let mut out = String::with_capacity(s.len());
    for &c in s.as_bytes() {
        let escape = if c.is_ascii_alphanumeric() {
            false
        } else {
            match c {
                b'-' | b'_' | b'.' | b'~' => false,
                b'$' | b'&' | b'+' | b':' | b'=' | b'@' => false,
                b'/' | b';' | b',' | b'?' => true,
                _ => true,
            }
        };
        if escape {
            out.push('%');
            out.push(HEX[((c >> 4) & 0xf) as usize] as char);
            out.push(HEX[(c & 0xf) as usize] as char);
        } else {
            out.push(c as char);
        }
    }
    out
}

/// Go's `html.EscapeString`.
fn html_escape(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for ch in s.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '\'' => out.push_str("&#39;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&#34;"),
            c => out.push(c),
        }
    }
    out
}

/// `restore_text` is Go's `Restore(s, escaped)`.
pub fn restore_text(s: &str, escaped: bool) -> String {
    restore(s, escaped, None, None)
}

/// `restore_counted` is Go's `restore(s, escaped, put, unresolved)` for the
/// sidecar's RestoreCounted RPC (the Writer counts places put back).
pub fn restore_counted(
    s: &str,
    escaped: bool,
    put: &mut std::collections::HashMap<String, usize>,
    unresolved: &mut i64,
) -> String {
    restore(s, escaped, Some(put), Some(unresolved))
}

/// `restore_json_counted_pub` is Go's `restoreJSON(body, put, unresolved)`.
pub fn restore_json_counted_pub(
    body: &[u8],
    put: &mut std::collections::HashMap<String, usize>,
    unresolved: &mut i64,
) -> Vec<u8> {
    restore_json_counted(body, Some(put), Some(unresolved))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn data_url_table() {
        // Go's TestDataURL.
        for (s, want) in [
            ("data:image/png;base64,iVBORw0KGgo=", true),
            ("data:image/jpeg;base64,/9j/4AAQSkZJRg-_", true),
            ("data:;base64,", true),
            ("data: {\"email\":\"a@b.co\"}", false),
            ("data:image/png;base64,iVBOR w0", false),
            ("data:text/plain,13800138000", false),
            ("data:image/png;base64,abc\nmail a@b.co", false),
            ("data:image/png;base64", false),
            ("xdata:image/png;base64,iVBORw0KGgo=", false),
            ("data:image/svg+xml;utf8,<svg></svg>", false),
            ("data:image/png;BASE64,iVBORw0KGgo=", false),
        ] {
            assert_eq!(data_url(s), want, "data_url({s:?})");
        }
    }

    #[test]
    fn json_escape_backspace_formfeed() {
        assert_eq!(json_escape("\u{08}\u{0c}\u{0b}"), "\\b\\f\\u000b");
    }

    #[test]
    fn scan_reads_escaped_signature_key() {
        let body = br#"{"messages":[{"content":[{"type":"thinking","sign\u0061ture":"sig123","thinking":"x"}]}]}"#;
        let (signed, _, _) = scan(body);
        assert_eq!(signed, ["messages.0.content.0"]);
        // A duplicate signature overwritten empty is not sealed.
        let body = br#"{"content":[{"type":"thinking","signature":"sig123","signature":"","thinking":"x"}]}"#;
        let (signed, _, _) = scan(body);
        assert!(signed.is_empty(), "signed {signed:?}");
    }

    #[test]
    fn mask_json_data_prefix_is_not_an_exemption() {
        let img = "data:image/png;base64,iVBORw0KGgoAAAANSUhEUgAA+k5zM7Md7tM9ehxd51xF/isvM9==";
        let body = format!(
            "{{\"messages\":[{{\"role\":\"user\",\"content\":\"data: mail zoe.lin@kelvarn.io\"}},\
             {{\"role\":\"user\",\"content\":[{{\"type\":\"image\",\"source\":{{\"type\":\"url\",\"url\":\"{img}\"}}}}]}}]}}"
        );
        let o = Options {
            secrets: true,
            personal: true,
            ..Default::default()
        };
        let (out, _, _) = mask_json(body.as_bytes(), &o);
        let out = String::from_utf8_lossy(&out);
        assert!(!out.contains("zoe.lin@kelvarn.io"), "leaked: {out}");
        assert!(out.contains(img), "data URL changed: {out}");
    }
}
