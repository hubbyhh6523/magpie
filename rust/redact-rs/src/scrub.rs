//! Port of `internal/redact/scrub.go`: `Scrub`, `ScrubHeader`, `ScrubJSON` and
//! their helpers. Scrubbing is for what is kept rather than sent (the request
//! archive): a secret goes for good, as `[REDACTED:KIND]`, with no placeholder
//! made and nothing held to put it back.
//!
//! `Scrub`'s memo is Go's: a SHA-256-keyed two-generation cache under the
//! known generation it was made at.
//!
//! `SecretName` / `SecretHeader` are already ported in `port.rs`; they are
//! reused here.

use crate::engine::{self, Options};
use crate::jsonwalk::{data_url, walk};
use crate::port;
use crate::predicates::go_to_lower;

/// Go's `Scrubbed`: what a field or header named for a secret holds once scrubbed.
pub const SCRUBBED: &str = "[REDACTED]";

/// Go's `scrubbed`: the put a scrubbed secret goes as.
fn scrubbed(kind: &str) -> String {
    format!("[REDACTED:{kind}]")
}

/// Go's `SecretName`.
fn secret_name(name: &str) -> bool {
    port::secret_name(name.to_string()).unwrap_or(false)
}

/// Go's `SecretHeader`.
fn secret_header(name: &str) -> bool {
    port::secret_header(name.to_string()).unwrap_or(false)
}

/// Go's `Scrub`: takes the secrets Mask finds out of s, remembering what
/// it made of a long string: an agent sends its whole history on every
/// turn, and what is kept of each request is scrubbed whole, so without
/// it every turn ran each rule over the whole history again. A result is
/// kept under the known generation it was made at, and none made before
/// a value became known is used again. Only a hash of a string is kept,
/// and what it became when that is not the string itself.
pub fn scrub(s: &str) -> String {
    const SCRUB_MEMO_MIN: usize = 256;
    const SCRUB_MEMO_ENTRIES: usize = 1 << 15;
    if s.len() < SCRUB_MEMO_MIN {
        return scrub_run(s);
    }
    use std::collections::HashMap;
    use std::sync::{LazyLock, Mutex};
    type Memo = (
        HashMap<[u8; 32], (u64, String)>,
        HashMap<[u8; 32], (u64, String)>,
    );
    static MEMO: LazyLock<Mutex<Memo>> =
        LazyLock::new(|| Mutex::new((HashMap::new(), HashMap::new())));
    let generation_now = crate::known::known_gen();
    let k = crate::predicates::sha256(s.as_bytes());
    if let Ok(memo) = MEMO.lock() {
        for generation in [&memo.0, &memo.1] {
            if let Some((g, out)) = generation.get(&k) {
                if *g == generation_now {
                    return out.clone();
                }
            }
        }
    }
    let out = scrub_run(s);
    if let Ok(mut memo) = MEMO.lock() {
        if memo.0.len() >= SCRUB_MEMO_ENTRIES {
            memo.1 = std::mem::take(&mut memo.0);
        }
        memo.0.insert(k, (generation_now, out.clone()));
    }
    out
}

/// Go's `scrub`: the cache-free work behind `Scrub`.
fn scrub_run(s: &str) -> String {
    let o = Options {
        secrets: true,
        ..Default::default()
    };
    let put = |kind: &str, _v: &str| -> String { scrubbed(kind) };
    let (out, _n, _hits) = engine::mask_put(s, &o, false, &put);
    out
}

/// Go's `ScrubHeader`: a header's value with its secrets taken out.
pub fn scrub_header(name: &str, value: &str) -> String {
    let v = go_to_lower(value.trim());
    if secret_header(name) || v.starts_with("bearer ") || v.starts_with("basic ") {
        return SCRUBBED.to_string();
    }
    scrub(value)
}

/// Go's `ScrubJSON`: a body with its secrets taken out.
pub fn scrub_json(body: &[u8]) -> Vec<u8> {
    if let Some(out) = scrub_json_value(body) {
        return out;
    }
    let text = String::from_utf8_lossy(body).into_owned();
    // strings.SplitAfter(text, "\n")
    let mut lines: Vec<String> = Vec::new();
    let mut cur = String::new();
    for ch in text.chars() {
        cur.push(ch);
        if ch == '\n' {
            lines.push(std::mem::take(&mut cur));
        }
    }
    if !cur.is_empty() {
        lines.push(cur);
    }
    for i in 0..lines.len() {
        let l = lines[i].clone();
        if let Some(rest) = l.strip_prefix("data:") {
            let trimmed = rest.trim();
            if !trimmed.is_empty() {
                if let Some(out) = scrub_json_value(trimmed.as_bytes()) {
                    // Keep the trailing newline bytes of the line.
                    let kept_len = l.trim_end_matches(['\r', '\n']).len();
                    lines[i] = format!("data: {}{}", String::from_utf8_lossy(&out), &l[kept_len..]);
                    continue;
                }
            }
        }
        lines[i] = scrub(&l);
    }
    lines.concat().into_bytes()
}

/// Go's `scrubJSON`: the walk-based part of `ScrubJSON`.
fn scrub_json_value(b: &[u8]) -> Option<Vec<u8>> {
    let (out, ok) = walk(b, |_path, key, s| {
        if data_url(s) {
            return s.to_string();
        }
        if !key.is_empty() && secret_name(key) {
            return SCRUBBED.to_string();
        }
        scrub(s)
    });
    if ok { Some(out) } else { None }
}
