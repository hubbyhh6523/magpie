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
const SCRUB_MEMO_MIN: usize = 256;
const SCRUB_MEMO_ENTRIES: usize = 1 << 15;
/// Go's scrubMemoBytes: what the newer generation may hold. The older
/// holds at most as much again, so the memo is bounded by twice this
/// however long the strings scrubbed are -- by entries alone, 32,768
/// long histories were gigabytes.
const SCRUB_MEMO_BYTES: usize = 32 << 20;

struct ScrubEntry {
    generation: u64,
    same: bool, // s came back as it was: nothing of it is held
    out: String,
}

/// Go's memo: two generations of results, the newer becoming the older
/// when it fills by entries or by bytes, so what is in use stays.
#[derive(Default)]
struct Memo {
    cur: std::collections::HashMap<[u8; 32], ScrubEntry>,
    old: std::collections::HashMap<[u8; 32], ScrubEntry>,
    bytes: usize, // what cur holds
}

impl Memo {
    fn get(&mut self, k: &[u8; 32], generation: u64, s: &str) -> Option<String> {
        if let Some(e) = self.cur.get(k) {
            if e.generation != generation {
                return None;
            }
            return Some(if e.same { s.to_string() } else { e.out.clone() });
        }
        let e = self.old.get(k)?;
        if e.generation != generation {
            return None;
        }
        // still in use: kept past the next turnover, as Go's get does
        let out = if e.same { s.to_string() } else { e.out.clone() };
        let promoted = ScrubEntry {
            generation: e.generation,
            same: e.same,
            out: e.out.clone(),
        };
        self.add(*k, promoted);
        Some(out)
    }

    fn put(&mut self, k: [u8; 32], generation: u64, s: &str, out: &str) {
        let same = out == s;
        self.add(
            k,
            ScrubEntry {
                generation,
                same,
                out: if same { String::new() } else { out.to_string() },
            },
        );
    }

    fn add(&mut self, k: [u8; 32], e: ScrubEntry) {
        if self.cur.len() >= SCRUB_MEMO_ENTRIES || self.bytes + e.out.len() > SCRUB_MEMO_BYTES {
            self.old = std::mem::take(&mut self.cur);
            self.bytes = 0;
        }
        self.bytes = self.bytes + e.out.len()
            - self.cur.get(&k).map_or(0, |old| old.out.len());
        self.cur.insert(k, e);
    }
}

pub fn scrub(s: &str) -> String {
    if s.len() < SCRUB_MEMO_MIN {
        return scrub_run(s);
    }
    use std::sync::{LazyLock, Mutex};
    static MEMO: LazyLock<Mutex<Memo>> = LazyLock::new(|| Mutex::new(Memo::default()));
    let generation_now = crate::known::known_gen();
    let k = crate::predicates::sha256(s.as_bytes());
    if let Ok(mut memo) = MEMO.lock() {
        if let Some(out) = memo.get(&k, generation_now, s) {
            return out;
        }
    }
    let out = scrub_run(s);
    if let Ok(mut memo) = MEMO.lock() {
        memo.put(k, generation_now, s, &out);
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_memo_is_bounded_in_bytes() {
        let mut memo = Memo::default();
        // forty distinct megabyte results, each changed by scrubbing:
        // by entries alone all forty would be held
        for i in 0..40u8 {
            let s = format!("{i} {}", "x".repeat(1 << 20));
            let out = format!("{i} {}", "y".repeat(1 << 20));
            memo.put([i; 32], 1, &s, &out);
            assert!(memo.bytes <= SCRUB_MEMO_BYTES, "cur holds {} bytes", memo.bytes);
            let old_bytes: usize = memo.old.values().map(|e| e.out.len()).sum();
            assert!(old_bytes <= SCRUB_MEMO_BYTES, "old holds {old_bytes} bytes");
        }
        // an unchanged string is remembered without holding it
        let s = "z".repeat(1 << 20);
        memo.put([200; 32], 1, &s, &s);
        assert_eq!(memo.get(&[200; 32], 1, &s).as_deref(), Some(s.as_str()));
        assert_eq!(memo.cur[&[200; 32]].out.len(), 0);
    }
}
