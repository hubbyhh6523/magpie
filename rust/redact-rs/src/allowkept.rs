//! Port of `internal/redact/allowkept.go`.
//!
//! UNCERTAIN: `RandomState`/`DefaultHasher` hashes do not equal Go `maphash`
//! values across languages or implementations. The random seed and hash keys
//! are nevertheless consistent within this process, which is all this memo needs.

use std::collections::HashSet;
use std::collections::hash_map::{DefaultHasher, RandomState};
use std::hash::{BuildHasher, Hasher};
use std::sync::{LazyLock, Mutex};

use crate::predicates::go_to_lower;

const ALLOW_KEPT_ENTRIES: usize = 1 << 17;

#[derive(Clone, Copy, Eq, Hash, PartialEq)]
struct KeptKey {
    text: u64,
    value: u64,
}

#[derive(Default)]
struct AllowKept {
    cur: Option<HashSet<KeptKey>>,
    old: Option<HashSet<KeptKey>>,
}

static ALLOW_KEPT: LazyLock<Mutex<AllowKept>> = LazyLock::new(|| Mutex::new(AllowKept::default()));
static KEPT_SEED: LazyLock<RandomState> = LazyLock::new(RandomState::new);

/// keptText is the hash by which text `s`, sent on `route`, is remembered.
pub fn kept_text(route: &str, s: &str) -> u64 {
    let mut h: DefaultHasher = KEPT_SEED.build_hasher();
    h.write(route.as_bytes());
    h.write_u8(0);
    h.write(s.as_bytes());
    h.finish()
}

fn kept_value(v: &str) -> u64 {
    let normalized = go_to_lower(v.trim());
    let mut h: DefaultHasher = KEPT_SEED.build_hasher();
    h.write(normalized.as_bytes());
    h.finish()
}

/// maskedBefore says `v` was masked in the text whose hash is `text`, and
/// keeps that remembered past the next turnover.
pub fn masked_before(text: u64, v: &str) -> bool {
    let key = KeptKey {
        text,
        value: kept_value(v),
    };
    let mut memo = ALLOW_KEPT
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner());
    if memo.cur.as_ref().is_some_and(|cur| cur.contains(&key)) {
        return true;
    }
    if memo.old.as_ref().is_some_and(|old| old.contains(&key)) {
        // The lock is already held; kept_add must not acquire it again.
        kept_add(&mut memo, key);
        return true;
    }
    false
}

/// keepMasked remembers that `v` was masked in the text whose hash is `text`.
pub fn keep_masked(text: u64, v: &str) {
    let key = KeptKey {
        text,
        value: kept_value(v),
    };
    let mut memo = ALLOW_KEPT
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner());
    if !memo.cur.as_ref().is_some_and(|cur| cur.contains(&key)) {
        kept_add(&mut memo, key);
    }
}

// keptAdd is called with ALLOW_KEPT held: two generations, as sentAdd.
fn kept_add(memo: &mut AllowKept, key: KeptKey) {
    if memo.cur.is_none()
        || memo
            .cur
            .as_ref()
            .is_some_and(|cur| cur.len() >= ALLOW_KEPT_ENTRIES)
    {
        memo.old = memo.cur.take();
        memo.cur = Some(HashSet::new());
    }
    if let Some(cur) = memo.cur.as_mut() {
        cur.insert(key);
    }
}

pub fn reset_kept() {
    let mut memo = ALLOW_KEPT
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner());
    memo.cur = None;
    memo.old = None;
}
