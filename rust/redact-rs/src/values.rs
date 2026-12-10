//! Port of the placeholder register of `internal/redact/redact.go`: `values`,
//! `used`, `shapes`, `kinds`, the HMAC key, and the placeholders' tags.
//!
//! Go keeps all of it under one `mu`. Here a single Mutex guards the same
//! state, so the register is one lock as it is in Go. `known` is a separate
//! RwLock (known.rs) as the subagents ported it; the order is values then
//! known, never the reverse, so the two do not deadlock.
//!
//! UNCERTAIN: the sent file (`SetSentPath`/`FlushSent`) is only a hook at
//! this stage -- `sent_changed`/`sent_load` do nothing. P2.4 wires the real
//! file through the sidecar's ExportSent/ImportSent.

use std::collections::{HashMap, HashSet};
use std::sync::{LazyLock, Mutex};

pub use crate::known::add_known as known_add;
use crate::predicates::hmac_sha256;

/// Go's `maxValues`: past it the half used longest ago is let go.
pub const MAX_VALUES: usize = 200_000;
/// Go's `maxValuesBytes`: the register's byte bound, past which the
/// ones used longest ago go first.
pub const MAX_VALUES_BYTES: usize = 32 << 20;
/// Go's `maxValueBytes`: the longest value matched as known. A longer
/// one is held whole for Restore -- its placeholder is already out --
/// but not indexed.
pub const MAX_VALUE_BYTES: usize = 64 << 10;

struct State {
    values: HashMap<String, String>,
    /// What `values` holds in bytes, for MAX_VALUES_BYTES.
    values_bytes: usize,
    used: HashMap<String, i64>,
    shapes: HashMap<String, String>,
    kinds: HashSet<String>,
    clock: i64,
    key: Option<Vec<u8>>,
    key_path: String,
    sent_path: String,
    sent_dirty: bool,
}

impl Default for State {
    fn default() -> Self {
        State {
            values: HashMap::new(),
            values_bytes: 0,
            used: HashMap::new(),
            shapes: HashMap::new(),
            kinds: HashSet::new(),
            clock: 0,
            key: None,
            key_path: String::new(),
            sent_path: String::new(),
            sent_dirty: false,
        }
    }
}

static STATE: LazyLock<Mutex<State>> = LazyLock::new(|| Mutex::new(State::default()));

fn lock() -> std::sync::MutexGuard<'static, State> {
    STATE.lock().unwrap_or_else(|e| e.into_inner())
}

/// The placeholder key: 32 bytes, made once and fixed. P2.4 sets it from
/// Go's `SetKeyPath`; until then a random one is made and kept.
pub fn key() -> Vec<u8> {
    let mut st = lock();
    if st.key.is_none() {
        let mut b = [0u8; 32];
        // A fixed, reproducible key keeps the port's placeholders stable
        // across runs before SetKey is wired; P2.4 replaces it with Go's.
        for (i, x) in b.iter_mut().enumerate() {
            *x = (i as u8).wrapping_mul(37).wrapping_add(11);
        }
        st.key = Some(b.to_vec());
    }
    st.key.clone().unwrap()
}

/// Forget every masked value and shape, keeping the key: Go's Forget in a
/// test, over the Reset RPC.
pub fn reset() {
    let mut st = lock();
    st.values.clear();
    st.values_bytes = 0;
    st.used.clear();
    st.shapes.clear();
    st.kinds.clear();
}

/// Replace the key (Go's SetKey RPC in P2.4).
pub fn set_key(k: Vec<u8>) {
    let mut st = lock();
    st.key = Some(k);
}

pub fn set_key_path(path: &str) {
    let mut st = lock();
    if st.key.is_none() || path.is_empty() {
        st.key_path = path.to_string();
    }
}

/// RFC 4648 base32, the standard alphabet, no padding -- Go's
/// `base32.StdEncoding.WithPadding(base32.NoPadding)`.
fn base32_encode(data: &[u8]) -> String {
    const A: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
    let mut out = String::with_capacity((data.len() * 8 + 4) / 5);
    let mut buf: u32 = 0;
    let mut bits = 0u32;
    for &b in data {
        buf = (buf << 8) | b as u32;
        bits += 8;
        while bits >= 5 {
            out.push(A[((buf >> (bits - 5)) & 0x1f) as usize] as char);
            bits -= 5;
        }
    }
    if bits > 0 {
        out.push(A[((buf << (5 - bits)) & 0x1f) as usize] as char);
    }
    out
}

/// `tag` is the placeholder v of kind goes as, made and not remembered.
pub fn tag(kind: &str, v: &str) -> String {
    let mut msg = Vec::with_capacity(kind.len() + 1 + v.len());
    msg.extend_from_slice(kind.as_bytes());
    msg.push(0);
    msg.extend_from_slice(v.as_bytes());
    let sum = hmac_sha256(&key(), &msg);
    let enc = base32_encode(&sum);
    let hash: String = enc.chars().take(8).collect::<String>().to_lowercase();
    format!("{{{{{kind}_{hash}}}}}")
}

/// `placeholder` is `tag`, with the value kept for Restore.
pub fn placeholder(kind: &str, v: &str) -> String {
    let p = tag(kind, v);
    let evicted = {
        let mut st = lock();
        let mut evicted = false;
        if !st.values.contains_key(&p) {
            evicted = make_room_for_locked(&mut st, v.len());
            st.values.insert(p.clone(), v.to_string());
            st.values_bytes += v.len();
            st.kinds.insert(kind.to_string());
        }
        st.clock += 1;
        let c = st.clock;
        st.used.insert(p.clone(), c);
        evicted
    };
    if evicted {
        crate::known::reindex_known();
    }
    crate::known::add_known(&p, v);
    p
}

pub fn values_read(p: &str) -> Option<String> {
    lock().values.get(p).cloned()
}

pub fn values_write(p: String, v: String, kind: &str) {
    let evicted = {
        let mut st = lock();
        let mut evicted = false;
        match st.values.get(&p) {
            Some(old) => st.values_bytes = st.values_bytes + v.len() - old.len(),
            None => {
                evicted = make_room_for_locked(&mut st, v.len());
                st.values_bytes += v.len();
            }
        }
        st.values.insert(p, v);
        st.kinds.insert(kind.to_string());
        evicted
    };
    if evicted {
        crate::known::reindex_known();
    }
}

pub fn values_entries() -> Vec<(String, String)> {
    lock()
        .values
        .iter()
        .map(|(k, v)| (k.clone(), v.clone()))
        .collect()
}

pub fn values_len() -> usize {
    lock().values.len()
}

/// `touch` says p was used now.
pub fn touch(p: &str) {
    let mut st = lock();
    st.clock += 1;
    let c = st.clock;
    st.used.insert(p.to_string(), c);
}

/// `make_room` lets values used longest ago go until one more fits
/// both bounds, as Go's makeRoomFor. The shape writers call it before
/// values_write, which makes room for the value's own bytes.
pub fn make_room() {
    let evicted = {
        let mut st = lock();
        make_room_for_locked(&mut st, 0)
    };
    if evicted {
        crate::known::reindex_known();
    }
}

/// Let the oldest go until `incoming` bytes fit: the half at the entry
/// bound, as many of the oldest as the room takes at the byte bound.
/// A single value past the whole byte bound is held all the same, the
/// others let go for it. Says whether anything went, for the caller
/// to reindex known once the register's lock is dropped -- reindexing
/// reads the register, and holding the lock across it deadlocked.
fn make_room_for_locked(st: &mut State, incoming: usize) -> bool {
    if st.values.len() < MAX_VALUES && st.values_bytes + incoming <= MAX_VALUES_BYTES {
        return false;
    }
    let mut ps: Vec<String> = st.values.keys().cloned().collect();
    ps.sort_by_key(|p| st.used.get(p).copied().unwrap_or(0));
    let mut evict = if st.values.len() >= MAX_VALUES {
        ps.len() / 2
    } else {
        0
    };
    let mut freed: usize = ps[..evict].iter().map(|p| st.values[p].len()).sum();
    while evict < ps.len() && st.values_bytes - freed + incoming > MAX_VALUES_BYTES {
        freed += st.values[&ps[evict]].len();
        evict += 1;
    }
    for p in &ps[..evict] {
        st.values.remove(p);
        st.shapes.remove(p);
        st.used.remove(p);
    }
    st.values_bytes -= freed;
    evict > 0
}

pub fn shapes_read(p: &str) -> Option<String> {
    lock().shapes.get(p).cloned()
}

pub fn shapes_write(p: String, shape: &str) {
    lock().shapes.insert(p, shape.to_string());
}

pub fn shapes_entries() -> Vec<(String, String)> {
    let mut v: Vec<(String, String)> = lock()
        .shapes
        .iter()
        .map(|(k, x)| (k.clone(), x.clone()))
        .collect();
    v.sort();
    v
}

/// The kinds of placeholders made (Go's `kinds` set).
pub fn kinds_snapshot() -> Vec<String> {
    let mut v: Vec<String> = lock().kinds.iter().cloned().collect();
    v.sort();
    v
}

// ---- the sent file: persistence hooks, P2.4 fills them -------------------------

/// A text new to the file: mark it dirty to be written. P2.4.
pub fn sent_changed() {}

/// Load what the file remembered into the sent memo. P2.4.
pub fn sent_load() {}

pub fn set_sent_path(path: &str) {
    lock().sent_path = path.to_string();
}

pub fn sent_path() -> String {
    lock().sent_path.clone()
}
