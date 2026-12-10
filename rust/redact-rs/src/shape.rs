//! Line-by-line port of `internal/redact/shape.go` (523 lines).
//!
//! Shared types and interfaces this file relies on:
//! - `crate::engine::Span`: the specified span structure; only its public
//!   `start`/`end` fields (byte indexes, `usize`) are read here.
//! - `crate::known::kind_cats()`: agreed to return a read snapshot or a
//!   static mapping of kind -> categories (Go `map[string][]string`). This
//!   file only calls `.contains_key(kind)` on it, so both an owned snapshot
//!   (e.g. `HashMap<String, Vec<String>>`) and a static reference work.
//! - `crate::values`: `values_read`, `values_write` (which also records the
//!   kind, Go `kinds[kind] = true`), `key`, `make_room`, `touch`,
//!   `shapes_read` (unused here: `shapes_entries` covers every read),
//!   `shapes_write`, `shapes_entries`, `known_add` (Go `addKnown`).
//! - `crate::predicates`: `lower_ascii`, `hmac_sha256`, and `split_name`
//!   (Go `splitName`/`namedValue`; its regexp text lives in predicates.rs
//!   and is deliberately not reimplemented here).
//!
//! UNCERTAIN: Go performs the check-and-write of `shaped`, `ipStandIn` and
//! `standIn`, and the reads of `restoreShapes`, `shapeTail`, `hasShapes`
//! and `outsideShapes`, under the single `mu` lock. The split `values`
//! interface cannot express that atomicity; each step below is a separate
//! call, so concurrent writers may interleave where Go could not. No claim
//! of full equivalence under concurrency is made.
//! UNCERTAIN: `shapes_entries` is sorted in `restore_shapes` and
//! `outside_shapes` for determinism. `outside_shapes` is a conjunction of
//! filters, and `shape_tail` is a pure `max` aggregation, so map order
//! cannot change their results; `restore_shapes` follows Go's two passes
//! (non-fold stand-ins replaced at once, then fold ones in turn) and
//! could only differ where two stand-ins overlap in the text or a fold
//! stand-in's value contained another, cases Go's own random map order
//! already leaves nondeterministic.
//! UNCERTAIN: `netip.ParseAddr`/`Addr.String` vs `std::net::IpAddr`:
//! textual acceptance (e.g. scoped `%zone` addresses, which std rejects)
//! and formatting can differ at the edges; `Unmap` is handled here via
//! `Ipv6Addr::to_ipv4_mapped`.
//! UNCERTAIN: `crate::values` does not specify Go's `placeholder`/`tag`,
//! so no tag format is invented here. `shaped` exists only as
//! `shaped_with`, taking Go's `placeholder` as a fallback callback, and
//! `stand_in` wraps any such `put`. Go's `Options.put()` corresponds to
//! `stand_in(placeholder)` or `stand_in(|kind, v| shaped_with(kind, v, placeholder))`.

use std::collections::HashMap;
use std::net::IpAddr;

use crate::engine::Span;
use crate::known::kind_cats;
use crate::predicates::{hmac_sha256, lower_ascii, split_name};
use crate::values::{
    key, known_add, make_room, shapes_entries, shapes_write, touch, values_read, values_write,
};

// A key can go to the vendor as a made-up key of its own form instead of
// a placeholder (Options.Shape): sk_w3axCByTQgK1Px… as sk_hYQWRBFmdHNI…,
// with the same prefix, length and separators and the same kind of
// character in each place. An agent's or a tool's check of a key's form
// passes, and the model has no placeholder to remark on (Charles Cao on X).
// It is made from the placeholder key as a placeholder is, so one key goes
// as the same made-up one every turn and a vendor's cache still matches,
// and it comes back as it was wherever the vendor writes it.
//
// Only a secret's kind, of minShape characters or more with minRandom of
// them made up (not its prefix or separators), and only letters, digits,
// '-', '_' and '.': a made-up key like that is in no other text by chance,
// and it needs no escaping in JSON. Anything else goes as a placeholder
// still. 16 left a short key such as sk_abcdefg a placeholder, which read
// as the setting not working.

const MIN_SHAPE: usize = 8;
const MIN_RANDOM: usize = 6;

// The Go package variable `shapes` (made-up keys in values, with their
// kinds, guarded by mu) is owned by `crate::values` here: `shapes_write`,
// `shapes_entries` and the per-key `values_read` stand in for it.

// keyPrefixes name a key's kind across more than one part, and are kept as
// they are; keyHead keeps one part of a few letters.
const KEY_PREFIXES: &[&str] = &[
    "sk-ant-api03-",
    "sk-ant-oat01-",
    "sk-ant-admin01-",
    "sk-proj-",
    "sk-svcacct-",
    "sk-or-v1-",
    "github_pat_",
];

// keyHead is the start of v that names its kind and stays as it is: one of
// keyPrefixes, or up to four letters and the '-' or '_' after them (sk-,
// ghp_, xoxb-), or AWS's AKIA and ASIA. A head without its separator could
// be the key's own random letters, which stay with the user.
fn key_head(v: &str) -> &str {
    for &p in KEY_PREFIXES {
        if v.starts_with(p) {
            return p;
        }
    }
    if v.starts_with("AKIA") || v.starts_with("ASIA") {
        return &v[..4];
    }
    let bytes = v.as_bytes();
    // Go: for i := 0; i < len(v) && i <= 4; i++
    for i in 0..bytes.len().min(5) {
        let c = bytes[i];
        if (c == b'-' || c == b'_') && i > 0 {
            return &v[..i + 1];
        }
        if !c.is_ascii_alphabetic() {
            break;
        }
    }
    ""
}

// namedValue/splitName: ported once in predicates.rs (`split_name`, with
// the regexp text `^[A-Za-z_][A-Za-z0-9_.-]*[ \t]*[=:][ \t]*()` kept
// byte-for-byte there); this file uses it directly.

fn shape_byte(c: u8) -> bool {
    (b'a'..=b'z').contains(&c)
        || (b'A'..=b'Z').contains(&c)
        || (b'0'..=b'9').contains(&c)
        || c == b'-'
        || c == b'_'
        || c == b'.'
}

// shapeOf is the made-up key v of kind goes as, if it may go as one.
// Go returns (f, f != v); Some(f) here carries only the ok case, which is
// all either caller (shaped, Preview) reads.
pub fn shape_of(kind: &str, v: &str) -> Option<String> {
    if kind_cats().contains_key(kind) || kind == "TERM" || v.len() < MIN_SHAPE {
        return None;
    }
    let head = key_head(v);
    if head.is_empty() && !v.bytes().any(|c| c.is_ascii_digit()) {
        // a word, not a key: one the model took for a secret went as a
        // made-up word (Illuminate as Zedxkjcbko), which the agent read as
        // a name, not as something masked (#7973). A key with no head of a
        // kind (a hex key, a password with its digits) keeps its form.
        return None;
    }
    if !v.bytes().all(shape_byte) {
        return None;
    }
    let rest = &v[head.len()..];
    // a hex key's characters are any hex digit, of the case it has
    let mut hex_lower = true;
    let mut hex_upper = true;
    for &c in rest.as_bytes() {
        match c {
            b'0'..=b'9' | b'-' | b'_' | b'.' => {}
            b'a'..=b'f' => hex_upper = false,
            b'A'..=b'F' => hex_lower = false,
            _ => {
                hex_lower = false;
                hex_upper = false;
            }
        }
    }
    let seed = hmac_sha256(&key(), format!("shape\0{kind}\0{v}").as_bytes());
    let mut stream: Vec<u8> = Vec::new();
    let mut n: u64 = 0;
    let mut next = |k: usize| -> u8 {
        if stream.is_empty() {
            // Go: binary.BigEndian.PutUint64(c[:], uint64(n)); n++
            let c = n.to_be_bytes();
            n += 1;
            stream = hmac_sha256(&seed, &c).to_vec();
        }
        let b = stream.remove(0);
        // Go: b % byte(k). k is a character-set length (10, 16 or 26), so
        // the byte(k) conversion never truncates (k stays below 256).
        b % (k as u8)
    };
    const UPPER: &str = "ABCDEFGHIJKLMNOPQRSTUVWXYZ";
    const LOWER: &str = "abcdefghijklmnopqrstuvwxyz";
    const DIGIT: &str = "0123456789";
    let mut out = head.as_bytes().to_vec();
    let mut made = 0usize;
    for &c in rest.as_bytes() {
        let set = match c {
            b'-' | b'_' | b'.' => "",
            _ if hex_lower => "0123456789abcdef",
            _ if hex_upper => "0123456789ABCDEF",
            b'A'..=b'Z' => UPPER,
            b'a'..=b'z' => LOWER,
            _ => DIGIT,
        };
        if set.is_empty() {
            out.push(c);
            continue;
        }
        made += 1;
        out.push(set.as_bytes()[usize::from(next(set.len()))]);
    }
    if made < MIN_RANDOM {
        return None;
    }
    let f = String::from_utf8(out).expect("a made-up key is ASCII");
    if f != v { Some(f) } else { None }
}

// shaped is put for Options.Shape: v as a made-up key of its form where it
// may go as one, else as its placeholder. `placeholder` is Go's
// `placeholder` passed in as the fallback (see the header's UNCERTAIN).
pub fn shaped_with<F>(kind: &str, v: &str, placeholder: F) -> String
where
    F: Fn(&str, &str) -> String,
{
    let (name, k) = split_name(v);
    let Some(f) = shape_of(kind, k) else {
        return placeholder(kind, v);
    };
    // UNCERTAIN: Go does this whole check-and-write under one mu.Lock;
    // the split interface expresses it only step by step.
    let have = values_read(&f);
    if have.is_none() {
        make_room();
        values_write(f.clone(), k.to_string(), kind);
        shapes_write(f.clone(), kind);
        known_add(&f, k);
    }
    touch(&f);
    if have.as_deref().is_some_and(|have| have != k) {
        // another value's made-up key, which nothing ever is by chance
        return placeholder(kind, v);
    }
    format!("{name}{f}")
}

// restoreShapes puts back each made-up key in s, counting it in put
// where put isn't nil; called with mu held for reading. A made-up key
// needs no escaping, nor does the value it stands for. An address's
// stand-in is put back only where it is a whole name: public-ip-kvxqmrtz
// is no part of public-ip-kvxqmrtzab or my-public-ip-kvxqmrtz.
//
// A user name's and an address's stand-ins are put back in any case
// (foldStandIn). A model takes a made-up login name for the user's own
// name and writes it as one: "Hi Qmzvkrta," or "作者：Qmzvkrta", which
// came back to the user as letters that are no one's (yapechan on
// Discord: a name was put back as garbage, with no braces). A host's name
// is the same in any case too. Eight made-up letters are in no other text
// by chance in any case, as a placeholder's 8 of its hash are not
// (canonical). A key's made-up form is put back only as written: a key's
// case is part of it.
pub fn restore_shapes(s: &str, mut put: Option<&mut HashMap<String, usize>>) -> String {
    // UNCERTAIN: sorted for determinism (see the header). Go's map order
    // is random; pass 1's simultaneous replacement can only differ where
    // two stand-ins overlap in s, and pass 2 where one stand-in's value
    // held another fold stand-in, cases Go itself leaves unordered.
    let mut entries = shapes_entries();
    entries.sort();
    if entries.is_empty() || s.is_empty() {
        return s.to_string();
    }
    // Pass 1: the non-fold stand-ins, replaced at once (Go's
    // strings.NewReplacer): a value put back is not read again for
    // another stand-in, as a sequential ReplaceAll of each would.
    // Counts are of s as it came, as Go counts before replacing.
    let mut has_fold = false;
    let mut pairs: Vec<(String, String)> = Vec::new();
    for (f, kind) in &entries {
        if fold_stand_in(kind) {
            has_fold = true;
            continue;
        }
        if put.is_some() {
            let n = s.matches(f.as_str()).count();
            if n == 0 {
                continue;
            }
            if let Some(put) = put.as_deref_mut() {
                *put.entry(f.clone()).or_insert(0) += n;
            }
        } else if !s.contains(f.as_str()) {
            continue;
        }
        pairs.push((f.clone(), values_read(f).unwrap_or_default()));
    }
    let mut s = if pairs.is_empty() {
        s.to_string()
    } else {
        replace_simultaneous(s, &pairs)
    };
    if !has_fold {
        return s;
    }
    // Pass 2: case-folded stand-ins (USERNAME, IP), each in turn,
    // recomputing lower_ascii only when one actually changed s.
    let mut lower = String::new();
    let mut stale = true;
    for (f, kind) in &entries {
        if !fold_stand_in(kind) {
            continue;
        }
        if stale {
            lower = lower_ascii(&s);
            stale = false;
        }
        if !lower.contains(f.as_str()) {
            continue;
        }
        let whole: Option<fn(&str, usize, usize) -> bool> =
            if kind == "IP" { Some(whole_addr) } else { None };
        let v = values_read(f).unwrap_or_default();
        let out = replace_stand_in(&s, &lower, f, &v, put.as_deref_mut(), whole);
        if out != s {
            s = out;
            stale = true;
        }
    }
    s
}

/// Go's `strings.NewReplacer(pairs...).Replace(s)`: left to right, at
/// each place the first pair that matches there wins, and what it puts
/// there is not read again.
fn replace_simultaneous(s: &str, pairs: &[(String, String)]) -> String {
    let bytes = s.as_bytes();
    let mut first = [false; 256];
    for (f, _) in pairs {
        if let Some(&c) = f.as_bytes().first() {
            first[c as usize] = true;
        }
    }
    let mut out: Vec<u8> = Vec::with_capacity(s.len());
    let mut i = 0;
    while i < bytes.len() {
        let mut matched = false;
        if first[bytes[i] as usize] {
            for (f, v) in pairs {
                if !f.is_empty() && bytes[i..].starts_with(f.as_bytes()) {
                    out.extend_from_slice(v.as_bytes());
                    i += f.len();
                    matched = true;
                    break;
                }
            }
        }
        if !matched {
            out.push(bytes[i]);
            i += 1;
        }
    }
    String::from_utf8(out).unwrap_or_else(|e| String::from_utf8_lossy(e.as_bytes()).into_owned())
}

// foldStandIn says a made-up key of kind is a stand-in of lowercase
// letters (standInOf, ipStandIns), found in any case.
fn fold_stand_in(kind: &str) -> bool {
    kind == "USERNAME" || kind == "IP"
}

// wholeAddr says s[a:z], an address's stand-in, is a whole name: not
// where a letter, a digit, '-' or '_' is against it, or a dot before it
// or before a letter or digit after it, which make it a piece of another
// name (public-ip-kvxqmrtz.lan); a port, a path or a full stop may
// follow it. All indexes are byte indexes, as in Go.
fn whole_addr(s: &str, a: usize, z: usize) -> bool {
    let bytes = s.as_bytes();
    !((a > 0 && (name_byte(bytes[a - 1]) || bytes[a - 1] == b'.'))
        || z < bytes.len() && name_byte(bytes[z])
        || z + 1 < bytes.len() && bytes[z] == b'.' && name_byte(bytes[z + 1]))
}

// replaceStandIn is s with each stand-in f in it, in any case (found in
// lower, lowerASCII(s)), put back as v where whole says it may be
// (anywhere with whole nil), counted in put where put isn't nil.
fn replace_stand_in(
    s: &str,
    lower: &str,
    f: &str,
    v: &str,
    mut put: Option<&mut HashMap<String, usize>>,
    whole: Option<fn(&str, usize, usize) -> bool>,
) -> String {
    let mut b = String::new();
    let mut last = 0usize;
    let mut i = 0usize;
    loop {
        let Some(j) = lower[i..].find(f) else {
            break;
        };
        let a = i + j;
        let z = a + f.len();
        i = a + 1;
        if whole.is_some_and(|whole| !whole(s, a, z)) {
            continue;
        }
        b.push_str(&s[last..a]);
        b.push_str(v);
        last = z;
        i = z;
        if let Some(put) = put.as_deref_mut() {
            *put.entry(f.to_string()).or_insert(0) += 1;
        }
    }
    if last == 0 {
        return s.to_string();
    }
    b.push_str(&s[last..]);
    b
}

// nameByte says c may be part of a host's name beside a stand-in: a
// letter, a digit, '-' or '_'.
fn name_byte(c: u8) -> bool {
    (b'0'..=b'9').contains(&c)
        || (b'a'..=b'z').contains(&c)
        || (b'A'..=b'Z').contains(&c)
        || c == b'-'
        || c == b'_'
}

// shapeTail is how much of the end of s may be the start of a made-up
// key, which the next piece of a stream goes on with: the longest end of s
// that one of them starts with, after the last whole one in s. A key that
// ends as one starts (…sqZs, sk_…) has come whole, and is put back whole.
//
// Map iteration order cannot change the result: `whole` and `best` are
// both max aggregations over independent per-shape candidates, and the
// inner break only ends one shape's own length scan. No sort is needed.
pub fn shape_tail(s: &str) -> usize {
    // UNCERTAIN: Go holds mu.RLock for the whole scan; here the entries
    // are one snapshot read instead.
    let lower = lower_ascii(s);
    let entries = shapes_entries();
    let mut whole = 0usize;
    for (f, kind) in &entries {
        let mut i = s.rfind(f.as_str());
        if fold_stand_in(kind) {
            i = lower.rfind(f.as_str());
        }
        if let Some(i) = i {
            whole = whole.max(i + f.len());
        }
    }
    let mut best = 0usize;
    for (f, kind) in &entries {
        // Go: for k := min(len(f)-1, len(s)-whole); k > best; k--.
        // whole <= len(s) always (it is the end of a match in s/lower).
        let mut k = (f.len() - 1).min(s.len() - whole);
        while k > best {
            if s.ends_with(&f[..k]) || fold_stand_in(kind) && lower.ends_with(&f[..k]) {
                best = k;
                break;
            }
            k -= 1;
        }
    }
    best
}

// hasShapes says some made-up key is in b. With none made, as while
// Options.Shape is off, a whole reply isn't copied to find out.
// b stays bytes, as Go's string(b) conversion is byte-preserving even for
// invalid UTF-8; every made-up key is ASCII, so byte search is exact.
pub fn has_shapes(b: &[u8]) -> bool {
    // UNCERTAIN: Go holds mu.RLock; here one snapshot read replaces it.
    let entries = shapes_entries();
    if entries.is_empty() {
        return false;
    }
    let mut lower: Option<Vec<u8>> = None;
    for (f, kind) in entries {
        if contains_bytes(b, f.as_bytes()) {
            return true;
        }
        if fold_stand_in(&kind) {
            let lower = lower.get_or_insert_with(|| lower_ascii_bytes(b));
            if contains_bytes(lower, f.as_bytes()) {
                return true;
            }
        }
    }
    false
}

// outsideShapes is found without what lies in a made-up key already in s,
// as a placeholder's inside is left alone: a key that came back unrestored
// is not masked again as a key of its own.
pub fn outside_shapes(s: &str, mut found: Vec<Span>) -> Vec<Span> {
    // UNCERTAIN: Go holds mu.RLock; here one snapshot read replaces it.
    // Sorted for determinism only: each pass is a retain (Go
    // slices.DeleteFunc), so the result is their conjunction and order
    // cannot change it.
    let lower = lower_ascii(s);
    let mut entries = shapes_entries();
    entries.sort();
    for (f, kind) in entries {
        let text = if fold_stand_in(&kind) {
            lower.as_str()
        } else {
            s
        };
        let mut i = 0usize;
        loop {
            let Some(a) = text[i..].find(&f) else {
                break;
            };
            let a = i + a;
            let z = a + f.len();
            found.retain(|x| !(x.start < z && x.end > a));
            i = z;
        }
    }
    found
}

// A user name goes to the vendor as a made-up name, not a placeholder:
// C:\Users\eerttreeeert as C:\Users\qmzvkrta, never C:\Users\{{USERNAME_…}}.
// A path with braces in it reads as a template's or a temporary folder's,
// and an agent on mimo-v2.6-flash took the user's home for a temporary
// folder and set out to delete it (eerttreeeert on X, 10-28). A made-up
// name keeps the path a home folder's, which is what it is, and still
// tells the vendor nothing of the user. It is made from the name as a
// made-up key is (shapeOf), so it is the same every turn and a vendor's
// cache still matches, and it is put back wherever the vendor writes it
// (restoreShapes), in a tool call's path too. Only USERNAME's: what the
// user chose to mask (their words) goes as they chose.

// standInLen is a made-up name's length: eight lowercase letters, which
// read as a login name and are in no other text by chance.
const STAND_IN_LEN: usize = 8;

// standInOf is the made-up name the user name v goes as.
pub fn stand_in_of(v: &str) -> String {
    let sum = hmac_sha256(&key(), format!("user\0{v}").as_bytes());
    let mut out = String::with_capacity(STAND_IN_LEN);
    for i in 0..STAND_IN_LEN {
        out.push((b'a' + sum[i] % 26) as char);
    }
    out
}

// A public IP address goes to the vendor as a host's name that says what
// the address is, public-ip- and eight lowercase letters
// (public-ip-kvxqmrtz), not {{IP_…}} and not another address. Told "my
// server is {{IP_…}}, ssh in", models asked the user for the real address
// or searched ~/.ssh and the environment for it (0x0_air on X, 10-28).
// Told an address from the documentation ranges (192.0.2.0/24 and the
// like), they ran ssh, but every model knows those ranges: asked why ssh
// to it timed out, deepseek-v4-pro, kimi-k3, gpt-6-luna and
// claude-sonnet-5-5 told the user they had an example address and not
// their server's, and a 192.0.2. address read to the user as one on their
// own network (akic404 on Discord, 10-31: 公网 IP 被脱敏成内网 IP). Told
// public-ip-kvxqmrtz, the same five models ran ssh root@public-ip-kvxqmrtz
// at once, which comes back as the real address in the tool call, and
// took it for the public address it is when asked what was wrong. A name
// with no dot in it is no one's on the internet, so a stand-in the vendor
// tries itself reaches nobody. The same address gets the same stand-in
// every turn while magpie runs, and two addresses never share one; it is
// put back only as a whole name (wholeAddr).

// ipStandInHead starts every address's stand-in, and ipStandInLen
// letters follow it.
const IP_STAND_IN_HEAD: &str = "public-ip-";
const IP_STAND_IN_LEN: usize = 8;

// Go's netip.Addr.Unmap: an IPv4-mapped IPv6 address becomes its IPv4 one.
fn unmap_ip(addr: IpAddr) -> IpAddr {
    match addr {
        IpAddr::V6(v6) => v6
            .to_ipv4_mapped()
            .map(IpAddr::V4)
            .unwrap_or(IpAddr::V6(v6)),
        other => other,
    }
}

// ipStandIns are the stand-ins the address v may go as, in the order
// they are tried: n of them, the i-th made by at(i), with nothing locked,
// so it may be called with mu held. False where v is no address.
// Here: Some((at, 8)), or None where v is no address.
pub fn ip_stand_ins(v: &str) -> Option<(impl Fn(usize) -> String, usize)> {
    let Ok(a) = v.parse::<IpAddr>() else {
        return None;
    };
    // UNCERTAIN: netip vs std parsing/formatting differences (header).
    let a = unmap_ip(a).to_string();
    let k = key();
    Some((
        move |i: usize| {
            let mut data = format!("ip\0{a}").into_bytes();
            // Go: binary.BigEndian.PutUint64(c[:], uint64(i))
            data.extend_from_slice(&(i as u64).to_be_bytes());
            let sum = hmac_sha256(&k, &data);
            let mut out = String::from(IP_STAND_IN_HEAD);
            for j in 0..IP_STAND_IN_LEN {
                out.push((b'a' + sum[j] % 26) as char);
            }
            out
        },
        8,
    ))
}

// ipStandIn is the stand-in the address v goes as, kept to be put back as
// a made-up key is: the one it went as before, or the first that is no
// other value's. False where v is no address or every one is taken.
pub fn ip_stand_in(v: &str) -> Option<String> {
    let (at, n) = ip_stand_ins(v)?;
    // UNCERTAIN: Go holds mu.Lock across the whole candidate scan and the
    // write; the split interface expresses it only step by step.
    let mut free: Option<String> = None;
    for i in 0..n {
        let f = at(i);
        match values_read(&f) {
            Some(have) if have == v => {
                touch(&f);
                return Some(f);
            }
            Some(_) => {}
            None => {
                if free.is_none() {
                    free = Some(f);
                }
            }
        }
    }
    let free = free?;
    make_room();
    values_write(free.clone(), v.to_string(), "IP");
    shapes_write(free.clone(), "IP");
    known_add(&free, v);
    touch(&free);
    Some(free)
}

// standIn is put with a user name sent as its made-up name and an IP
// address as a public-ip- name, each kept to be put back as a made-up
// key is; put's own where that name is another value's already.
// This is the concise public API: wrap Go's `placeholder` directly, or
// `|kind, v| shaped_with(kind, v, placeholder)` for Options.Shape.
pub fn stand_in<P>(put: P) -> impl Fn(&str, &str) -> String
where
    P: Fn(&str, &str) -> String,
{
    move |kind, v| {
        if kind == "IP" {
            if let Some(f) = ip_stand_in(v) {
                return f;
            }
            return put(kind, v);
        }
        if kind != "USERNAME" {
            return put(kind, v);
        }
        let f = stand_in_of(v);
        if f == v {
            return put(kind, v);
        }
        // UNCERTAIN: Go does this whole check-and-write under one
        // mu.Lock; the split interface expresses it only step by step.
        let have = values_read(&f);
        if have.is_none() {
            make_room();
            values_write(f.clone(), v.to_string(), kind);
            shapes_write(f.clone(), kind);
            known_add(&f, v);
        }
        touch(&f);
        if have.as_deref().is_some_and(|have| have != v) {
            return put(kind, v);
        }
        f
    }
}

// Byte-preserving helpers for has_shapes (Go's string(b) keeps arbitrary
// bytes; every stand-in f is ASCII).

fn contains_bytes(haystack: &[u8], needle: &[u8]) -> bool {
    if needle.is_empty() {
        return true;
    }
    haystack.windows(needle.len()).any(|part| part == needle)
}

fn lower_ascii_bytes(b: &[u8]) -> Vec<u8> {
    b.iter().map(|c| c.to_ascii_lowercase()).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn simultaneous_replace_does_not_cascade() {
        // The first pair's value holds the second pair's stand-in; Go's
        // NewReplacer does not read it again.
        let pairs = vec![
            ("fake-one".to_string(), "real fake-two".to_string()),
            ("fake-two".to_string(), "real-two".to_string()),
        ];
        assert_eq!(
            replace_simultaneous("fake-one fake-two", &pairs),
            "real fake-two real-two"
        );
        // At one place the first matching pair wins.
        let pairs = vec![
            ("fake".to_string(), "short".to_string()),
            ("fake-one".to_string(), "long".to_string()),
        ];
        assert_eq!(replace_simultaneous("fake-one", &pairs), "short-one");
    }
}
