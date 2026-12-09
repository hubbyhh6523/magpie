//! Go's regexp is RE2 with ASCII semantics for `\d`, `\s`, `\w` and `\b`;
//! Rust's `regex` gives them Unicode semantics by default. `go_ascii`
//! rewrites those escapes to the ASCII classes Go means, leaving everything
//! else (including a literal `\b` inside a class, which is a backspace) as
//! it is. `go_regex` compiles the rewritten pattern, returning the same
//! `Result` shape `Regex::new` does so `.unwrap()`/`.expect()` call sites
//! need no change.

use regex::Regex;

/// Lower the ASCII escapes of a Go pattern to explicit classes. `\d` is
/// `[0-9]`, `\s` is `[\t\n\f\r ]`, `\w` is `[0-9A-Za-z_]`, and `\b` is an
/// ASCII word boundary (a `\b` inside a class stays a backspace).
pub fn go_ascii(p: &str) -> String {
    let b = p.as_bytes();
    let mut out: Vec<u8> = Vec::with_capacity(p.len());
    let mut i = 0;
    let mut in_class = false;
    while i < b.len() {
        let c = b[i];
        if c == b'\\' && i + 1 < b.len() {
            let n = b[i + 1];
            match n {
                b'd' => out.extend_from_slice(if in_class { b"0-9" } else { b"[0-9]" }),
                b'w' => out.extend_from_slice(if in_class {
                    b"0-9A-Za-z_"
                } else {
                    b"[0-9A-Za-z_]"
                }),
                b's' => out.extend_from_slice(if in_class {
                    b"\\t\\n\\f\\r "
                } else {
                    b"[\\t\\n\\f\\r ]"
                }),
                // Inside a class a negated escape (`[\s\S]` for any
                // character) cannot become `^...`: `^` there is a literal.
                // Rust's own `\S`/`\W`/`\D`/`\b` stay right inside a class.
                b'D' if !in_class => out.extend_from_slice(b"[^0-9]"),
                b'W' if !in_class => out.extend_from_slice(b"[^0-9A-Za-z_]"),
                b'S' if !in_class => out.extend_from_slice(b"[^\\t\\n\\f\\r ]"),
                b'b' if !in_class => out.extend_from_slice(b"(?-u:\\b)"),
                b'B' if !in_class => out.extend_from_slice(b"(?-u:\\B)"),
                _ => {
                    out.push(b'\\');
                    out.push(n);
                }
            }
            i += 2;
            continue;
        }
        if c == b'[' {
            in_class = true;
        } else if c == b']' {
            in_class = false;
        }
        out.push(c);
        i += 1;
    }
    // The rewrite only inserts ASCII bytes into a valid UTF-8 pattern, so
    // this is still valid UTF-8.
    String::from_utf8(out).unwrap_or_else(|e| String::from_utf8_lossy(e.as_bytes()).into_owned())
}

/// Compile a Go pattern with its ASCII escapes lowered, as `Regex::new`.
/// Compiled patterns are kept: the predicates ask for the same ones on
/// every call, and compiling them each time cost more than matching.
pub fn go_regex(p: &str) -> Result<Regex, regex::Error> {
    use std::collections::HashMap;
    use std::sync::{LazyLock, Mutex};
    static CACHE: LazyLock<Mutex<HashMap<String, Regex>>> =
        LazyLock::new(|| Mutex::new(HashMap::new()));
    if let Ok(cache) = CACHE.lock() {
        if let Some(re) = cache.get(p) {
            return Ok(re.clone());
        }
    }
    let re = Regex::new(&go_ascii(p))?;
    if let Ok(mut cache) = CACHE.lock() {
        cache.entry(p.to_string()).or_insert_with(|| re.clone());
    }
    Ok(re)
}
