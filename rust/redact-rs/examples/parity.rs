use std::io::{self, BufRead, Write};

use redact_rs::engine::{Options, mask};
use redact_rs::jsonwalk::{mask_json, restore_json, restore_text};
use redact_rs::scrub::{scrub, scrub_header};
use serde_json::{Value, json};

fn main() {
    redact_rs::values::set_key(b"0123456789abcdefghijklmnopqrstuv".to_vec());
    let o = Options {
        secrets: true,
        personal: true,
        ..Default::default()
    };
    let stdin = io::stdin();
    let mut w = io::BufWriter::new(io::stdout().lock());
    for line in stdin.lock().lines() {
        let line = line.unwrap();
        if line.trim().is_empty() {
            continue;
        }
        let v: Value = match serde_json::from_str(&line) {
            Ok(v) => v,
            Err(_) => continue,
        };
        let input = v.get("in").and_then(Value::as_str).unwrap_or("");
        let (masked, n, _h) = mask(input, &o);
        let restored = restore_text(&masked, false);
        let scr = scrub(input);
        let sh = scrub_header("Authorization", input);
        let (jm, jn, jr) = if serde_json::from_str::<Value>(input).is_ok() {
            let (mb, nn, _hits) = mask_json(input.as_bytes(), &o);
            let mbs = String::from_utf8_lossy(&mb).into_owned();
            let jrs = String::from_utf8_lossy(&restore_json(&mb)).into_owned();
            (Value::String(mbs), Value::from(nn), Value::String(jrs))
        } else {
            (Value::Null, Value::from(0), Value::Null)
        };
        let rec = json!({
            "in": input, "masked": masked, "n": n, "restored": restored,
            "scrub": scr, "scrubh": sh, "jm": jm, "jn": jn, "jr": jr,
        });
        writeln!(w, "{}", serde_json::to_string(&rec).unwrap()).unwrap();
    }
}
