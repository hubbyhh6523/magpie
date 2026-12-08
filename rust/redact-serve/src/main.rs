//! redact-serve: sidecar for the Rust port of internal/redact.
//!
//! A long-running stdio service with the pf-serve style frame protocol:
//! each frame is a little-endian u32 length followed by that many bytes of
//! JSON. A request is {"fn": name, "args": [...]}, or {"batch": [...]} to
//! run several calls in one round trip; the answer is {"ok": result} or
//! {"error": text}. The first frame a client sends is
//! {"hello": {"version": 1}}; the server answers it and closes the
//! connection when the version does not match.

use std::io::{self, BufReader, BufWriter, Read, Write};
use std::process::ExitCode;

use redact_rs::port;
use serde_json::{Value, json};

const PROTOCOL_VERSION: u32 = 1;
const MAX_FRAME: usize = 64 << 20;

fn arg_str(args: &[Value], i: usize) -> Result<String, String> {
    args.get(i)
        .and_then(|v| v.as_str().map(str::to_owned))
        .ok_or_else(|| format!("argument {i}: expected a string"))
}

fn call(fn_name: &str, args: Vec<Value>) -> Result<Value, String> {
    match fn_name {
        "RuleKind" => port::rule_kind(arg_str(&args, 0)?).map(Value::String),
        "KindName" => port::kind_name(arg_str(&args, 0)?).map(Value::Bool),
        "HasPlaceholder" => port::has_placeholder(arg_str(&args, 0)?).map(Value::Bool),
        "SecretName" => port::secret_name(arg_str(&args, 0)?).map(Value::Bool),
        "SecretHeader" => port::secret_header(arg_str(&args, 0)?).map(Value::Bool),
        "Hint" => port::hint(arg_str(&args, 0)?, arg_str(&args, 1)?),
        "CheckRules" => {
            let rules = match args.first() {
                Some(Value::Null) | None => Vec::new(),
                Some(Value::Array(a)) => a.clone(),
                Some(_) => return Err("argument 0: expected a list".into()),
            };
            port::check_rules(rules)
        }
        _ => Err(format!("unknown function {fn_name}")),
    }
}

fn call_result(fn_name: &str, args: Vec<Value>) -> Value {
    match call(fn_name, args) {
        Ok(v) => json!({"ok": v}),
        Err(e) => json!({"error": e}),
    }
}

fn respond(req: &Value) -> Value {
    if let Some(batch) = req.get("batch").and_then(Value::as_array) {
        let out: Vec<Value> = batch
            .iter()
            .map(|b| {
                let fn_name = b.get("fn").and_then(Value::as_str).unwrap_or("");
                let args = b
                    .get("args")
                    .and_then(Value::as_array)
                    .cloned()
                    .unwrap_or_default();
                call_result(fn_name, args)
            })
            .collect();
        return json!({"batch": out});
    }
    let fn_name = req.get("fn").and_then(Value::as_str).unwrap_or("");
    let args = req
        .get("args")
        .and_then(Value::as_array)
        .cloned()
        .unwrap_or_default();
    call_result(fn_name, args)
}

fn read_frame(r: &mut impl Read) -> io::Result<Option<Vec<u8>>> {
    let mut len_buf = [0u8; 4];
    match r.read_exact(&mut len_buf) {
        Ok(()) => {}
        Err(e) if e.kind() == io::ErrorKind::UnexpectedEof => return Ok(None),
        Err(e) => return Err(e),
    }
    let len = u32::from_le_bytes(len_buf) as usize;
    if len > MAX_FRAME {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("frame of {len} bytes exceeds the {MAX_FRAME} byte bound"),
        ));
    }
    let mut buf = vec![0u8; len];
    r.read_exact(&mut buf)?;
    Ok(Some(buf))
}

fn write_frame(w: &mut impl Write, payload: &[u8]) -> io::Result<()> {
    w.write_all(&(payload.len() as u32).to_le_bytes())?;
    w.write_all(payload)?;
    w.flush()
}

fn functions() -> Value {
    json!([
        "RuleKind",
        "KindName",
        "HasPlaceholder",
        "SecretName",
        "SecretHeader",
        "Hint",
        "CheckRules"
    ])
}

fn run() -> io::Result<u8> {
    let stdin = io::stdin();
    let stdout = io::stdout();
    let mut r = BufReader::new(stdin.lock());
    let mut w = BufWriter::new(stdout.lock());

    let hello = match read_frame(&mut r)? {
        Some(f) => f,
        None => return Ok(1),
    };
    let hello: Value = serde_json::from_slice(&hello)
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
    let version = hello
        .get("hello")
        .and_then(|h| h.get("version"))
        .and_then(Value::as_u64);
    match version {
        Some(v) if v as u32 == PROTOCOL_VERSION => {
            let answer = json!({"hello": {"version": PROTOCOL_VERSION, "functions": functions()}});
            write_frame(&mut w, &serde_json::to_vec(&answer).expect("json"))?;
        }
        _ => {
            let answer = json!({"error": format!(
                "protocol mismatch: redact-serve speaks version {PROTOCOL_VERSION}"
            )});
            let _ = write_frame(&mut w, &serde_json::to_vec(&answer).unwrap_or_default());
            return Ok(1);
        }
    }

    while let Some(frame) = read_frame(&mut r)? {
        let req: Value = serde_json::from_slice(&frame)
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
        let answer = respond(&req);
        write_frame(&mut w, &serde_json::to_vec(&answer).expect("json"))?;
    }
    Ok(0)
}

fn main() -> ExitCode {
    match run() {
        Ok(code) => ExitCode::from(code),
        Err(e) => {
            eprintln!("redact-serve: {e}");
            ExitCode::from(1)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn dispatch_and_batch() {
        let out = call("RuleKind", vec![json!("api key")]).unwrap();
        assert_eq!(out, json!("API_KEY"));
        let req = json!({"batch": [
            {"fn": "SecretHeader", "args": ["Authorization"]},
            {"fn": "KindName", "args": ["bad kind!"]}
        ]});
        let answer = respond(&req);
        assert_eq!(
            answer,
            json!({"batch": [{"ok": true}, {"ok": false}]})
        );
    }

    #[test]
    fn frames() {
        let payload = serde_json::to_vec(&json!({"fn": "KindName", "args": ["X"]})).unwrap();
        let mut wire = Vec::new();
        write_frame(&mut wire, &payload).unwrap();
        let mut r: &[u8] = &wire;
        let got = read_frame(&mut r).unwrap().unwrap();
        assert_eq!(got, payload);
        assert!(read_frame(&mut r).unwrap().is_none());
    }
}
