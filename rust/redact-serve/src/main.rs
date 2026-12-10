//! redact-serve: sidecar for the Rust port of internal/redact.
//!
//! A long-running stdio service with the pf-serve style frame protocol:
//! each frame is a little-endian u32 length followed by that many bytes of
//! JSON. A request is {"fn": name, "args": [...]}, or {"batch": [...]} to
//! run several calls in one round trip; the answer is {"ok": result} or
//! {"error": text}. The first frame a client sends is
//! {"hello": {"version": 1}}; the server answers it and closes the
//! connection when the version does not match.

use std::collections::HashMap;
use std::io::{self, BufReader, BufWriter, Read, Write};
use std::net::{TcpListener, TcpStream};
use std::process::ExitCode;
use std::thread;

use redact_rs::engine::{mask, preview, Options};
use redact_rs::{jsonwalk, known, port, predicates, scrub, values};
use serde_json::{json, Value};

const PROTOCOL_VERSION: u32 = 2;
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
        "Mask" => {
            let o = arg_options(&args, 1)?;
            let (masked, n, hits) = mask(&arg_str(&args, 0)?, &o);
            let hj: Vec<Value> = hits
                .iter()
                .map(|h| json!({"kind": h.kind, "by": h.by, "placeholder": h.placeholder, "action": h.action, "head": h.head, "len": h.len}))
                .collect();
            Ok(json!({"masked": masked, "n": n, "hits": hj}))
        }
        "Preview" => {
            let o = arg_options(&args, 1)?;
            let (out, hits) = preview(&arg_str(&args, 0)?, &o);
            let hj: Vec<Value> = hits
                .iter()
                .map(|h| json!({"kind": h.kind, "by": h.by, "placeholder": h.placeholder, "action": h.action, "head": h.head, "len": h.len}))
                .collect();
            Ok(json!({"out": out, "hits": hj}))
        }
        "MaskJSON" => {
            let o = arg_options(&args, 1)?;
            let body = arg_bytes(&args, 0)?;
            let (b, n, hits) = jsonwalk::mask_json(&body, &o);
            let hj: Vec<Value> = hits
                .iter()
                .map(|h| json!({"kind": h.kind, "by": h.by, "placeholder": h.placeholder, "action": h.action, "head": h.head, "len": h.len}))
                .collect();
            Ok(json!({"body": b, "n": n, "hits": hj}))
        }
        "Restore" => Ok(Value::String(jsonwalk::restore_text(
            &arg_str(&args, 0)?,
            args.get(1).and_then(Value::as_bool).unwrap_or(false),
        ))),
        "RestoreJSON" => {
            let body = arg_bytes(&args, 0)?;
            Ok(json!({"body": jsonwalk::restore_json(&body)}))
        }
        "Value" => match values::values_read(&arg_str(&args, 0)?) {
            Some(v) => Ok(json!({"value": v, "ok": true})),
            None => Ok(json!({"value": "", "ok": false})),
        },
        "Scrub" => {
            arg_now(&args, 1);
            Ok(Value::String(scrub::scrub(&arg_str(&args, 0)?)))
        }
        "ScrubJSON" => {
            arg_now(&args, 1);
            let body = arg_bytes(&args, 0)?;
            Ok(json!({"body": scrub::scrub_json(&body)}))
        }
        "ScrubHeader" => {
            arg_now(&args, 2);
            Ok(Value::String(scrub::scrub_header(
                &arg_str(&args, 0)?,
                &arg_str(&args, 1)?,
            )))
        }
        "SetKey" => {
            values::set_key(arg_bytes(&args, 0)?);
            Ok(json!({"ok": true}))
        }
        "ExportSent" => Ok(known::export_sent()),
        "ImportSent" => {
            known::import_sent(args.first().unwrap_or(&Value::Null));
            Ok(json!({"ok": true}))
        }
        "NoteScores" => {
            // Go's noteScores, where Go noted them itself in on mode
            let s = arg_str(&args, 0)?;
            let spans: Vec<redact_rs::engine::Span> = args
                .get(1)
                .and_then(Value::as_array)
                .map(|arr| {
                    arr.iter()
                        .filter_map(|x| {
                            Some(redact_rs::engine::Span {
                                start: x.get("start")?.as_u64()? as usize,
                                end: x.get("end")?.as_u64()? as usize,
                                kind: x.get("kind")?.as_str()?.to_string(),
                                by: match x.get("by").and_then(Value::as_str) {
                                    Some("model") => redact_rs::engine::BY_MODEL,
                                    Some("known") => redact_rs::engine::BY_KNOWN,
                                    Some("word") => redact_rs::engine::BY_WORD,
                                    Some("yours") => redact_rs::engine::BY_YOURS,
                                    _ => redact_rs::engine::BY_RULE,
                                },
                                score: x.get("score").and_then(Value::as_f64).unwrap_or(0.0),
                                bare: false,
                            })
                        })
                        .collect()
                })
                .unwrap_or_default();
            known::note_scores(&s, &spans);
            Ok(json!({"ok": true}))
        }
        "SetValue" => {
            // a test seeding values the way Go's tests write the map
            let p = arg_str(&args, 0)?;
            let v = arg_str(&args, 1)?;
            let kind = arg_str(&args, 2)?;
            values::values_write(p.clone(), v.clone(), &kind);
            if !p.starts_with("{{") {
                values::shapes_write(p.clone(), &kind);
            }
            known::add_known(&p, &v);
            Ok(json!({"ok": true}))
        }
        "Reset" => {
            values::reset();
            known::reset_all();
            Ok(json!({"ok": true}))
        }
        "ResetSent" => {
            known::reset_sent();
            Ok(json!({"ok": true}))
        }
        "RestoreCounted" => {
            let s = arg_str(&args, 0)?;
            let escaped = args.get(1).and_then(Value::as_bool).unwrap_or(false);
            let mut put: HashMap<String, usize> = HashMap::new();
            let mut unresolved: i64 = 0;
            let out = jsonwalk::restore_counted(&s, escaped, &mut put, &mut unresolved);
            Ok(json!({"out": out, "put": put, "unresolved": unresolved}))
        }
        "RestoreJSONCounted" => {
            let body = arg_bytes(&args, 0)?;
            let mut put: HashMap<String, usize> = HashMap::new();
            let mut unresolved: i64 = 0;
            let out = jsonwalk::restore_json_counted_pub(&body, &mut put, &mut unresolved);
            Ok(json!({"out": out, "put": put, "unresolved": unresolved}))
        }
        _ => Err(format!("unknown function {fn_name}")),
    }
}

fn arg_options(args: &[Value], i: usize) -> Result<Options, String> {
    let v = args.get(i).cloned().unwrap_or(Value::Null);
    let o = serde_json::from_value::<Options>(v).map_err(|e| format!("options: {e}"))?;
    predicates::set_now(o.now_unix, o.now_offset);
    Ok(o)
}

/// Go's dateClock as two trailing arguments (Scrub and kin take no Options).
fn arg_now(args: &[Value], i: usize) {
    let now = args.get(i).and_then(Value::as_i64).unwrap_or(0);
    let offset = args.get(i + 1).and_then(Value::as_i64).unwrap_or(0);
    predicates::set_now(now, offset);
}

fn arg_bytes(args: &[Value], i: usize) -> Result<Vec<u8>, String> {
    match args.get(i) {
        Some(Value::Array(a)) => Ok(a
            .iter()
            .filter_map(|x| x.as_u64().map(|n| n as u8))
            .collect()),
        Some(Value::Null) | None => Ok(Vec::new()),
        _ => Err(format!("argument {i}: expected a byte array")),
    }
}

fn call_result(fn_name: &str, args: Vec<Value>) -> Value {
    // A panic in the engine is this call's error, not the process's
    // death: the thread, the connection and the values register
    // survive it, and Go's fallback answers the call. The register's
    // locks are poison-tolerant (values::lock), so a panic that held
    // one does not wedge every later call either.
    guarded(fn_name, || call(fn_name, args))
}

fn guarded(fn_name: &str, f: impl FnOnce() -> Result<Value, String>) -> Value {
    let outcome = std::panic::catch_unwind(std::panic::AssertUnwindSafe(f));
    match outcome {
        Ok(Ok(v)) => json!({"ok": v}),
        Ok(Err(e)) => json!({"error": e}),
        Err(payload) => {
            let what = payload
                .downcast_ref::<&str>()
                .map(|s| s.to_string())
                .or_else(|| payload.downcast_ref::<String>().cloned())
                .unwrap_or_else(|| "unknown panic".to_string());
            eprintln!("redact-serve: {fn_name} panicked: {what}");
            json!({"error": format!("redact-serve panicked in {fn_name}: {what}")})
        }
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

/// One connection: the first frame is the hello with the token and
/// protocol version; then requests are served on this worker's thread. The
/// placeholder register (values) is one process-wide Mutex shared by every
/// worker, so a Mask on one connection and a Restore on another see the
/// same values -- the point of many connections over one sidecar process.
fn handle_conn(stream: TcpStream, token: String) -> io::Result<()> {
    // Answers are small and waited on: Nagle would hold each one back.
    let _ = stream.set_nodelay(true);
    let mut r = BufReader::new(stream.try_clone()?);
    let mut w = BufWriter::new(stream);
    let frame = match read_frame(&mut r)? {
        Some(f) => f,
        None => return Ok(()),
    };
    let hello: Value = serde_json::from_slice(&frame)
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
    let h = hello.get("hello");
    let version = h.and_then(|x| x.get("version")).and_then(Value::as_u64);
    let got = h
        .and_then(|x| x.get("token"))
        .and_then(Value::as_str)
        .unwrap_or("");
    if got != token {
        let _ = write_frame(
            &mut w,
            &serde_json::to_vec(&json!({"error": "bad token"})).unwrap(),
        );
        return Ok(());
    }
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
            return Ok(());
        }
    }
    while let Some(frame) = read_frame(&mut r)? {
        let req: Value = serde_json::from_slice(&frame)
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
        let answer = respond(&req);
        write_frame(&mut w, &serde_json::to_vec(&answer).expect("json"))?;
    }
    Ok(())
}

/// The token a client must present in its hello. Whoever holds it
/// can read the values register over loopback, so it is 128 bits
/// from the operating system's random source -- not the clock and
/// pid, which another local process can guess. No new dependency:
/// /dev/urandom on Unix, BCryptGenRandom on Windows.
fn random_token() -> io::Result<String> {
    let mut bytes = [0u8; 16];
    fill_random(&mut bytes)?;
    Ok(bytes.iter().map(|b| format!("{b:02x}")).collect())
}

#[cfg(unix)]
fn fill_random(bytes: &mut [u8]) -> io::Result<()> {
    use std::io::Read as _;
    std::fs::File::open("/dev/urandom")?.read_exact(bytes)
}

#[cfg(windows)]
fn fill_random(bytes: &mut [u8]) -> io::Result<()> {
    // BCryptGenRandom with BCRYPT_USE_SYSTEM_PREFERRED_RNG: the
    // system-preferred generator, no algorithm handle to open.
    #[link(name = "bcrypt")]
    extern "system" {
        fn BCryptGenRandom(
            algorithm: *mut std::ffi::c_void,
            buffer: *mut u8,
            len: u32,
            flags: u32,
        ) -> i32;
    }
    let status = unsafe {
        BCryptGenRandom(
            std::ptr::null_mut(),
            bytes.as_mut_ptr(),
            bytes.len() as u32,
            0x0000_0002,
        )
    };
    if status == 0 {
        Ok(())
    } else {
        Err(io::Error::new(
            io::ErrorKind::Other,
            format!("BCryptGenRandom failed: {status:#x}"),
        ))
    }
}

fn run() -> io::Result<u8> {
    let listener = TcpListener::bind("127.0.0.1:0")?;
    let port = listener.local_addr()?.port();
    let token = random_token()?;
    // READY tells the parent the port and the token it must present.
    println!("READY {port} {token}");
    io::stdout().flush()?;
    // The parent holds our stdin open; its end closes when it goes, so we
    // exit with it rather than linger as an orphan.
    thread::spawn(|| {
        let mut buf = [0u8; 256];
        let mut stdin = io::stdin();
        loop {
            match stdin.read(&mut buf) {
                Ok(0) | Err(_) => std::process::exit(0),
                Ok(_) => {}
            }
        }
    });
    for stream in listener.incoming() {
        match stream {
            Ok(s) => {
                let t = token.clone();
                thread::spawn(move || {
                    let _ = handle_conn(s, t);
                });
            }
            Err(_) => continue,
        }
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
        assert_eq!(answer, json!({"batch": [{"ok": true}, {"ok": false}]}));
    }

    #[test]
    fn a_panic_is_the_calls_error() {
        let out = guarded("Mask", || panic!("boom"));
        let err = out.get("error").and_then(Value::as_str).unwrap_or("");
        assert!(
            err.contains("panicked in Mask") && err.contains("boom"),
            "{out}"
        );
        // and the next call is answered as before
        assert_eq!(
            call_result("KindName", vec![json!("X")]),
            json!({"ok": true})
        );
    }

    #[test]
    fn the_token_is_random() {
        let a = random_token().unwrap();
        let b = random_token().unwrap();
        assert_eq!(a.len(), 32);
        assert!(a.chars().all(|c| c.is_ascii_hexdigit()));
        assert_ne!(a, b);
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
