//! lua 5.4 scripting. redis.call/pcall dispatch through the same exec() the
//! wire uses; writes inside scripts emit normal wal records — redis's
//! effects-replication model. scripts serialize against EACH OTHER, not
//! against other conns' writes. instruction hook kills runaways.

use crate::{err, exec};
use mlua::{Lua, Value, Variadic};
use satisfy_core::Engine;
use sha1::{Digest, Sha1};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Instant;

const TIMEOUT_MS: u128 = 5000;

static SCRIPT_CACHE: std::sync::OnceLock<Mutex<ahash::AHashMap<String, String>>> =
    std::sync::OnceLock::new();
static SCRIPT_LOCK: Mutex<()> = Mutex::new(());
/// set while a script runs; SCRIPT KILL flips it and the hook aborts
static SCRIPT_KILL: AtomicBool = AtomicBool::new(false);
static SCRIPT_BUSY: AtomicBool = AtomicBool::new(false);

fn cache() -> &'static Mutex<ahash::AHashMap<String, String>> {
    SCRIPT_CACHE.get_or_init(|| Mutex::new(ahash::AHashMap::new()))
}

pub fn sha1_hex(src: &[u8]) -> String {
    let mut h = Sha1::new();
    h.update(src);
    h.finalize()
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect()
}

// ---- RESP -> Lua ----

struct RespParser<'a> {
    b: &'a [u8],
    p: usize,
}

impl<'a> RespParser<'a> {
    fn line(&mut self) -> Option<&'a [u8]> {
        let i = self.b[self.p..].windows(2).position(|w| w == b"\r\n")?;
        let l = &self.b[self.p..self.p + i];
        self.p += i + 2;
        Some(l)
    }
    fn parse(&mut self) -> Option<Parsed> {
        if self.p >= self.b.len() {
            return None;
        }
        let t = self.b[self.p];
        self.p += 1;
        let l = self.line()?;
        match t {
            b'+' => Some(Parsed::Status(l.to_vec())),
            b'-' => Some(Parsed::Err(l.to_vec())),
            b':' => Some(Parsed::Int(
                std::str::from_utf8(l).ok()?.parse().unwrap_or(0),
            )),
            b',' => Some(Parsed::Double(
                std::str::from_utf8(l).ok()?.parse().unwrap_or(0.0),
            )),
            b'#' => Some(Parsed::Bool(l == b"t")),
            b'$' => {
                let n: i64 = std::str::from_utf8(l).ok()?.parse().ok()?;
                if n < 0 {
                    return Some(Parsed::Nil);
                }
                let n = n as usize;
                if self.p + n > self.b.len() {
                    return None;
                }
                let v = self.b[self.p..self.p + n].to_vec();
                self.p += n + 2;
                Some(Parsed::Bulk(v))
            }
            b'*' | b'~' => {
                let n: i64 = std::str::from_utf8(l).ok()?.parse().ok()?;
                if n < 0 {
                    return Some(Parsed::Nil);
                }
                let mut items = Vec::with_capacity(n as usize);
                for _ in 0..n {
                    items.push(self.parse()?);
                }
                Some(Parsed::Arr(items))
            }
            b'%' => {
                let n: i64 = std::str::from_utf8(l).ok()?.parse().ok()?;
                let mut items = Vec::with_capacity(n as usize * 2);
                for _ in 0..n * 2 {
                    items.push(self.parse()?);
                }
                Some(Parsed::Arr(items))
            }
            b'_' => Some(Parsed::Nil),
            _ => None,
        }
    }
}

enum Parsed {
    Status(Vec<u8>),
    Err(Vec<u8>),
    Int(i64),
    Double(f64),
    Bool(bool),
    Bulk(Vec<u8>),
    Nil,
    Arr(Vec<Parsed>),
}

fn parsed_to_lua(lua: &Lua, p: Parsed) -> Value {
    match p {
        Parsed::Status(s) => {
            let t = lua.create_table().unwrap();
            let _ = t.set("ok", lua.create_string(&s).unwrap());
            Value::Table(t)
        }
        Parsed::Err(e) => {
            let t = lua.create_table().unwrap();
            let _ = t.set("err", lua.create_string(&e).unwrap());
            Value::Table(t)
        }
        Parsed::Int(i) => Value::Integer(i),
        Parsed::Double(f) => Value::Number(f),
        Parsed::Bool(b) => Value::Boolean(b),
        Parsed::Bulk(v) => {
            Value::String(lua.create_string(&v).unwrap())
        }
        Parsed::Nil => Value::Nil,
        Parsed::Arr(items) => {
            let t = lua.create_table().unwrap();
            for (i, it) in items.into_iter().enumerate() {
                let _ = t.set(i + 1, parsed_to_lua(lua, it));
            }
            Value::Table(t)
        }
    }
}

// ---- Lua return -> RESP ----

fn lua_to_resp(lua: &Lua, v: Value, out: &mut Vec<u8>, p3: bool) -> Result<(), String> {
    match v {
        Value::Nil => crate::nilx(out, p3),
        Value::Integer(i) => crate::int(out, i),
        Value::Number(f) => {
            // Redis truncates lua numbers to integers in replies
            crate::int(out, f as i64)
        }
        Value::Boolean(b) => {
            if b {
                crate::int(out, 1);
            } else {
                crate::nilx(out, p3);
            }
        }
        Value::String(s) => crate::bulk(out, &s.as_bytes()),
        Value::Table(t) => {
            // {ok=...} status reply, {err=...} error reply
            if let Ok(s) = t.get::<mlua::String>("ok") {
                out.push(b'+');
                out.extend_from_slice(&s.as_bytes());
                out.extend_from_slice(b"\r\n");
                return Ok(());
            }
            if let Ok(s) = t.get::<mlua::String>("err") {
                out.push(b'-');
                out.extend_from_slice(&s.as_bytes());
                out.extend_from_slice(b"\r\n");
                return Ok(());
            }
            let n = t.raw_len();
            crate::arr(out, n);
            for i in 1..=n {
                let item: Value = t.raw_get(i).unwrap_or(Value::Nil);
                lua_to_resp(lua, item, out, p3)?;
            }
        }
        _ => crate::nilx(out, p3),
    }
    Ok(())
}

fn lua_call_args(v: Variadic<Value>) -> Result<Vec<Vec<u8>>, String> {
    let mut a = Vec::with_capacity(v.len());
    for x in v {
        match x {
            Value::String(s) => a.push(s.as_bytes().to_vec()),
            Value::Integer(i) => a.push(i.to_string().into_bytes()),
            Value::Number(f) => a.push(crate::fmt_f64(f).into_bytes()),
            Value::Boolean(b) => a.push(if b { b"1".to_vec() } else { b"0".to_vec() }),
            Value::Nil => return Err("ERR Lua redis() command arguments must be strings or numbers".into()),
            _ => return Err("ERR Lua redis() command arguments must be strings or numbers".into()),
        }
    }
    Ok(a)
}

struct ScriptCtx {
    e: Arc<Engine>,
    widx: usize,
    token: usize,
}

pub fn run_script(
    e: &Arc<Engine>,
    src: &str,
    keys: &[&[u8]],
    args: &[&[u8]],
    out: &mut Vec<u8>,
    widx: usize,
    token: usize,
    p3: bool,
) {
    let _guard = SCRIPT_LOCK.lock().unwrap();
    SCRIPT_KILL.store(false, Ordering::Relaxed);
    SCRIPT_BUSY.store(true, Ordering::Relaxed);
    let r = run_inner(e, src, keys, args, out, widx, token, p3);
    SCRIPT_BUSY.store(false, Ordering::Relaxed);
    if let Err(m) = r {
        err(out, &m);
    }
}

fn run_inner(
    e: &Arc<Engine>,
    src: &str,
    keys: &[&[u8]],
    argv: &[&[u8]],
    out: &mut Vec<u8>,
    widx: usize,
    token: usize,
    p3: bool,
) -> Result<(), String> {
    let lua = Lua::new();
    let globals = lua.globals();

    let kt = lua.create_table().map_err(|x| x.to_string())?;
    for (i, k) in keys.iter().enumerate() {
        kt.set(i + 1, lua.create_string(*k).map_err(|x| x.to_string())?)
            .map_err(|x| x.to_string())?;
    }
    globals.set("KEYS", kt).map_err(|x| x.to_string())?;
    let at = lua.create_table().map_err(|x| x.to_string())?;
    for (i, a) in argv.iter().enumerate() {
        at.set(i + 1, lua.create_string(*a).map_err(|x| x.to_string())?)
            .map_err(|x| x.to_string())?;
    }
    globals.set("ARGV", at).map_err(|x| x.to_string())?;

    let redis = lua.create_table().map_err(|x| x.to_string())?;
    let ctx = Arc::new(ScriptCtx {
        e: Arc::clone(e),
        widx,
        token,
    });

    {
        let ctx = Arc::clone(&ctx);
        redis
            .set(
                "call",
                lua.create_function(move |lua, v: Variadic<Value>| {
                    let a = lua_call_args(v).map_err(mlua::Error::external)?;
                    let mut o = Vec::new();
                    let refs: Vec<&[u8]> = a.iter().map(|x| &x[..]).collect();
                    let mut subs = Vec::new();
                    let mut proto = 2u8;
                    exec(&ctx.e, &refs, &mut o, ctx.widx, ctx.token, &mut subs, &mut proto);
                    let mut ps = RespParser { b: &o, p: 0 };
                    match ps.parse() {
                        Some(Parsed::Err(m)) => {
                            Err(mlua::Error::external(String::from_utf8_lossy(&m).into_owned()))
                        }
                        Some(p) => Ok(parsed_to_lua(lua, p)),
                        None => Ok(Value::Nil),
                    }
                })
                .map_err(|x| x.to_string())?,
            )
            .map_err(|x| x.to_string())?;
    }
    {
        let ctx = Arc::clone(&ctx);
        redis
            .set(
                "pcall",
                lua.create_function(move |lua, v: Variadic<Value>| {
                    let a = match lua_call_args(v) {
                        Ok(a) => a,
                        Err(m) => {
                            let t = lua.create_table()?;
                            t.set("err", m.as_str())?;
                            return Ok(Value::Table(t));
                        }
                    };
                    let mut o = Vec::new();
                    let refs: Vec<&[u8]> = a.iter().map(|x| &x[..]).collect();
                    let mut subs = Vec::new();
                    let mut proto = 2u8;
                    exec(&ctx.e, &refs, &mut o, ctx.widx, ctx.token, &mut subs, &mut proto);
                    let mut ps = RespParser { b: &o, p: 0 };
                    match ps.parse() {
                        Some(p) => Ok(parsed_to_lua(lua, p)),
                        None => Ok(Value::Nil),
                    }
                })
                .map_err(|x| x.to_string())?,
            )
            .map_err(|x| x.to_string())?;
    }
    redis
        .set(
            "sha1hex",
            lua.create_function(|lua, s: mlua::String| {
                lua.create_string(&sha1_hex(&s.as_bytes()))
            })
            .map_err(|x| x.to_string())?,
        )
        .map_err(|x| x.to_string())?;
    redis
        .set("log", lua.create_function(|_, _: Variadic<Value>| Ok(())).map_err(|x| x.to_string())?)
        .map_err(|x| x.to_string())?;
    redis
        .set("LOG_DEBUG", 0)
        .map_err(|x| x.to_string())?;
    globals.set("redis", redis).map_err(|x| x.to_string())?;

    // runaway guard: instruction hook checks wall clock + kill flag
    let t0 = Instant::now();
    lua.set_hook(
        mlua::HookTriggers::new().every_nth_instruction(2048),
        move |_lua, _dbg| {
            if SCRIPT_KILL.load(Ordering::Relaxed) {
                return Err(mlua::Error::external("ERR Script killed by user with SCRIPT KILL"));
            }
            if t0.elapsed().as_millis() > TIMEOUT_MS {
                return Err(mlua::Error::external(
                    "ERR Script killed, script execution time exceeded",
                ));
            }
            Ok(mlua::VmState::Continue)
        },
    );

    let chunk = lua.load(src);
    match chunk.eval::<Value>() {
        Ok(v) => lua_to_resp(&lua, v, out, p3),
        Err(e) => {
            let m = e.to_string();
            let m = m.strip_prefix("runtime error: ").unwrap_or(&m).to_string();
            Err(m)
        }
    }
}

// ---- command entry points (called from exec) ----

pub fn eval_cmd(
    e: &Arc<Engine>,
    args: &[&[u8]],
    out: &mut Vec<u8>,
    widx: usize,
    token: usize,
    p3: bool,
    by_sha: bool,
) {
    if args.len() < 3 {
        return err(out, "wrong number of arguments");
    }
    let numkeys = match std::str::from_utf8(args[2])
        .ok()
        .and_then(|s| s.parse::<usize>().ok())
    {
        Some(n) => n,
        None => return err(out, "ERR Number of keys can't be parsed"),
    };
    if args.len() < 3 + numkeys {
        return err(out, "ERR Number of keys can't be greater than number of args");
    }
    let keys = &args[3..3 + numkeys];
    let argv = &args[3 + numkeys..];
    let src: String = if by_sha {
        let sha = String::from_utf8_lossy(args[1]).to_lowercase();
        match cache().lock().unwrap().get(&sha) {
            Some(s) => s.clone(),
            None => return err(out, "NOSCRIPT No matching script. Please use EVAL."),
        }
    } else {
        match std::str::from_utf8(args[1]) {
            Ok(s) => {
                cache()
                    .lock()
                    .unwrap()
                    .insert(sha1_hex(s.as_bytes()), s.to_string());
                s.to_string()
            }
            Err(_) => return err(out, "ERR Lua script must be valid UTF-8"),
        }
    };
    run_script(e, &src, keys, argv, out, widx, token, p3);
}

pub fn script_cmd(args: &[&[u8]], out: &mut Vec<u8>, p3: bool) {
    if args.len() < 2 {
        return err(out, "wrong number of arguments");
    }
    let sub = args[1];
    if sub.eq_ignore_ascii_case(b"LOAD") {
        let Some(src) = args.get(2) else {
            return err(out, "wrong number of arguments");
        };
        let Ok(s) = std::str::from_utf8(src) else {
            return err(out, "ERR Lua script must be valid UTF-8");
        };
        // compile-check before caching so syntax errors surface here
        let lua = Lua::new();
        if let Err(e) = lua.load(s).into_function() {
            return err(out, &format!("ERR Error compiling script: {e}"));
        }
        let sha = sha1_hex(s.as_bytes());
        cache().lock().unwrap().insert(sha.clone(), s.to_string());
        crate::bulk(out, sha.as_bytes());
    } else if sub.eq_ignore_ascii_case(b"EXISTS") {
        let cache = cache().lock().unwrap();
        crate::arr(out, args.len().saturating_sub(2));
        for a in &args[2..] {
            let sha = String::from_utf8_lossy(a).to_lowercase();
            crate::int(out, cache.contains_key(&sha) as i64);
        }
    } else if sub.eq_ignore_ascii_case(b"FLUSH") {
        cache().lock().unwrap().clear();
        out.extend_from_slice(b"+OK\r\n");
    } else if sub.eq_ignore_ascii_case(b"KILL") {
        if SCRIPT_BUSY.load(Ordering::Relaxed) {
            SCRIPT_KILL.store(true, Ordering::Relaxed);
            out.extend_from_slice(b"+OK\r\n");
        } else {
            err(out, "NOTBUSY No scripts in execution right now.");
        }
    } else {
        err(out, "ERR Unknown SCRIPT subcommand or wrong number of arguments");
    }
    let _ = p3;
}
