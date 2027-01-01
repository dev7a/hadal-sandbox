//! Self-sandboxing JavaScriptCore worker (`hadal-sandbox-js`) for macOS.
//!
//! Loads the system JavaScriptCore framework with JIT and WebAssembly disabled,
//! applies the embedded Seatbelt allowlist profile (`profiles/js.sb`), verifies
//! confinement via a fail-closed self-check, reads one framed UTF-8 program from
//! stdin, evaluates it under cumulative CPU and wall-clock limits, and writes
//! one RFC 8259 JSON line to stdout.
//!
//! ## Wire protocol
//! - Legacy v1: host writes `[u32 LE byte length][UTF-8 program bytes]` (max 256 KiB)
//!   to stdin and keeps stdin open until the worker exits.
//! - v2 (`HSB2`): host writes `[u32 LE 0x32425348][u32 LE payload_len <= MAX_FRAME_V2]`
//!   followed by `[u32 LE code_len <= 256 KiB][code][u32 LE file_count]([u32 LE name_len][name][u32 LE body_len][body])*`
//!   with total file bytes (`sum(name.len() + body.len())`) `<= 4 MiB`;
//!   binds frozen null-prototype `globalThis.FILES` before evaluating `code`.
//! - Worker writes one JSON line to stdout:
//!   `{"result":{"ok":true,"result":TEXT|null[,"truncated":true]}|{"ok":false,"error":TEXT[,"truncated":true]},"console":TEXT,"console_truncated":BOOL,"timed_out":BOOL,"callbacks":N,"t_us":{"engine":N,"sandbox":N,"read":N,"eval":N}}`
//! - Closing stdin before the result line is written exits with code 74.
//!
//! ## Exit codes
//! - `0`: result JSON line written
//! - `64`: usage / invalid option
//! - `70`: engine setup failure or internal panic
//! - `71`: sandbox_init failed or process was already sandboxed
//! - `72`: post-sandbox self-check failed
//! - `73`: setrlimit failed
//! - `74`: stdin closed early, malformed frame, or input exceeds code (256 KiB) / files (4 MiB) / v2 frame limit
//! - `75`: wall-clock hard deadline exceeded
//!
//! ## Self-check scope
//! Because each self-check probe is denied by name with `(with no-report)` to
//! keep unified logs silent, the self-check proves that the profile was applied,
//! hardened-runtime flags (`CS_HARD | CS_KILL | CS_RUNTIME`) are active, and
//! `opendirectoryd` is unreachable — not that the `(deny syscall-*)` defaults
//! are intact. `hadal-sandbox canary` checks the full policy shape from outside.

use std::ffi::{CStr, CString, OsStr, c_char, c_int, c_void};
use std::fmt::Write as _;
use std::fs::File;
use std::io::Read;
use std::mem::ManuallyDrop;
use std::os::fd::FromRawFd;
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::ptr::{null, null_mut};
use std::sync::atomic::{
    AtomicBool, AtomicPtr, AtomicU64,
    Ordering::{Relaxed, SeqCst},
};
use std::sync::{Condvar, Mutex, OnceLock};
use std::time::{Duration, Instant};

const PROFILE: &str = include_str!("../../../profiles/js.sb");

const MAX_PROGRAM: usize = 256 * 1024;
const MAX_FILES_BYTES: usize = 4 * 1024 * 1024;
const MAX_FRAME_V2: usize = MAX_PROGRAM + MAX_FILES_BYTES + 4096;
const FRAME_V2_MAGIC: u32 = u32::from_le_bytes(*b"HSB2");
/// Maximum result, error, and console length in UTF-16 code units.
const OUT_CAP: usize = 64 * 1024;
/// Native backstop for any string crossing from JS into Rust (UTF-16 units).
const TEXT_MAX_UNITS: usize = 1 << 20;
const TIME_LIMIT: &str = r#"{"ok":false,"error":"time limit exceeded"}"#;

// Native-first rendering prelude:
// - Strings pass through unchanged; other values use native JSON.stringify(v),
//   falling back to String(v), then Object.prototype.toString(v).
// - All built-ins are captured up front so user tampering cannot alter
//   formatting or truncation.
// - Result, error, and console text are capped at 65,536 UTF-16 units without
//   splitting surrogate pairs, and normalized with toWellFormed() so strict
//   RFC 8259 JSON parsers (such as serde_json) never encounter lone surrogates.
// - Note on isPromise: Promise.prototype.then.call(v) throws before touching
//   properties for non-Promises, so it has no false positives; however, on a
//   real Promise whose `constructor` or `[Symbol.species]` was tampered with,
//   ES SpeciesConstructor can throw (causing a false negative) or invoke user
//   code. Standard JS and JSC's public C API provide no side-effect-free
//   IsPromise brand check.
const PRELUDE: &str = r#"(function (emit) {
  'use strict';
  const S = String, stringify = JSON.stringify, parse = JSON.parse;
  const setProto = Object.setPrototypeOf, freeze = Object.freeze, create = Object.create;
  const assign = Object.assign, defineProperty = Object.defineProperty;
  const uncurry = (f) => Function.prototype.call.bind(f);
  const sp = S.prototype;
  const slice = uncurry(sp.slice), charCodeAt = uncurry(sp.charCodeAt), split = uncurry(sp.split);
  const wellFormed = typeof sp.toWellFormed === 'function' ? uncurry(sp.toWellFormed) : (s) => s;
  const objToString = uncurry(Object.prototype.toString), join = uncurry(Array.prototype.join);
  const then = uncurry(Promise.prototype.then);
  const MAX = 65536, MAX_FRAMES = 20;
  const MARK = '[the value could not be converted to text]';
  const NOT_TEXT = '{"ok":false,"error":"the result could not be converted to text"}';
  const list = () => setProto([], null);
  const head = (s, n) => slice(s, 0, n > 0 && (charCodeAt(s, n - 1) & 0xfc00) === 0xd800 ? n - 1 : n);
  const str = (v) => {
    try { return S(v); } catch (e) {}
    try { return objToString(v); } catch (e) {}
  };
  const text = (v) => {
    if (typeof v === 'string') return v;
    try {
      const j = stringify(v);
      if (j !== undefined) return j;
    } catch (e) {}
    return str(v);
  };
  const same = (ls, a, b, q) => { for (let j = 0; j < q; j++) if (ls[a + j] !== ls[b + j]) return false; return true; };
  const frames = (st) => {
    const ls = split(st, '\n'), out = list();
    let i = 0;
    while (i < ls.length && out.length < MAX_FRAMES) {
      let p = 0, r = 0;
      for (let q = 1; q <= 4; q++) {
        let k = 1;
        while (i + (k + 1) * q <= ls.length && same(ls, i, i + k * q, q)) k++;
        if (k > 1 && k * q > r * p) { p = q; r = k; }
      }
      if (p) {
        for (let j = 0; j < p; j++) out[out.length] = ls[i + j];
        out[out.length] = '(the ' + (p === 1 ? 'frame' : p + ' frames') + ' above repeated ' + (r - 1) + ' more time' + (r > 2 ? 's' : '') + ')';
        i += p * r;
      } else out[out.length] = ls[i++];
    }
    if (i < ls.length) out[out.length] = '(' + (ls.length - i) + ' more frame' + (ls.length - i > 1 ? 's' : '') + ')';
    return join(out, '\n');
  };
  let room = MAX;
  const log = (...a) => {
    if (room <= 0) {
      if (room === 0) { room = -1; emit('', true); }
      return;
    }
    let line = '';
    for (let i = 0; i < a.length; i++) {
      if (i) line += ' ';
      if (line.length > room) break;
      const t = text(a[i]);
      if (room < 0) return;
      if (line.length > room) break;
      const s = t === undefined ? MARK : t;
      const n = room + 1 - line.length;
      line += s.length <= n ? s : head(s, n);
    }
    line = wellFormed(line);
    if (line.length + 1 > room) {
      emit(head(line, room), true);
      room = -1;
    } else {
      room -= line.length + 1;
      if (emit(line)) room = -1;
    }
  };
  globalThis.console = freeze({ log, info: log, warn: log, error: log, debug: log });
  const isPromise = (v) => {
    if (v === null || (typeof v !== 'object' && typeof v !== 'function')) return false;
    try { then(v); return true; } catch (e) { return false; }
  };
  return (kind, v) => {
    try {
      if (kind === 2) {
        const files = freeze(assign(create(null), parse(v)));
        defineProperty(globalThis, 'FILES', {
          value: files,
          writable: false,
          enumerable: true,
          configurable: false,
        });
        return '{"ok":true}';
      }
      let cut = false;
      if (kind === 1) {
        let st;
        try { st = v && v.stack; } catch (e) {}
        let e = str(v);
        if (e === undefined) return NOT_TEXT;
        if (e.length > MAX) { e = head(e, MAX); cut = true; }
        if (st) {
          let t;
          if (typeof st === 'string') t = st;
          else {
            try { t = '' + st; } catch (x) { t = str(st); }
          }
          if (t !== undefined && !cut) {
            if (t.length > MAX) { t = head(t, MAX); cut = true; }
            e = e + '\n' + (typeof st === 'string' ? frames(t) : t);
            if (e.length > MAX) { e = head(e, MAX); cut = true; }
          }
        }
        return '{"ok":false,"error":' + stringify(wellFormed(e)) + (cut ? ',"truncated":true}' : '}');
      }
      if (isPromise(v)) return '{"ok":false,"error":"the program returned a Promise; async results are not supported"}';
      if (v === undefined) return '{"ok":true,"result":null}';
      let r = text(v);
      if (r === undefined) return NOT_TEXT;
      if (r.length > MAX) { r = head(r, MAX); cut = true; }
      return '{"ok":true,"result":' + stringify(wellFormed(r)) + (cut ? ',"truncated":true}' : '}');
    } catch (e) {
      return NOT_TEXT;
    }
  };
})"#;

#[repr(C)]
struct RLimit {
    cur: u64,
    max: u64,
}

#[repr(C)]
struct PollFd {
    fd: c_int,
    events: i16,
    revents: i16,
}

#[repr(C)]
struct Timespec {
    sec: i64,
    nsec: i64,
}

unsafe extern "C" {
    fn dlopen(path: *const c_char, mode: c_int) -> *mut c_void;
    fn dlsym(handle: *mut c_void, sym: *const c_char) -> *mut c_void;
    fn sandbox_init(profile: *const c_char, flags: u64, err: *mut *mut c_char) -> c_int;
    fn sandbox_free_error(err: *mut c_char);
    fn sandbox_check(pid: c_int, op: *const c_char, ty: c_int, ...) -> c_int;
    fn getpid() -> c_int;
    fn getpagesize() -> c_int;
    fn sysconf(name: c_int) -> std::ffi::c_long;
    fn statfs(path: *const c_char, buf: *mut c_void) -> c_int;
    fn fsgetpath(buf: *mut c_char, size: usize, fsid: *const [i32; 2], objid: u64) -> isize;
    fn csops(pid: c_int, ops: u32, addr: *mut c_void, size: usize) -> c_int;
    fn socket(domain: c_int, ty: c_int, proto: c_int) -> c_int;
    fn close(fd: c_int) -> c_int;
    fn read(fd: c_int, buf: *mut c_void, n: usize) -> isize;
    fn write(fd: c_int, buf: *const c_void, n: usize) -> isize;
    fn poll(fds: *mut PollFd, n: u32, timeout_ms: c_int) -> c_int;
    fn clock_gettime(clk: c_int, ts: *mut Timespec) -> c_int;
    fn _exit(code: c_int) -> !;
    fn setrlimit(res: c_int, rl: *const RLimit) -> c_int;
    fn getpwuid(uid: u32) -> *mut c_void;
    fn getppid() -> c_int;
    fn pid_for_task(task: u32, pid: *mut c_int) -> c_int;
    fn mach_port_names(
        task: u32,
        names: *mut *mut u32,
        nn: *mut u32,
        types: *mut *mut u32,
        nt: *mut u32,
    ) -> c_int;
    static mach_task_self_: u32;
}

const EPERM: i32 = 1;
const EINTR: i32 = 4;
const KERN_DENIED: c_int = 53;
const CS_OPS_STATUS: u32 = 0;
const CS_REQUIRED: u32 = 0x100 | 0x200 | 0x10000; // CS_HARD | CS_KILL | CS_RUNTIME
const SC_PAGESIZE: c_int = 29;

fn errno() -> i32 {
    std::io::Error::last_os_error().raw_os_error().unwrap_or(-1)
}

fn die(code: c_int) -> ! {
    unsafe { _exit(code) }
}

fn write_all(fd: c_int, mut b: &[u8]) {
    while !b.is_empty() {
        let n = unsafe { write(fd, b.as_ptr() as *const c_void, b.len()) };
        if n > 0 {
            b = &b[n as usize..];
        } else if n < 0 && errno() == EINTR {
            continue;
        } else {
            return;
        }
    }
}

fn push_jesc(o: &mut String, s: &str) {
    o.push('"');
    for c in s.chars() {
        match c {
            '"' => o.push_str("\\\""),
            '\\' => o.push_str("\\\\"),
            '\n' => o.push_str("\\n"),
            '\r' => o.push_str("\\r"),
            '\t' => o.push_str("\\t"),
            c if (c as u32) < 0x20 => {
                let _ = write!(o, "\\u{:04x}", c as u32);
            }
            c => o.push(c),
        }
    }
    o.push('"');
}

fn jesc(s: &str) -> String {
    let mut o = String::with_capacity(s.len() + 2);
    push_jesc(&mut o, s);
    o
}

// ---------------------------------------------------------------- JavaScriptCore

type Ctx = *const c_void;
type Obj = *mut c_void;
type Val = *const c_void;
type JStr = *mut c_void;
type CallCb = unsafe extern "C" fn(Ctx, Obj, Obj, usize, *const Val, *mut Val) -> Val;
type TermCb = unsafe extern "C" fn(Ctx, *mut c_void) -> bool;

struct Jsc {
    group_create: unsafe extern "C" fn() -> *const c_void,
    set_limit: unsafe extern "C" fn(*const c_void, f64, Option<TermCb>, *mut c_void),
    ctx_create: unsafe extern "C" fn(*const c_void, *mut c_void) -> Ctx,
    str_utf8: unsafe extern "C" fn(*const c_char) -> JStr,
    str_utf16: unsafe extern "C" fn(*const u16, usize) -> JStr,
    str_release: unsafe extern "C" fn(JStr),
    str_len: unsafe extern "C" fn(JStr) -> usize,
    str_max: unsafe extern "C" fn(JStr) -> usize,
    str_get: unsafe extern "C" fn(JStr, *mut c_char, usize) -> usize,
    make_fn: unsafe extern "C" fn(Ctx, JStr, Option<CallCb>) -> Obj,
    eval: unsafe extern "C" fn(Ctx, JStr, Obj, JStr, c_int, *mut Val) -> Val,
    call: unsafe extern "C" fn(Ctx, Obj, Obj, usize, *const Val, *mut Val) -> Val,
    to_obj: unsafe extern "C" fn(Ctx, Val, *mut Val) -> Obj,
    to_str: unsafe extern "C" fn(Ctx, Val, *mut Val) -> JStr,
    make_num: unsafe extern "C" fn(Ctx, f64) -> Val,
    make_bool: unsafe extern "C" fn(Ctx, bool) -> Val,
    make_str: unsafe extern "C" fn(Ctx, JStr) -> Val,
    protect: unsafe extern "C" fn(Ctx, Val),
    is_string: unsafe extern "C" fn(Ctx, Val) -> bool,
}

struct ConsoleBuf {
    buf: String,
    units: usize,
    truncated: bool,
}

impl ConsoleBuf {
    const fn new() -> Self {
        Self {
            buf: String::new(),
            units: 0,
            truncated: false,
        }
    }

    fn clear(&mut self) {
        self.buf.clear();
        self.units = 0;
        self.truncated = false;
    }

    fn push_line(&mut self, s: &str, prelude_truncated: bool) -> bool {
        if self.truncated {
            return true;
        }
        let s_units = utf16_len(s);
        if self.units + s_units < OUT_CAP && !prelude_truncated {
            self.units += s_units + 1;
            self.buf.push_str(s);
            self.buf.push('\n');
            return false;
        }
        // Truncated either by native unit cap or by prelude signal: append up to
        // OUT_CAP UTF-16 units without splitting scalar values and omit '\n'.
        for c in s.chars() {
            let u = c.len_utf16();
            if self.units + u > OUT_CAP {
                self.truncated = true;
                return true;
            }
            self.units += u;
            self.buf.push(c);
        }
        if !prelude_truncated && self.units < OUT_CAP {
            self.units += 1;
            self.buf.push('\n');
            false
        } else {
            self.truncated = true;
            true
        }
    }
}

fn utf16_len(s: &str) -> usize {
    s.chars().count() + s.bytes().filter(|&b| b >= 0xf0).count()
}

static JSC: OnceLock<Jsc> = OnceLock::new();
static OUT: Mutex<ConsoleBuf> = Mutex::new(ConsoleBuf::new());
static OUT_TRUNC: AtomicBool = AtomicBool::new(false);
static TIMED_OUT: AtomicBool = AtomicBool::new(false);
static DONE: AtomicBool = AtomicBool::new(false);

// Cumulative JS budget across all VM entries (eval, uncaught-throw toString,
// microtask drains, finish). Returning false does not re-arm JSC's watchdog,
// so the callback re-arms with the remaining budget / soft-wall slice.
static GROUP: AtomicPtr<c_void> = AtomicPtr::new(null_mut());
static BUDGET_NS: AtomicU64 = AtomicU64::new(0);
static SLICE_NS: AtomicU64 = AtomicU64::new(0);
static SOFT_NS: AtomicU64 = AtomicU64::new(0);
static START_NS: AtomicU64 = AtomicU64::new(0);
static START_WALL_NS: AtomicU64 = AtomicU64::new(0);
static STARTED: AtomicBool = AtomicBool::new(false);
static REARM: AtomicBool = AtomicBool::new(true);
static CALLBACKS: AtomicU64 = AtomicU64::new(0);

fn clock_ns(clk: c_int) -> u64 {
    let mut ts = Timespec { sec: 0, nsec: 0 };
    unsafe { clock_gettime(clk, &mut ts) };
    ts.sec as u64 * 1_000_000_000 + ts.nsec as u64
}

/// CLOCK_THREAD_CPUTIME_ID (16 on Darwin).
fn thread_cpu_ns() -> u64 {
    clock_ns(16)
}

/// CLOCK_UPTIME_RAW (8 on Darwin).
fn wall_ns() -> u64 {
    clock_ns(8)
}

unsafe fn sym<T: Copy>(h: *mut c_void, name: &str) -> Result<T, String> {
    let c = CString::new(name).unwrap();
    let p = unsafe { dlsym(h, c.as_ptr()) };
    if p.is_null() {
        return Err(format!("missing {name}"));
    }
    Ok(unsafe { std::mem::transmute_copy::<*mut c_void, T>(&p) })
}

fn load_jsc() -> Result<(), String> {
    unsafe {
        let h = dlopen(
            c"/System/Library/Frameworks/JavaScriptCore.framework/JavaScriptCore".as_ptr(),
            0x2 | 0x4, // RTLD_NOW | RTLD_LOCAL
        );
        if h.is_null() {
            return Err("dlopen failed".into());
        }
        let j = Jsc {
            group_create: sym(h, "JSContextGroupCreate")?,
            set_limit: sym(h, "JSContextGroupSetExecutionTimeLimit")?,
            ctx_create: sym(h, "JSGlobalContextCreateInGroup")?,
            str_utf8: sym(h, "JSStringCreateWithUTF8CString")?,
            str_utf16: sym(h, "JSStringCreateWithCharacters")?,
            str_release: sym(h, "JSStringRelease")?,
            str_len: sym(h, "JSStringGetLength")?,
            str_max: sym(h, "JSStringGetMaximumUTF8CStringSize")?,
            str_get: sym(h, "JSStringGetUTF8CString")?,
            make_fn: sym(h, "JSObjectMakeFunctionWithCallback")?,
            eval: sym(h, "JSEvaluateScript")?,
            call: sym(h, "JSObjectCallAsFunction")?,
            to_obj: sym(h, "JSValueToObject")?,
            to_str: sym(h, "JSValueToStringCopy")?,
            make_num: sym(h, "JSValueMakeNumber")?,
            make_bool: sym(h, "JSValueMakeBoolean")?,
            make_str: sym(h, "JSValueMakeString")?,
            protect: sym(h, "JSValueProtect")?,
            is_string: sym(h, "JSValueIsString")?,
        };
        let _ = JSC.set(j);
    }
    Ok(())
}

fn jsc() -> &'static Jsc {
    JSC.get().unwrap()
}

unsafe fn jstr_into_string(s: JStr) -> String {
    let j = jsc();
    let n = unsafe { (j.str_max)(s) };
    let mut buf = vec![0u8; n.max(1)];
    let w = unsafe { (j.str_get)(s, buf.as_mut_ptr() as *mut c_char, buf.len()) };
    unsafe { (j.str_release)(s) };
    buf.truncate(w.saturating_sub(1));
    String::from_utf8_lossy(&buf).into_owned()
}

/// Err(false): no text. Err(true): exceeds TEXT_MAX_UNITS, not converted.
unsafe fn val_to_string(ctx: Ctx, v: Val) -> Result<String, bool> {
    let mut exc: Val = null();
    let s = unsafe { (jsc().to_str)(ctx, v, &mut exc) };
    if s.is_null() {
        Err(false)
    } else if unsafe { (jsc().str_len)(s) } > TEXT_MAX_UNITS {
        unsafe { (jsc().str_release)(s) };
        Err(true)
    } else {
        Ok(unsafe { jstr_into_string(s) })
    }
}

unsafe fn eval(ctx: Ctx, src: &str, url: &CStr) -> Result<Val, Val> {
    let j = jsc();
    let utf16: Vec<u16> = src.encode_utf16().collect();
    let s = unsafe { (j.str_utf16)(utf16.as_ptr(), utf16.len()) };
    let u = unsafe { (j.str_utf8)(url.as_ptr()) };
    let mut exc: Val = null();
    let v = unsafe { (j.eval)(ctx, s, null_mut(), u, 1, &mut exc) };
    unsafe {
        (j.str_release)(s);
        (j.str_release)(u);
    }
    if v.is_null() { Err(exc) } else { Ok(v) }
}

/// `emit(line[, truncated])` appends a console line and returns `true` once the
/// console buffer is truncated, allowing the prelude to stop formatting in O(1).
unsafe extern "C" fn emit_cb(
    ctx: Ctx,
    _f: Obj,
    _t: Obj,
    argc: usize,
    argv: *const Val,
    _e: *mut Val,
) -> Val {
    match catch_unwind(AssertUnwindSafe(|| unsafe { emit_body(ctx, argc, argv) })) {
        Ok(v) => v,
        Err(_) => die(70),
    }
}

unsafe fn emit_body(ctx: Ctx, argc: usize, argv: *const Val) -> Val {
    if OUT_TRUNC.load(Relaxed) {
        return unsafe { (jsc().make_bool)(ctx, true) };
    }
    let prelude_truncated = argc > 1;
    let mut truncated = prelude_truncated;
    if argc > 0 {
        match unsafe { val_to_string(ctx, *argv) } {
            Ok(s) => {
                let mut o = OUT.lock().unwrap_or_else(|e| e.into_inner());
                truncated = o.push_line(&s, prelude_truncated);
            }
            Err(true) => {
                let mut o = OUT.lock().unwrap_or_else(|e| e.into_inner());
                o.truncated = true;
                truncated = true;
            }
            Err(false) => {
                if prelude_truncated {
                    let mut o = OUT.lock().unwrap_or_else(|e| e.into_inner());
                    o.truncated = true;
                }
            }
        }
    } else if prelude_truncated {
        let mut o = OUT.lock().unwrap_or_else(|e| e.into_inner());
        o.truncated = true;
    }
    if truncated {
        OUT_TRUNC.store(true, Relaxed);
    }
    unsafe { (jsc().make_bool)(ctx, truncated) }
}

unsafe extern "C" fn should_terminate(_ctx: Ctx, _p: *mut c_void) -> bool {
    match catch_unwind(AssertUnwindSafe(|| unsafe { terminate_body() })) {
        Ok(b) => b,
        Err(_) => die(70),
    }
}

unsafe fn terminate_body() -> bool {
    let slice = SLICE_NS.load(Relaxed);
    if !STARTED.load(Relaxed) {
        unsafe {
            (jsc().set_limit)(
                GROUP.load(Relaxed),
                slice as f64 / 1e9,
                Some(should_terminate),
                null_mut(),
            )
        };
        return false;
    }
    CALLBACKS.fetch_add(1, Relaxed);
    let budget = BUDGET_NS.load(Relaxed);
    let used = thread_cpu_ns().saturating_sub(START_NS.load(Relaxed));
    let wall_left = SOFT_NS
        .load(Relaxed)
        .saturating_sub(wall_ns().saturating_sub(START_WALL_NS.load(Relaxed)));
    if used >= budget || wall_left == 0 {
        TIMED_OUT.store(true, Relaxed);
        return true;
    }
    if REARM.load(Relaxed) {
        let next = next_limit(slice, budget - used, wall_left);
        unsafe {
            (jsc().set_limit)(
                GROUP.load(Relaxed),
                next as f64 / 1e9,
                Some(should_terminate),
                null_mut(),
            )
        };
    }
    false
}

fn next_limit(slice: u64, budget_left: u64, wall_left: u64) -> u64 {
    slice.min(budget_left).min(wall_left / 16).max(1_000_000)
}

unsafe fn make_js_string(ctx: Ctx, s: &str) -> Val {
    let j = jsc();
    let utf16: Vec<u16> = s.encode_utf16().collect();
    let js = unsafe { (j.str_utf16)(utf16.as_ptr(), utf16.len()) };
    let v = unsafe { (j.make_str)(ctx, js) };
    unsafe { (j.str_release)(js) };
    v
}

fn build_files_json(files: &[(String, String)]) -> String {
    let cap = 2 + files
        .iter()
        .map(|(k, v)| k.len() + v.len() + 6)
        .sum::<usize>();
    let mut out = String::with_capacity(cap);
    out.push('{');
    for (i, (k, v)) in files.iter().enumerate() {
        if i > 0 {
            out.push(',');
        }
        push_jesc(&mut out, k);
        out.push(':');
        push_jesc(&mut out, v);
    }
    out.push('}');
    out
}

unsafe fn run_program(
    ctx: Ctx,
    finish: Obj,
    src: &str,
    files: Option<Vec<(String, String)>>,
) -> String {
    let j = jsc();
    if let Some(entries) = files {
        let json = build_files_json(&entries);
        drop(entries);
        let v = unsafe { make_js_string(ctx, &json) };
        drop(json);
        let args = [unsafe { (j.make_num)(ctx, 2.0) }, v];
        let mut exc: Val = null();
        let r = unsafe { (j.call)(ctx, finish, null_mut(), 2, args.as_ptr(), &mut exc) };
        if TIMED_OUT.load(Relaxed) {
            return TIME_LIMIT.into();
        }
        if r.is_null() || !unsafe { (j.is_string)(ctx, r) } {
            return r#"{"ok":false,"error":"failed to initialize FILES"}"#.into();
        }
        match unsafe { val_to_string(ctx, r) } {
            Ok(s) if s == r#"{"ok":true}"# => {}
            _ => return r#"{"ok":false,"error":"failed to initialize FILES"}"#.into(),
        }
    }
    let (kind, v) = match unsafe { eval(ctx, src, c"program.js") } {
        Ok(v) => (0.0, v),
        Err(e) => (1.0, e),
    };
    if TIMED_OUT.load(Relaxed) {
        return TIME_LIMIT.into();
    }
    if v.is_null() {
        return r#"{"ok":false,"error":"no value"}"#.into();
    }
    let args = [unsafe { (j.make_num)(ctx, kind) }, v];
    let mut exc: Val = null();
    let r = unsafe { (j.call)(ctx, finish, null_mut(), 2, args.as_ptr(), &mut exc) };
    if TIMED_OUT.load(Relaxed) {
        return TIME_LIMIT.into();
    }
    const NOT_TEXT: &str = r#"{"ok":false,"error":"the result could not be converted to text"}"#;
    if r.is_null() || !unsafe { (j.is_string)(ctx, r) } {
        return NOT_TEXT.into();
    }
    match unsafe { val_to_string(ctx, r) } {
        Ok(s) if s.starts_with(r#"{"ok":"#) => s,
        Ok(_) => NOT_TEXT.into(),
        Err(true) => r#"{"ok":false,"error":"the result is too large"}"#.into(),
        Err(false) => r#"{"ok":false,"error":"no text"}"#.into(),
    }
}

// ---------------------------------------------------------------- options

struct Opts {
    budget: f64,
    slice: f64,
    hard: f64,
    soft: f64,
    cpu: u64,
    test: Test,
}

#[cfg(feature = "testflags")]
#[derive(Default)]
struct Test {
    no_sandbox: bool,
    profile_none: bool,
    profile_text: Option<String>,
    no_rearm: bool,
}

#[cfg(feature = "testflags")]
impl Test {
    fn new() -> Self {
        Self::default()
    }
    fn no_sandbox(&self) -> bool {
        self.no_sandbox
    }
    fn profile_none(&self) -> bool {
        self.profile_none
    }
    fn rearm(&self) -> bool {
        !self.no_rearm
    }
    fn profile(&self) -> &str {
        self.profile_text.as_deref().unwrap_or(PROFILE)
    }
    fn take(&mut self, a: &str, val: &mut dyn FnMut() -> String) -> bool {
        match a {
            "--no-sandbox" => self.no_sandbox = true,
            "--profile" => match val().as_str() {
                "final" => self.profile_none = false,
                "none" => self.profile_none = true,
                f if f.starts_with('/') => {
                    self.profile_text = Some(std::fs::read_to_string(f).unwrap_or_else(|_| die(64)))
                }
                _ => die(64),
            },
            "--no-rearm" => self.no_rearm = true,
            _ => return false,
        }
        true
    }
}

#[cfg(not(feature = "testflags"))]
#[derive(Default)]
struct Test;

#[cfg(not(feature = "testflags"))]
impl Test {
    fn new() -> Self {
        Self
    }
    fn no_sandbox(&self) -> bool {
        false
    }
    fn profile_none(&self) -> bool {
        false
    }
    fn rearm(&self) -> bool {
        true
    }
    fn profile(&self) -> &str {
        PROFILE
    }
    fn take(&mut self, _a: &str, _val: &mut dyn FnMut() -> String) -> bool {
        false
    }
}

fn secs(v: String, lo: f64, hi: f64) -> f64 {
    match v.parse::<f64>() {
        Ok(s) if s.is_finite() && s >= lo && s <= hi => s,
        _ => die(64),
    }
}

fn parse(args: &[String]) -> Opts {
    let mut o = Opts {
        budget: 5.0,
        slice: 0.25,
        hard: 6.5,
        soft: 0.0,
        cpu: 12,
        test: Test::new(),
    };
    let mut soft = None;
    let mut it = args.iter();
    while let Some(a) = it.next() {
        let mut val = || it.next().cloned().unwrap_or_else(|| die(64));
        match a.as_str() {
            // Read by CoreFoundation from argv (default-locale pin).
            "-AppleLanguages" => {
                let _ = val();
            }
            "--budget" => o.budget = secs(val(), 0.001, 600.0),
            "--slice" => o.slice = secs(val(), 0.001, 60.0),
            "--hard" => o.hard = secs(val(), 0.01, 600.0),
            "--soft-wall" => soft = Some(secs(val(), 0.001, 600.0)),
            "--cpu" => {
                o.cpu = val()
                    .parse()
                    .ok()
                    .filter(|c| (1..=3600).contains(c))
                    .unwrap_or_else(|| die(64))
            }
            a => {
                if !o.test.take(a, &mut val) {
                    die(64)
                }
            }
        }
    }
    o.soft = soft.unwrap_or(if o.hard > 1.0 {
        o.hard - 0.5
    } else {
        o.hard / 2.0
    });
    if o.soft >= o.hard {
        die(64);
    }
    o
}

fn close_inherited_fds() {
    let fds: Vec<c_int> = match std::fs::read_dir("/dev/fd") {
        Ok(rd) => rd
            .filter_map(|e| e.ok()?.file_name().to_str()?.parse().ok())
            .collect(),
        Err(_) => (3..256).collect(),
    };
    for fd in fds {
        if fd > 2 {
            unsafe { close(fd) };
        }
    }
}

fn set_limits(o: &Opts) -> Result<(), (c_int, i32)> {
    // RLIMIT_CPU 0, RLIMIT_FSIZE 1, RLIMIT_CORE 4, RLIMIT_NPROC 7, RLIMIT_NOFILE 8
    for (res, v) in [(0, o.cpu), (1, 0), (4, 0), (7, 0), (8, 8)] {
        let rl = RLimit { cur: v, max: v };
        if unsafe { setrlimit(res, &rl) } != 0 {
            return Err((res, errno()));
        }
    }
    Ok(())
}

// Start handshake and hard-deadline publication for the stdin watcher thread.
static WATCH: Mutex<(bool, Option<Instant>)> = Mutex::new((false, None));
static WATCH_CV: Condvar = Condvar::new();

fn watcher() {
    let deadline = {
        let mut g = WATCH.lock().unwrap_or_else(|e| e.into_inner());
        g.0 = true;
        WATCH_CV.notify_all();
        loop {
            if let Some(d) = g.1 {
                break d;
            }
            g = WATCH_CV.wait(g).unwrap_or_else(|e| e.into_inner());
        }
    };
    let mut b = [0u8; 64];
    loop {
        let rem = deadline.saturating_duration_since(Instant::now());
        if rem.is_zero() {
            die(75)
        }
        let ms = (rem.as_micros() / 1000 + 1).min(i32::MAX as u128) as c_int;
        let mut p = PollFd {
            fd: 0,
            events: 0x1,
            revents: 0,
        };
        let n = unsafe { poll(&mut p, 1, ms) };
        if n == 0 || (n < 0 && errno() == EINTR) {
            continue;
        }
        let closed = n < 0 || {
            let r = unsafe { read(0, b.as_mut_ptr() as *mut c_void, b.len()) };
            r == 0 || (r < 0 && errno() != EINTR)
        };
        if closed {
            if DONE.load(SeqCst) {
                loop {
                    let rem = deadline.saturating_duration_since(Instant::now());
                    if rem.is_zero() {
                        die(75)
                    }
                    let ms = (rem.as_micros() / 1000 + 1).min(i32::MAX as u128) as c_int;
                    unsafe { poll(null_mut(), 0, ms) };
                }
            }
            die(74)
        }
    }
}

/// Fail-closed post-sandbox self-check (exit 72 on failure).
/// Verifies the profile is applied (these probes are refused via explicit
/// no-report rules; `hadal-sandbox canary` checks the allowlist defaults from
/// outside), hardened runtime is active, and opendirectoryd is unreachable.
fn self_check(root_fsid: Option<[i32; 2]>) -> bool {
    unsafe {
        if sandbox_check(getpid(), null(), 0) != -1 || errno() != EPERM {
            return false;
        }
        if getppid() != -1 || errno() != EPERM {
            return false;
        }
        let mut pid: c_int = 0;
        if pid_for_task(mach_task_self_, &mut pid) != KERN_DENIED {
            return false;
        }
        let (mut names, mut nn, mut types, mut nt) = (null_mut(), 0u32, null_mut(), 0u32);
        if mach_port_names(mach_task_self_, &mut names, &mut nn, &mut types, &mut nt) != KERN_DENIED
        {
            return false;
        }
        if !matches!(File::open("/private/etc/hosts"), Err(e) if e.raw_os_error() == Some(EPERM)) {
            return false;
        }
        let s = socket(2, 2, 0); // AF_INET, SOCK_DGRAM
        if s >= 0 {
            close(s);
            return false;
        }
        if errno() != EPERM {
            return false;
        }
        if !getpwuid(0).is_null() {
            return false;
        }
        let mut flags: u32 = 0;
        if csops(
            getpid(),
            CS_OPS_STATUS,
            &mut flags as *mut u32 as *mut c_void,
            4,
        ) != 0
        {
            return false;
        }
        if flags & CS_REQUIRED != CS_REQUIRED {
            return false;
        }
        let Some(fsid) = root_fsid else { return false };
        let mut buf = [0 as c_char; 1024];
        if fsgetpath(buf.as_mut_ptr(), buf.len(), &fsid, 2) >= 0 || errno() != EPERM {
            return false;
        }
    }
    true
}

fn take_u32(cur: &mut &[u8]) -> Option<usize> {
    let (head, rest) = cur.split_at_checked(4)?;
    *cur = rest;
    Some(u32::from_le_bytes(head.try_into().ok()?) as usize)
}

fn take_bytes<'a>(cur: &mut &'a [u8], len: usize) -> Option<&'a [u8]> {
    let (head, rest) = cur.split_at_checked(len)?;
    *cur = rest;
    Some(head)
}

fn read_input(stdin: &mut File) -> (Vec<u8>, Option<Vec<(String, String)>>) {
    let mut head = [0u8; 4];
    if stdin.read_exact(&mut head).is_err() {
        die(74);
    }
    let first = u32::from_le_bytes(head);
    if first != FRAME_V2_MAGIC {
        let n = first as usize;
        if n > MAX_PROGRAM {
            die(74);
        }
        let mut prog = vec![0u8; n];
        if stdin.read_exact(&mut prog).is_err() {
            die(74);
        }
        return (prog, None);
    }
    let mut plen = [0u8; 4];
    if stdin.read_exact(&mut plen).is_err() {
        die(74);
    }
    let payload_len = u32::from_le_bytes(plen) as usize;
    if payload_len > MAX_FRAME_V2 {
        die(74);
    }
    let mut payload = vec![0u8; payload_len];
    if stdin.read_exact(&mut payload).is_err() {
        die(74);
    }
    let mut cur = payload.as_slice();
    let code_len = take_u32(&mut cur).unwrap_or_else(|| die(74));
    if code_len > MAX_PROGRAM {
        die(74);
    }
    let prog = take_bytes(&mut cur, code_len)
        .unwrap_or_else(|| die(74))
        .to_vec();
    let file_count = take_u32(&mut cur).unwrap_or_else(|| die(74));
    if file_count > cur.len() / 8 {
        die(74);
    }
    let mut files = Vec::with_capacity(file_count);
    let mut total_file_bytes = 0usize;
    for _ in 0..file_count {
        let name_len = take_u32(&mut cur).unwrap_or_else(|| die(74));
        let name_bytes = take_bytes(&mut cur, name_len).unwrap_or_else(|| die(74));
        let body_len = take_u32(&mut cur).unwrap_or_else(|| die(74));
        let body_bytes = take_bytes(&mut cur, body_len).unwrap_or_else(|| die(74));
        total_file_bytes = total_file_bytes
            .checked_add(name_len)
            .and_then(|n| n.checked_add(body_len))
            .unwrap_or_else(|| die(74));
        if total_file_bytes > MAX_FILES_BYTES {
            die(74);
        }
        let name = std::str::from_utf8(name_bytes)
            .unwrap_or_else(|_| die(74))
            .to_owned();
        let body = std::str::from_utf8(body_bytes)
            .unwrap_or_else(|_| die(74))
            .to_owned();
        files.push((name, body));
    }
    if !cur.is_empty() {
        die(74);
    }
    (prog, Some(files))
}

// ---------------------------------------------------------------- main

fn main() {
    std::panic::set_hook(Box::new(|_| die(70)));
    let t0 = Instant::now();
    let args: Vec<String> = std::env::args_os()
        .map(|a| a.into_string().unwrap_or_else(|_| die(64)))
        .collect();
    let o = parse(&args[1..]);
    close_inherited_fds();
    if !o.test.no_sandbox() && unsafe { sandbox_check(getpid(), null(), 0) } == 1 {
        die(71);
    }

    // Mutate the process environment strictly while single-threaded, before
    // spawning the watcher thread or loading JavaScriptCore. CoreFoundation's
    // pre-main constructor has already read __CF_USER_TEXT_ENCODING.
    let strip: Vec<_> = std::env::vars_os()
        .map(|(k, _)| k)
        .filter(|k| k != "TZ")
        .collect();
    for k in strip {
        unsafe { std::env::remove_var(k) };
    }
    if std::env::var_os("TZ").as_deref() != Some(OsStr::new("UTC")) {
        unsafe { std::env::set_var("TZ", "UTC") };
    }
    unsafe {
        std::env::set_var("JSC_useJIT", "0");
        std::env::set_var("JSC_useWasm", "0");
        std::env::set_var("JSC_numberOfGCMarkers", "2");
        getpagesize();
        sysconf(SC_PAGESIZE);
    }
    let root_fsid = unsafe {
        let mut buf = [0u64; 300]; // struct statfs is 2168 bytes; f_fsid is at byte 48
        if statfs(c"/".as_ptr(), buf.as_mut_ptr() as *mut c_void) == 0 {
            let w = buf[6];
            Some([w as u32 as i32, (w >> 32) as u32 as i32])
        } else {
            None
        }
    };

    // Start the watcher thread so its startup overlaps JSC initialization;
    // main waits for it to start before applying the Seatbelt profile.
    std::thread::spawn(watcher);

    if load_jsc().is_err() {
        die(70);
    }
    let j = jsc();
    BUDGET_NS.store((o.budget * 1e9) as u64, Relaxed);
    SLICE_NS.store((o.slice * 1e9) as u64, Relaxed);
    SOFT_NS.store((o.soft * 1e9) as u64, Relaxed);
    REARM.store(o.test.rearm(), Relaxed);
    // Do not warm up Intl or Date before sandbox_init: default-locale resolution
    // opens a live opendirectoryd connection.
    let (ctx, finish) = unsafe {
        let g = (j.group_create)();
        GROUP.store(g as *mut c_void, Relaxed);
        (j.set_limit)(g, o.slice.min(o.budget), Some(should_terminate), null_mut());
        let ctx = (j.ctx_create)(g, null_mut());
        if ctx.is_null() {
            die(70);
        }
        let emit = (j.make_fn)(ctx, null_mut(), Some(emit_cb));
        let pre = eval(ctx, PRELUDE, c"prelude.js").unwrap_or_else(|_| die(70));
        let mut exc: Val = null();
        let pre_obj = (j.to_obj)(ctx, pre, &mut exc);
        if pre_obj.is_null() {
            die(70);
        }
        let fin = (j.call)(
            ctx,
            pre_obj,
            null_mut(),
            1,
            [emit as Val].as_ptr(),
            &mut exc,
        );
        if fin.is_null() {
            die(70);
        }
        let fin_obj = (j.to_obj)(ctx, fin, &mut exc);
        if fin_obj.is_null() {
            die(70);
        }
        (j.protect)(ctx, fin_obj as Val);
        // Prewarm the prelude renderer and JSON/Object helpers (no Intl/Date/CoreFoundation use).
        let err = eval(ctx, "new Error('x')", c"warm.js").unwrap_or_else(|_| die(70));
        let _ = eval(
            ctx,
            "Object.freeze(Object.assign(Object.create(null), JSON.parse('{\"a\":\"b\"}')))",
            c"warm_files.js",
        )
        .unwrap_or_else(|_| die(70));
        for (kind, v) in [(0.0, (j.make_num)(ctx, 42.0)), (1.0, err)] {
            let args = [(j.make_num)(ctx, kind), v];
            let r = (j.call)(ctx, fin_obj, null_mut(), 2, args.as_ptr(), &mut exc);
            if r.is_null() || !(j.is_string)(ctx, r) {
                die(70);
            }
        }
        (ctx, fin_obj)
    };
    OUT.lock().unwrap_or_else(|e| e.into_inner()).clear();
    OUT_TRUNC.store(false, Relaxed);
    let t_engine = t0.elapsed();

    {
        let mut g = WATCH.lock().unwrap_or_else(|e| e.into_inner());
        while !g.0 {
            g = WATCH_CV.wait(g).unwrap_or_else(|e| e.into_inner());
        }
    }

    if set_limits(&o).is_err() {
        die(73);
    }
    if !o.test.no_sandbox() {
        if !o.test.profile_none() {
            let prof = CString::new(o.test.profile()).unwrap_or_else(|_| die(64));
            let mut err: *mut c_char = null_mut();
            if unsafe { sandbox_init(prof.as_ptr(), 0, &mut err) } != 0 {
                if !err.is_null() {
                    unsafe { sandbox_free_error(err) };
                }
                die(71);
            }
        }
        if !self_check(root_fsid) {
            die(72);
        }
    }
    let t_sandbox = t0.elapsed();

    let mut stdin = ManuallyDrop::new(unsafe { File::from_raw_fd(0) });
    let (prog, files) = read_input(&mut stdin);
    START_NS.store(thread_cpu_ns(), Relaxed);
    START_WALL_NS.store(wall_ns(), Relaxed);
    STARTED.store(true, Relaxed);
    let first = next_limit(
        SLICE_NS.load(Relaxed),
        BUDGET_NS.load(Relaxed),
        SOFT_NS.load(Relaxed),
    );
    if first < SLICE_NS.load(Relaxed).min(BUDGET_NS.load(Relaxed)) {
        unsafe {
            (j.set_limit)(
                GROUP.load(Relaxed),
                first as f64 / 1e9,
                Some(should_terminate),
                null_mut(),
            )
        };
    }
    {
        let mut g = WATCH.lock().unwrap_or_else(|e| e.into_inner());
        g.1 = Some(Instant::now() + Duration::from_secs_f64(o.hard));
        WATCH_CV.notify_all();
    }
    let src = String::from_utf8_lossy(&prog).into_owned();
    drop(prog);
    let t_read = t0.elapsed();
    let rendered = unsafe { run_program(ctx, finish, &src, files) };
    let t_eval = t0.elapsed();

    let (console, console_truncated) = {
        let o = OUT.lock().unwrap_or_else(|e| e.into_inner());
        (o.buf.clone(), o.truncated || OUT_TRUNC.load(Relaxed))
    };
    let line = format!(
        "{{\"result\":{rendered},\"console\":{},\"console_truncated\":{console_truncated},\"timed_out\":{},\"callbacks\":{},\"t_us\":{{\"engine\":{},\"sandbox\":{},\"read\":{},\"eval\":{}}}}}\n",
        jesc(&console),
        TIMED_OUT.load(Relaxed),
        CALLBACKS.load(Relaxed),
        t_engine.as_micros(),
        t_sandbox.as_micros(),
        t_read.as_micros(),
        t_eval.as_micros(),
    );
    DONE.store(true, SeqCst);
    write_all(1, line.as_bytes());
    die(0);
}
