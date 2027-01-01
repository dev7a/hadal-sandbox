//! Self-sandboxing Monty Python worker (`hadal-sandbox-py`) for macOS.
//!
//! Runs Pydantic Monty 1.7.0 inside a framework-free executable (linking only
//! `libSystem` and `libiconv`), applies the embedded Seatbelt allowlist (`profiles/py.sb`:
//! 8 BSD syscalls, 1 MIG routine, 3 Mach traps, 0 readable files), verifies
//! confinement via a fail-closed self-check, reads one framed UTF-8 program
//! from stdin, and writes one RFC 8259 JSON line to stdout.
//!
//! ## Host requirements
//! - `MallocLargeCache=0` in the spawn environment (exit 64 without it; prevents
//!   freed large blocks from accumulating in `phys_footprint` against the
//!   `taskpolicy -m 256` cap).
//! - `RLIMIT_STACK >= 4 MiB` (exit 73 below it; Monty container walks need >1 MiB).
//!
//! ## Exit codes
//! - `0`: result JSON line written
//! - `64`: usage / invalid option or missing `MallocLargeCache=0`
//! - `65`: `monty-alloc` hard memory limit exceeded (classified `memory_limit`)
//! - `70`: warm-up failure or internal panic
//! - `71`: `sandbox_init` failed or process was already sandboxed
//! - `72`: post-sandbox self-check failed
//! - `73`: `setrlimit` failed or `RLIMIT_STACK < 4 MiB`
//! - `74`: stdin closed early, malformed frame, or input exceeds code (256 KiB) / files (4 MiB) / v2 frame limit
//! - `75`: wall-clock hard deadline exceeded
//!
//! ## Concurrency & Seatbelt hygiene
//! - All environment mutations run while strictly single-threaded, before
//!   spawning the watcher thread.
//! - The watcher start handshake and deadline wakeup both use pipes (`ready`,
//!   `wake`), so neither thread calls `pthread` mutexes/condvars (`SYS_psynch_*`
//!   is absent from `profiles/py.sb`).
//! - The self-check probes use explicit `(with no-report)` rules to avoid
//!   unified-log spam; `hadal-sandbox canary --engine python` checks the full
//!   allowlist shape from outside.

use std::borrow::Cow;
use std::cell::UnsafeCell;
use std::ffi::{CString, OsStr, c_char, c_int, c_void};
use std::fmt::{self, Write as _};
use std::fs::File;
use std::io::Read;
use std::mem::ManuallyDrop;
use std::os::fd::FromRawFd;
use std::ptr::{null, null_mut};
use std::sync::OnceLock;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering::Relaxed, Ordering::SeqCst};
use std::time::{Duration, Instant};

use monty::{MontyRun, RunProgress};
use monty_types::unstable::{ClassEq, MontyGraph, MontyNode, NodeId, graph_parts};
use monty_types::{
    AssertMessageAnnotations, CompileOptions, DateTimeSource, ExcType, ExtFunctionResult,
    FormatComplex, FormatFloat, MontyException, MontyObject, NameLookupResult, OsFunctionCall,
    OsPolicy, PrintWriter, PrintWriterCallback, ProcessTime, RandomStart, ResourceLimits,
    ResourceTracker, SandboxTimeZone, SleepMode, StringRepr, bytes_repr_fmt,
    format::format_offset_timedelta_repr, string_repr_fmt,
};

#[global_allocator]
static ALLOC: monty_alloc::LimitedAllocator = monty_alloc::LimitedAllocator;

const PROFILE: &str = include_str!("../../../profiles/py.sb");

const MAX_PROGRAM: usize = 256 * 1024;
const MAX_FILES_BYTES: usize = 4 * 1024 * 1024;
const MAX_FRAME_V2: usize = MAX_PROGRAM + MAX_FILES_BYTES + 4096;
const FRAME_V2_MAGIC: u32 = u32::from_le_bytes(*b"HSB2");
const OUT_CAP: usize = 64 * 1024;
const SCRIPT: &str = "program.py";
const TIME_LIMIT: &str = r#"{"ok":false,"error":"time limit exceeded"}"#;
const SOFT_MEMORY: usize = 160 << 20;
const HARD_MEMORY: usize = 224 << 20;
const CPU_SAMPLE_MAX: Duration = Duration::from_millis(1);
const SOFT_WALL_GRACE: Duration = Duration::from_millis(20);
const RECURSION_LIMIT: usize = 1000;
const STACK_MIN: u64 = 4 << 20;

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
    fn pipe(fds: *mut c_int) -> c_int;
    fn clock_gettime(clk: c_int, ts: *mut Timespec) -> c_int;
    fn _exit(code: c_int) -> !;
    fn atexit(f: extern "C" fn()) -> c_int;
    fn setrlimit(res: c_int, rl: *const RLimit) -> c_int;
    fn getrlimit(res: c_int, rl: *mut RLimit) -> c_int;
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

fn jesc(s: &str) -> String {
    let mut o = String::with_capacity(s.len() + 2);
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
    o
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

fn read_byte(fd: c_int) -> bool {
    let mut one = [0u8; 1];
    loop {
        let n = unsafe { read(fd, one.as_mut_ptr() as *mut c_void, 1) };
        if n == 1 {
            return true;
        }
        if n < 0 && errno() == EINTR {
            continue;
        }
        return false;
    }
}

fn clock_ns(clk: c_int) -> u64 {
    let mut ts = Timespec { sec: 0, nsec: 0 };
    unsafe { clock_gettime(clk, &mut ts) };
    ts.sec as u64 * 1_000_000_000 + ts.nsec as u64
}

/// CLOCK_THREAD_CPUTIME_ID (16 on Darwin; `thread_selfusage`).
fn thread_cpu_ns() -> u64 {
    clock_ns(16)
}

// ---------------------------------------------------------------- output line

static DONE: AtomicBool = AtomicBool::new(false);
static LINE_CLAIMED: AtomicBool = AtomicBool::new(false);
static T_ENGINE: AtomicU64 = AtomicU64::new(0);
static T_SANDBOX: AtomicU64 = AtomicU64::new(0);
static T_READ: AtomicU64 = AtomicU64::new(0);
static T0: OnceLock<Instant> = OnceLock::new();
static SAMPLES: AtomicU64 = AtomicU64::new(0);

fn since_start_us() -> u64 {
    T0.get().map_or(0, |t| t.elapsed().as_micros() as u64)
}

fn claim_line() -> bool {
    if LINE_CLAIMED.swap(true, SeqCst) {
        return false;
    }
    DONE.store(true, SeqCst);
    true
}

struct ConsoleText {
    buf: String,
    units: usize,
    truncated: bool,
}

struct SharedConsole {
    lock: AtomicBool,
    text: UnsafeCell<ConsoleText>,
}

unsafe impl Sync for SharedConsole {}

static CONSOLE: SharedConsole = SharedConsole {
    lock: AtomicBool::new(false),
    text: UnsafeCell::new(ConsoleText {
        buf: String::new(),
        units: 0,
        truncated: false,
    }),
};

fn lock_console() -> &'static mut ConsoleText {
    while CONSOLE
        .lock
        .compare_exchange_weak(false, true, SeqCst, Relaxed)
        .is_err()
    {
        std::hint::spin_loop();
    }
    unsafe { &mut *CONSOLE.text.get() }
}

fn console<R>(f: impl FnOnce(&mut ConsoleText) -> R) -> R {
    let r = f(lock_console());
    CONSOLE.lock.store(false, SeqCst);
    r
}

impl ConsoleText {
    fn push_str(&mut self, s: &str) {
        if self.truncated {
            return;
        }
        if self.units + s.len() <= OUT_CAP {
            self.units += utf16_len(s);
            self.buf.push_str(s);
            return;
        }
        for c in s.chars() {
            if !self.push_char(c) {
                return;
            }
        }
    }

    fn push_char(&mut self, c: char) -> bool {
        if self.truncated {
            return false;
        }
        let u = c.len_utf16();
        if self.units + u > OUT_CAP {
            self.truncated = true;
            return false;
        }
        self.units += u;
        self.buf.push(c);
        true
    }
}

struct Console {
    armed: bool,
    soft_at: Instant,
    cpu_start: u64,
    budget_ns: u64,
    sample_every: Duration,
    last_sample: Instant,
}

impl Console {
    fn new() -> Console {
        let now = Instant::now();
        Console {
            armed: false,
            soft_at: now,
            cpu_start: 0,
            budget_ns: 0,
            sample_every: CPU_SAMPLE_MAX,
            last_sample: now,
        }
    }

    fn check_time(&mut self) {
        if !self.armed {
            return;
        }
        let now = Instant::now();
        if now >= self.soft_at {
            self.time_limit();
        }
        if now.saturating_duration_since(self.last_sample) >= self.sample_every {
            self.last_sample = now;
            SAMPLES.fetch_add(1, Relaxed);
            if thread_cpu_ns().saturating_sub(self.cpu_start) >= self.budget_ns {
                self.time_limit();
            }
        }
    }

    fn time_limit(&self) -> ! {
        emit_line(TIME_LIMIT, true)
    }
}

impl PrintWriterCallback for Console {
    fn stdout_write(&mut self, output: Cow<'_, str>) -> Result<(), MontyException> {
        console(|c| c.push_str(&output));
        Ok(())
    }
    fn stdout_push(&mut self, end: char) -> Result<(), MontyException> {
        console(|c| c.push_char(end));
        Ok(())
    }
    fn poll_flush(&mut self) -> Result<(), MontyException> {
        self.check_time();
        Ok(())
    }
}

fn utf16_len(s: &str) -> usize {
    s.chars().count() + s.bytes().filter(|&b| b >= 0xf0).count()
}

/// Fixed-buffer stdout writer (no allocation) so the watcher thread can emit
/// the soft-wall time-limit line safely without calling into the allocator.
struct LineOut {
    buf: [u8; 8192],
    n: usize,
}

impl LineOut {
    fn put(&mut self, mut b: &[u8]) {
        while !b.is_empty() {
            if self.n == self.buf.len() {
                self.flush();
            }
            let k = (self.buf.len() - self.n).min(b.len());
            self.buf[self.n..self.n + k].copy_from_slice(&b[..k]);
            self.n += k;
            b = &b[k..];
        }
    }

    fn flush(&mut self) {
        write_all(1, &self.buf[..self.n]);
        self.n = 0;
    }

    fn json_str(&mut self, s: &str) {
        const HEX: &[u8; 16] = b"0123456789abcdef";
        self.put(b"\"");
        let b = s.as_bytes();
        let mut from = 0;
        for (i, &c) in b.iter().enumerate() {
            let esc: [u8; 6];
            let e: &[u8] = match c {
                b'"' => b"\\\"",
                b'\\' => b"\\\\",
                b'\n' => b"\\n",
                b'\r' => b"\\r",
                b'\t' => b"\\t",
                c if c < 0x20 => {
                    esc = [
                        b'\\',
                        b'u',
                        b'0',
                        b'0',
                        HEX[(c >> 4) as usize],
                        HEX[(c & 15) as usize],
                    ];
                    &esc
                }
                _ => continue,
            };
            self.put(&b[from..i]);
            self.put(e);
            from = i + 1;
        }
        self.put(&b[from..]);
        self.put(b"\"");
    }
}

impl fmt::Write for LineOut {
    fn write_str(&mut self, s: &str) -> fmt::Result {
        self.put(s.as_bytes());
        Ok(())
    }
}

fn write_line(result: &str, timed_out: bool) -> ! {
    let con = lock_console();
    let mut o = LineOut {
        buf: [0; 8192],
        n: 0,
    };
    o.put(b"{\"result\":");
    o.put(result.as_bytes());
    o.put(b",\"console\":");
    o.json_str(&con.buf);
    let _ = writeln!(
        o,
        ",\"console_truncated\":{},\"timed_out\":{timed_out},\"callbacks\":{},\"t_us\":{{\"engine\":{},\"sandbox\":{},\"read\":{},\"eval\":{}}}}}",
        con.truncated,
        SAMPLES.load(Relaxed),
        T_ENGINE.load(Relaxed),
        T_SANDBOX.load(Relaxed),
        T_READ.load(Relaxed),
        since_start_us(),
    );
    o.flush();
    die(0)
}

fn emit_line(result: &str, timed_out: bool) -> ! {
    if claim_line() {
        write_line(result, timed_out)
    }
    loop {
        unsafe { poll(null_mut(), 0, 1000) };
    }
}

// ---------------------------------------------------------------- rendering

struct Capped {
    s: String,
    units: usize,
    cut: bool,
}

impl Capped {
    fn new() -> Capped {
        Capped {
            s: String::new(),
            units: 0,
            cut: false,
        }
    }

    fn cut_to(&mut self, limit: usize) {
        while self.units > limit {
            let Some(c) = self.s.pop() else { break };
            self.units -= c.len_utf16();
            self.cut = true;
        }
    }
}

impl fmt::Write for Capped {
    fn write_str(&mut self, t: &str) -> fmt::Result {
        if self.cut {
            return Err(fmt::Error);
        }
        if self.units + t.len() <= OUT_CAP {
            self.units += utf16_len(t);
            self.s.push_str(t);
            return Ok(());
        }
        for c in t.chars() {
            let u = c.len_utf16();
            if self.units + u > OUT_CAP {
                self.cut = true;
                return Err(fmt::Error);
            }
            self.units += u;
            self.s.push(c);
        }
        Ok(())
    }
}

enum ReprStop {
    Cut,
    IntTooLarge,
    Nested,
}

impl From<fmt::Error> for ReprStop {
    fn from(_: fmt::Error) -> ReprStop {
        ReprStop::Cut
    }
}

const INT_DIGITS_ERROR: &str = "ValueError: Exceeds the limit (4300 digits) for integer string conversion; use sys.set_int_max_str_digits() to increase the limit";
const NESTED_ERROR: &str =
    "RecursionError: maximum recursion depth exceeded while getting the repr of an object";
const DEEPLY_NESTED: &str = "<deeply nested>";

fn bare_name(qualified: &str) -> &str {
    qualified.rsplit('.').next().unwrap_or(qualified)
}

fn tzinfo_repr(w: &mut Capped, offset: i32, name: Option<&str>) -> fmt::Result {
    if offset == 0 && name.is_none() {
        w.write_str(", tzinfo=datetime.timezone.utc")
    } else {
        write!(
            w,
            ", tzinfo=datetime.timezone({}",
            format_offset_timedelta_repr(offset)
        )?;
        if let Some(name) = name {
            write!(w, ", {}", StringRepr(name))?;
        }
        w.write_char(')')
    }
}

struct Open<'g> {
    node: &'g MontyNode,
    i: usize,
    fields: Option<&'g [String]>,
}

fn dataclass_fields<'g>(graph: &'g MontyGraph, node: &MontyNode) -> Option<&'g [String]> {
    let MontyNode::ClassInstance { class_type, .. } = node else {
        return None;
    };
    match graph.node(*class_type) {
        MontyNode::ClassType(c) if c.is_dataclass => match &c.eq {
            ClassEq::Fields(f) => Some(f.as_slice()),
            _ => None,
        },
        _ => None,
    }
}

fn repr(graph: &MontyGraph, root: NodeId, w: &mut Capped) -> Result<(), ReprStop> {
    let mut stack: Vec<Open<'_>> = Vec::new();
    let mut next = Some(root);
    loop {
        if let Some(id) = next.take() {
            let node = graph.node(id);
            if open_node(graph, node, w)? {
                stack.push(Open {
                    node,
                    i: 0,
                    fields: dataclass_fields(graph, node),
                });
            }
        }
        let Some(top) = stack.last_mut() else {
            return Ok(());
        };
        let i = top.i;
        top.i += 1;
        match step(graph, top, i, w)? {
            Some(child) => next = Some(child),
            None => {
                close_node(top.node, w)?;
                stack.pop();
            }
        }
    }
}

fn open_node(graph: &MontyGraph, node: &MontyNode, w: &mut Capped) -> Result<bool, ReprStop> {
    match node {
        MontyNode::List(_) => w.write_char('[')?,
        MontyNode::Tuple(_) => w.write_char('(')?,
        MontyNode::Set(ids) if ids.is_empty() => {
            w.write_str("set()")?;
            return Ok(false);
        }
        MontyNode::Set(_) | MontyNode::Dict(_) => w.write_char('{')?,
        MontyNode::FrozenSet(ids) if ids.is_empty() => {
            w.write_str("frozenset()")?;
            return Ok(false);
        }
        MontyNode::FrozenSet(_) => w.write_str("frozenset({")?,
        MontyNode::NamedTuple { type_name, .. } => {
            w.write_str(type_name)?;
            w.write_char('(')?;
        }
        MontyNode::ClassInstance { class_type, .. } => {
            let (name, dataclass) = match graph.node(*class_type) {
                MontyNode::ClassType(c) => (c.name.as_str(), c.is_dataclass),
                _ => ("object", false),
            };
            if dataclass {
                w.write_str(name)?;
                w.write_char('(')?;
            } else {
                write!(w, "<__main__.{name} object>")?;
                return Ok(false);
            }
        }
        leaf => {
            leaf_repr(leaf, w)?;
            return Ok(false);
        }
    }
    Ok(true)
}

fn step(
    graph: &MontyGraph,
    top: &mut Open<'_>,
    i: usize,
    w: &mut Capped,
) -> Result<Option<NodeId>, ReprStop> {
    let sep = |w: &mut Capped, k: usize| if k > 0 { w.write_str(", ") } else { Ok(()) };
    let node = top.node;
    if let (Some(f), MontyNode::ClassInstance { attrs, .. }) = (top.fields, node) {
        if i == f.len() {
            return Ok(None);
        }
        if !(i < attrs.len()
            && matches!(graph.node(attrs[i].0), MontyNode::String(k) if *k == f[i]))
        {
            top.fields = None;
        }
    }
    Ok(match node {
        MontyNode::List(ids)
        | MontyNode::Tuple(ids)
        | MontyNode::Set(ids)
        | MontyNode::FrozenSet(ids) => {
            if i < ids.len() {
                sep(w, i)?;
                Some(ids[i])
            } else {
                None
            }
        }
        MontyNode::Dict(pairs) => {
            let k = i / 2;
            if k >= pairs.len() {
                None
            } else if i.is_multiple_of(2) {
                sep(w, k)?;
                Some(pairs[k].0)
            } else {
                w.write_str(": ")?;
                Some(pairs[k].1)
            }
        }
        MontyNode::NamedTuple {
            field_names,
            values,
            ..
        } => {
            if i < values.len() {
                sep(w, i)?;
                w.write_str(field_names.get(i).map_or("?", String::as_str))?;
                w.write_char('=')?;
                Some(values[i])
            } else {
                None
            }
        }
        MontyNode::ClassInstance { attrs, .. } => {
            if i < attrs.len() {
                sep(w, i)?;
                match graph.node(attrs[i].0) {
                    MontyNode::String(k) => w.write_str(k)?,
                    other => leaf_repr(other, w)?,
                }
                w.write_char('=')?;
                Some(attrs[i].1)
            } else {
                None
            }
        }
        _ => None,
    })
}

fn close_node(node: &MontyNode, w: &mut Capped) -> Result<(), ReprStop> {
    match node {
        MontyNode::List(_) => w.write_char(']')?,
        MontyNode::Tuple(ids) if ids.len() == 1 => w.write_str(",)")?,
        MontyNode::Tuple(_) | MontyNode::NamedTuple { .. } | MontyNode::ClassInstance { .. } => {
            w.write_char(')')?
        }
        MontyNode::Set(_) | MontyNode::Dict(_) => w.write_char('}')?,
        MontyNode::FrozenSet(_) => w.write_str("})")?,
        _ => {}
    }
    Ok(())
}

fn leaf_repr(node: &MontyNode, w: &mut Capped) -> Result<(), ReprStop> {
    match node {
        MontyNode::Ellipsis => w.write_str("Ellipsis")?,
        MontyNode::NotImplemented => w.write_str("NotImplemented")?,
        MontyNode::None => w.write_str("None")?,
        MontyNode::Bool(true) => w.write_str("True")?,
        MontyNode::Bool(false) => w.write_str("False")?,
        MontyNode::Int(v) => write!(w, "{v}")?,
        MontyNode::BigInt(v) => {
            let bits = v.bits();
            if bits >= 14286 {
                return Err(ReprStop::IntTooLarge);
            }
            let s = v.to_string();
            if bits == 14285 && s.trim_start_matches('-').len() > 4300 {
                return Err(ReprStop::IntTooLarge);
            }
            w.write_str(&s)?;
        }
        MontyNode::Float(v) => write!(w, "{}", FormatFloat(*v))?,
        MontyNode::Complex(c) => write!(
            w,
            "{}",
            FormatComplex {
                real: c.real,
                imag: c.imag
            }
        )?,
        MontyNode::String(s) => string_repr_fmt(s, w)?,
        MontyNode::Bytes(b) => bytes_repr_fmt(b, w)?,
        MontyNode::Date(d) => write!(w, "datetime.date({}, {}, {})", d.year, d.month, d.day)?,
        MontyNode::DateTime(d) => {
            write!(
                w,
                "datetime.datetime({}, {}, {}, {}, {}",
                d.year, d.month, d.day, d.hour, d.minute
            )?;
            if d.second != 0 || d.microsecond != 0 {
                write!(w, ", {}", d.second)?;
            }
            if d.microsecond != 0 {
                write!(w, ", {}", d.microsecond)?;
            }
            if let Some(off) = d.offset_seconds {
                tzinfo_repr(w, off, d.timezone_name.as_deref())?;
            }
            w.write_char(')')?;
        }
        MontyNode::Time(t) => {
            write!(w, "datetime.time({}, {}", t.hour, t.minute)?;
            if t.second != 0 || t.microsecond != 0 {
                write!(w, ", {}", t.second)?;
            }
            if t.microsecond != 0 {
                write!(w, ", {}", t.microsecond)?;
            }
            if let Some(off) = t.offset_seconds {
                tzinfo_repr(w, off, t.timezone_name.as_deref())?;
            }
            if t.fold != 0 {
                write!(w, ", fold={}", t.fold)?;
            }
            w.write_char(')')?;
        }
        MontyNode::TimeDelta(d) => {
            if d.days == 0 && d.seconds == 0 && d.microseconds == 0 {
                w.write_str("datetime.timedelta(0)")?;
            } else {
                w.write_str("datetime.timedelta(")?;
                let mut first = true;
                for (name, v) in [
                    ("days", d.days as i64),
                    ("seconds", d.seconds as i64),
                    ("microseconds", d.microseconds as i64),
                ] {
                    if v != 0 {
                        if !first {
                            w.write_str(", ")?;
                        }
                        write!(w, "{name}={v}")?;
                        first = false;
                    }
                }
                w.write_char(')')?;
            }
        }
        MontyNode::TimeZone(tz) => {
            if tz.offset_seconds == 0 && tz.name.is_none() {
                w.write_str("datetime.timezone.utc")?;
            } else {
                write!(
                    w,
                    "datetime.timezone({}",
                    format_offset_timedelta_repr(tz.offset_seconds)
                )?;
                if let Some(name) = &tz.name {
                    write!(w, ", {}", StringRepr(name))?;
                }
                w.write_char(')')?;
            }
        }
        MontyNode::Decimal(text) => write!(w, "Decimal('{text}')")?,
        MontyNode::Exception { exc_type, arg } => {
            let name: &'static str = (*exc_type).into();
            w.write_str(bare_name(name))?;
            w.write_char('(')?;
            if let Some(arg) = arg {
                string_repr_fmt(arg, w)?;
            }
            w.write_char(')')?;
        }
        MontyNode::Type(t) => write!(w, "<class '{t}'>")?,
        MontyNode::ClassType(c) => write!(w, "<class '{}'>", c.name)?,
        MontyNode::BuiltinFunction(f) => write!(w, "<built-in function {f}>")?,
        MontyNode::Function { name, .. } => write!(w, "<function {name}>")?,
        MontyNode::Path(p) => {
            w.write_str("PosixPath(")?;
            string_repr_fmt(p, w)?;
            w.write_char(')')?;
        }
        MontyNode::FileHandle(h) => write!(w, "{h}")?,
        MontyNode::Module { name, .. } => write!(w, "<module {}>", StringRepr(name))?,
        MontyNode::Repr(s) if s == DEEPLY_NESTED => return Err(ReprStop::Nested),
        MontyNode::Repr(s) | MontyNode::Cycle(s) => w.write_str(s)?,
        _ => w.write_str("...")?,
    }
    Ok(())
}

fn ok_json(t: &Capped) -> String {
    format!(
        "{{\"ok\":true,\"result\":{}{}}}",
        jesc(&t.s),
        if t.cut { ",\"truncated\":true" } else { "" }
    )
}

fn err_json(t: &Capped) -> String {
    format!(
        "{{\"ok\":false,\"error\":{}{}}}",
        jesc(&t.s),
        if t.cut { ",\"truncated\":true" } else { "" }
    )
}

fn err_text(s: &str) -> String {
    let mut t = Capped::new();
    let _ = t.write_str(s);
    err_json(&t)
}

fn render_result(obj: &MontyObject) -> String {
    let (graph, root) = graph_parts(obj);
    let mut t = Capped::new();
    match graph.node(root) {
        MontyNode::None => return r#"{"ok":true,"result":null}"#.to_string(),
        MontyNode::String(s) => {
            let _ = t.write_str(s);
        }
        _ => match repr(graph, root, &mut t) {
            Ok(()) | Err(ReprStop::Cut) => {}
            Err(ReprStop::IntTooLarge) => return err_text(INT_DIGITS_ERROR),
            Err(ReprStop::Nested) => return err_text(NESTED_ERROR),
        },
    }
    ok_json(&t)
}

fn write_frames(e: &MontyException, header: bool, w: &mut Capped) -> fmt::Result {
    let tb = e.traceback();
    if header && !tb.is_empty() {
        w.write_str("Traceback (most recent call last):\n")?;
    }
    let mut i = 0;
    while i < tb.len() {
        let a = &tb[i];
        let mut n = 1;
        while i + n < tb.len() && {
            let b = &tb[i + n];
            a.filename == b.filename && a.start.line == b.start.line && a.frame_name == b.frame_name
        } {
            n += 1;
        }
        for f in &tb[i..i + n.min(3)] {
            write!(w, "{f}")?;
        }
        if n > 3 {
            writeln!(w, "  [Previous line repeated {} more times]", n - 3)?;
        }
        i += n;
    }
    Ok(())
}

/// Formats an exception traceback and final `Type: message` line, preserving
/// the final error line when long frames exceed half of `OUT_CAP`.
fn error_json(e: &MontyException, header: bool) -> String {
    const HALF: usize = OUT_CAP / 2;
    let mut f = Capped::new();
    let _ = write_frames(e, header, &mut f);
    let mut t = Capped::new();
    let name: &'static str = e.exc_type().into();
    let _ = match e.message() {
        Some(m) if !m.is_empty() => write!(t, "{name}: {m}"),
        _ => t.write_str(name),
    };
    if !f.cut && !t.cut && f.units + t.units <= OUT_CAP {
        f.s.push_str(&t.s);
        return err_json(&f);
    }
    if !f.cut && f.units <= OUT_CAP - HALF {
        t.cut_to(OUT_CAP - f.units);
    } else {
        t.cut_to(HALF);
        f.cut_to(OUT_CAP - t.units - 1);
        if !f.s.ends_with('\n') {
            f.s.push('\n');
        }
    }
    f.s.push_str(&t.s);
    f.cut = true;
    err_json(&f)
}

fn runtime_error_json(e: &MontyException) -> String {
    error_json(e, true)
}

fn compile_error_json(e: &MontyException) -> String {
    error_json(e, false)
}

// ---------------------------------------------------------------- execution

fn os_policy() -> OsPolicy {
    OsPolicy {
        datetime: DateTimeSource::System,
        timezone: SandboxTimeZone::utc(),
        sleep: SleepMode::Zero,
        process_time: ProcessTime::Zero,
        random_start: RandomStart::System,
    }
}

fn compile_options() -> CompileOptions {
    CompileOptions {
        assert_message_annotations: AssertMessageAnnotations::Off,
        source_scan_threshold: 0,
    }
}

fn answer(call: OsFunctionCall) -> ExtFunctionResult {
    match call {
        OsFunctionCall::Getenv(a) => ExtFunctionResult::Return(a.default),
        OsFunctionCall::GetEnviron => ExtFunctionResult::Return(MontyObject::dict([])),
        other => other.no_handler_result(),
    }
}

fn run(
    src: String,
    files: Option<Vec<(String, String)>>,
    con: &mut Console,
    limits: Option<(Duration, usize, Instant)>,
) -> String {
    let (input_names, input_values) = match files {
        Some(entries) => {
            let files_dict = MontyObject::dict(
                entries
                    .into_iter()
                    .map(|(k, v)| (MontyObject::string(k), MontyObject::string(v))),
            );
            (vec!["FILES".to_string()], vec![files_dict])
        }
        None => (Vec::new(), Vec::new()),
    };
    let runner = match MontyRun::new(src, SCRIPT, input_names, compile_options()) {
        Ok(r) => r.with_os_policy(os_policy()),
        Err(e) => return compile_error_json(&e),
    };
    let mut rl = ResourceLimits::default().max_recursion_depth(RECURSION_LIMIT);
    let mut soft_at = None;
    if let Some((soft, mem, at)) = limits {
        con.check_time();
        let left = soft.saturating_sub(at.elapsed());
        if left.is_zero() {
            con.time_limit();
        }
        rl = rl.max_feed_duration(left).max_memory(mem);
        soft_at = Some(at + soft);
    }
    let tracker = ResourceTracker::new(rl);
    let mut progress = runner.start(input_values, tracker, PrintWriter::Callback(&mut *con));
    loop {
        let p = match progress {
            Ok(p) => p,
            Err(e) => {
                if e.exc_type() == ExcType::TimeoutError
                    && e.message()
                        .is_some_and(|m| m.starts_with("feed time limit exceeded"))
                    && soft_at.is_some_and(|s| Instant::now() + Duration::from_millis(1) >= s)
                {
                    con.time_limit();
                }
                return runtime_error_json(&e);
            }
        };
        progress = match p {
            RunProgress::Complete(obj) => return render_result(&obj),
            RunProgress::OsCall(c) => {
                con.check_time();
                c.resume_with(PrintWriter::Callback(&mut *con), answer)
            }
            RunProgress::NameLookup(n) => {
                con.check_time();
                n.resume(
                    NameLookupResult::Undefined,
                    PrintWriter::Callback(&mut *con),
                )
            }
            RunProgress::FunctionCall(f) if f.object_id.is_none() => {
                con.check_time();
                let name = f.function_name.clone();
                f.resume(
                    ExtFunctionResult::NotFound(name),
                    PrintWriter::Callback(&mut *con),
                )
            }
            RunProgress::FunctionCall(f) => f.abort(no_host(), PrintWriter::Callback(&mut *con)),
            RunProgress::ResolveFutures(r) => r.abort(no_host(), PrintWriter::Callback(&mut *con)),
        };
    }
}

fn no_host() -> MontyException {
    MontyException::new(
        ExcType::RuntimeError,
        Some("no host functions are available".to_string()),
    )
}

const WARM: &[(&str, &str)] = &[
    (
        "import sys, typing, asyncio, pathlib, os, os.path, posixpath, math, json, re, datetime, unicodedata\n\
         import itertools, dataclasses, collections, functools, base64, binascii, random, copy, time, hashlib\n\
         import bisect, csv, tomllib, decimal, fnmatch, statistics, colorsys, keyword, stat\n\
         @dataclasses.dataclass\nclass P:\n    x: int\n    y: str = 'a'\n\
         class Q:\n    pass\n\
         d = {'a': [1, 2.5, 'x', None, (1,), {1, 2}, frozenset(), b'b', 1j, 2**100], 'b': P(1), 'q': Q()}\n\
         s = json.dumps({'k': [1, 2.5, None, 'x\\u00e9']}, sort_keys=True); json.loads(s)\n\
         re.compile(r'(\\d+)-(\\w+)').findall('12-ab 34-cd'); re.sub(r'\\s+', ' ', 'a  b'); re.search(r'(?<=a)b', 'ab')\n\
         t = datetime.datetime(2001, 1, 2, 3, 4, 5, tzinfo=datetime.timezone.utc) + datetime.timedelta(days=1, seconds=7)\n\
         t.isoformat(); t.strftime('%Y-%m-%d %H:%M:%S %Z'); datetime.datetime.now(); datetime.date.today(); time.time(); time.monotonic()\n\
         hashlib.sha256(b'x').hexdigest(); hashlib.sha512(b'x').hexdigest(); hashlib.md5(b'x').hexdigest(); hashlib.sha1(b'x').hexdigest()\n\
         random.random(); random.seed(1); random.random(); random.seed('s'); random.shuffle([1, 2, 3]); random.Random().random()\n\
         len(str(2**10000)); len(str(-(2**14284)))\n\
         try:\n    str(10**5000)\nexcept ValueError:\n    pass\n\
         try:\n    1/0\nexcept ZeroDivisionError as e:\n    str(e)\n\
         print('warm', 1, 2.5, None, d['a'], sep=' ', end='\\n')\n\
         f'{1.5:.2f} {\"x\":>4} {123456789:,} {0.1+0.2!r}'; '%s %d %.3f' % ('a', 1, 2.0)\n\
         sorted([3, 1, 2], key=lambda v: -v); sum(x * x for x in range(1000)); [c.upper() for c in 'abc']\n\
         collections.Counter('abca').most_common(1); collections.deque([1, 2]).appendleft(0); collections.defaultdict(list)['k'].append(1)\n\
         collections.namedtuple('N', 'a b')(1, 2)\n\
         decimal.Decimal('1.10') + decimal.Decimal('2.205'); statistics.mean([1, 2, 3]); statistics.median([1, 2, 3, 4]); statistics.stdev([1, 2, 3])\n\
         math.sqrt(2); math.factorial(20); math.gcd(12, 18); math.isclose(1.0, 1.0); math.fsum([0.1] * 10); math.log(10)\n\
         unicodedata.name('a'); unicodedata.normalize('NFC', 'e\\u0301'); base64.b64encode(b'xyz'); binascii.hexlify(b'ab')\n\
         list(itertools.permutations([1, 2, 3])); functools.reduce(lambda a, b: a + b, [1, 2, 3]); copy.deepcopy(d)\n\
         bisect.bisect([1, 2, 3], 2); fnmatch.fnmatch('a.py', '*.py'); tomllib.loads('a = 1'); list(csv.reader(['a,b']))\n\
         'x'.encode('utf-8').decode('utf-8'); 'ab'.center(6, '*'); 'A b'.split(); ' '.join(['a', 'b']); 'abc'.find('c')\n\
         async def co():\n    await asyncio.sleep(0)\n    return 1\n\
         asyncio.run(co())\n\
         try:\n    open('/x')\nexcept OSError:\n    pass\n\
         try:\n    import nosuchmodule\nexcept ImportError:\n    pass\n\
         try:\n    undefined_name\nexcept NameError:\n    pass\n\
         os.getenv('HOME', 'h'); dict(os.environ); time.sleep(0.01); time.process_time(); sys.version\n\
         d",
        r#"{"ok":true,"result":"{'a': [1, 2.5, 'x', None, (1,), {1, 2}, frozenset(), b'b', 1j, 1267650600228229401496703205376], 'b': P(x=1, y='a'), 'q': <__main__.Q object>}"}"#,
    ),
    (
        "def f(n):\n    return g(n)\ndef g(n):\n    return 1 / n\nf(0)",
        r#"{"ok":false,"error":"Traceback (most recent call last):\n"#,
    ),
    (
        "x = (\n",
        r#"{"ok":false,"error":"  File \"program.py\", line "#,
    ),
];

fn warm_up() {
    for (src, want) in WARM {
        let mut con = Console::new();
        if !run(src.to_string(), None, &mut con, None).starts_with(want) {
            die(70);
        }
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
    no_warm: bool,
    soft_mem: Option<usize>,
    hard_mem: Option<usize>,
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
    fn profile(&self) -> &str {
        self.profile_text.as_deref().unwrap_or(PROFILE)
    }
    fn warm(&self) -> bool {
        !self.no_warm
    }
    fn soft_mem(&self) -> usize {
        self.soft_mem.unwrap_or(SOFT_MEMORY)
    }
    fn hard_mem(&self) -> usize {
        self.hard_mem.unwrap_or(HARD_MEMORY)
    }
    fn take(&mut self, a: &str, val: &mut dyn FnMut() -> String) -> bool {
        let mib = |v: String| -> usize {
            v.parse::<usize>()
                .ok()
                .filter(|m| (1..=4096).contains(m))
                .unwrap_or_else(|| die(64))
                << 20
        };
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
            "--no-warm" => self.no_warm = true,
            "--max-memory" => self.soft_mem = Some(mib(val())),
            "--hard-memory" => self.hard_mem = Some(mib(val())),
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
    fn profile(&self) -> &str {
        PROFILE
    }
    fn warm(&self) -> bool {
        true
    }
    fn soft_mem(&self) -> usize {
        SOFT_MEMORY
    }
    fn hard_mem(&self) -> usize {
        HARD_MEMORY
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

fn stack_ok() -> bool {
    let mut st = RLimit { cur: 0, max: 0 };
    unsafe { getrlimit(3, &mut st) == 0 && st.cur >= STACK_MIN }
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

static DEADLINE_NS: AtomicU64 = AtomicU64::new(0);
static SOFT_NS: AtomicU64 = AtomicU64::new(0);

/// Watcher thread: closes `ready_w` once thread startup is complete (EOF on
/// `ready_r` guarantees `close(ready_w)` finished before `main` can call
/// `sandbox_init`), then blocks on `read(wake_r)` until the program is read.
/// Never calls pthread mutex/condvar primitives (`SYS_psynch_*` is absent
/// from `profiles/py.sb`).
fn watcher(ready_w: c_int, wake_r: c_int) {
    unsafe { close(ready_w) };
    if !read_byte(wake_r) {
        die(70)
    }
    let Some(t0) = T0.get() else { die(70) };
    let deadline = *t0 + Duration::from_nanos(DEADLINE_NS.load(SeqCst));
    let mut soft = Some(*t0 + Duration::from_nanos(SOFT_NS.load(SeqCst)));
    let mut b = [0u8; 64];
    loop {
        let now = Instant::now();
        if now >= deadline {
            die(75)
        }
        if let Some(s) = soft
            && now >= s
        {
            soft = None;
            if claim_line() {
                write_line(TIME_LIMIT, true)
            }
        }
        let until = soft.map_or(deadline, |s| s.min(deadline));
        let ms = (until.saturating_duration_since(now).as_micros() / 1000 + 1).min(i32::MAX as u128)
            as c_int;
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

/// monty-alloc ends the process via `std::process::exit(65)` on hard OOM;
/// intercepting atexit ends immediately without running C teardown handlers.
extern "C" fn exit_now() {
    die(65)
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

fn decode(prog: Vec<u8>) -> Result<String, String> {
    match String::from_utf8(prog) {
        Ok(mut s) => {
            if s.starts_with('\u{feff}') {
                s.drain(..3);
            }
            Ok(s)
        }
        Err(e) => {
            let at = e.utf8_error().valid_up_to();
            Err(err_text(&format!(
                "SyntaxError: the program is not valid UTF-8 (invalid byte at offset {at})"
            )))
        }
    }
}

// ---------------------------------------------------------------- main

fn main() {
    std::panic::set_hook(Box::new(|_| die(70)));
    let _ = T0.set(Instant::now());
    let args: Vec<String> = std::env::args_os()
        .map(|a| a.into_string().unwrap_or_else(|_| die(64)))
        .collect();
    let o = parse(&args[1..]);
    if std::env::var_os("MallocLargeCache").as_deref() != Some(OsStr::new("0")) {
        die(64);
    }
    if !stack_ok() {
        die(73);
    }
    close_inherited_fds();
    if !o.test.no_sandbox() && unsafe { sandbox_check(getpid(), null(), 0) } == 1 {
        die(71);
    }

    // Mutate environment strictly while single-threaded, before spawning watcher.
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

    let mut ready = [0 as c_int; 2];
    let mut wake = [0 as c_int; 2];
    if unsafe { pipe(ready.as_mut_ptr()) } != 0 || unsafe { pipe(wake.as_mut_ptr()) } != 0 {
        die(70);
    }
    let (ready_r, ready_w) = (ready[0], ready[1]);
    let (wake_r, wake_w) = (wake[0], wake[1]);
    std::thread::spawn(move || watcher(ready_w, wake_r));

    if o.test.warm() {
        warm_up();
    }
    console(|c| {
        *c = ConsoleText {
            buf: String::new(),
            units: 0,
            truncated: false,
        }
    });

    // Wait for EOF on ready_r (guarantees watcher started and closed ready_w
    // before sandbox_init), then close ready_r before set_limits.
    let mut dummy = [0u8; 1];
    loop {
        let n = unsafe { read(ready_r, dummy.as_mut_ptr() as *mut c_void, 1) };
        if n == 0 {
            break;
        }
        if n < 0 && errno() == EINTR {
            continue;
        }
        die(70);
    }
    unsafe { close(ready_r) };

    // Take the memory baseline after warm-up and watcher startup.
    if monty_alloc::set_hard_limit(Some(o.test.hard_mem())).is_err() {
        die(70);
    }
    if unsafe { atexit(exit_now) } != 0 {
        die(70);
    }
    T_ENGINE.store(since_start_us(), Relaxed);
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
    T_SANDBOX.store(since_start_us(), Relaxed);

    let mut stdin = ManuallyDrop::new(unsafe { File::from_raw_fd(0) });
    let (prog, files) = read_input(&mut stdin);
    let read_at = Instant::now();
    let mut con = Console::new();
    con.cpu_start = thread_cpu_ns();
    con.budget_ns = (o.budget * 1e9) as u64;
    con.soft_at = read_at + Duration::from_secs_f64(o.soft);
    con.sample_every = Duration::from_secs_f64(o.slice).min(CPU_SAMPLE_MAX);
    con.last_sample = read_at;
    con.armed = true;
    let t0 = *T0.get().unwrap_or_else(|| die(70));
    let after_t0 = |d: Duration| (read_at + d).saturating_duration_since(t0).as_nanos() as u64;
    DEADLINE_NS.store(after_t0(Duration::from_secs_f64(o.hard)), SeqCst);
    SOFT_NS.store(
        after_t0(Duration::from_secs_f64(o.soft) + SOFT_WALL_GRACE),
        SeqCst,
    );
    write_all(wake_w, b"d");
    T_READ.store(since_start_us(), Relaxed);
    let result = match decode(prog) {
        Ok(src) => run(
            src,
            files,
            &mut con,
            Some((Duration::from_secs_f64(o.soft), o.test.soft_mem(), read_at)),
        ),
        Err(e) => e,
    };
    emit_line(&result, false)
}
