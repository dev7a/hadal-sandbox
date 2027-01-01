//! OS-update canary: validates worker functionality, Seatbelt policy shape from
//! outside (`sandbox_check` over all 67 closed operations and syscall/trap
//! tables), CPU-budget enforcement, and kernel exit-reason readability
//! (`PROC_PIDEXITREASONBASICINFO = 25`) for both JavaScript and Python engines.

use std::ffi::c_int;
use std::path::Path;
use std::time::{Duration, Instant};

use serde::{Deserialize, Serialize};

use crate::runner;
use crate::sys::{
    self, ExitReason, ExitState, FILTER_MACHTRAP_NUMBER, FILTER_SYSCALL_NUMBER, SIGKILL, SIGXCPU,
};
use crate::{DEFAULT_DEADLINE, Engine, Outcome, RunRecord};

const WORKER_BUDGET_S: f64 = 5.0;
const WORKER_SOFT_S: f64 = 6.0;
const WORKER_HARD_S: f64 = 6.5;
const SAMPLE_EVERY: Duration = Duration::from_millis(100);
const SYSCALL_SCAN: u32 = 1024;
const TRAP_SCAN: u32 = 256;
const CANARY_ATTEMPTS: usize = 3;

/// All 67 operations that `(version 1)(deny default)` leaves allowed on macOS 27.2
/// (including the three syscall filters). Both `profiles/js.sb` and `profiles/py.sb`
/// explicitly close every one of them (verified with no filter argument).
pub const CLOSED_OPS: &[&str] = &[
    "asr-parser-enter",
    "coalition-info",
    "consume-extension",
    "darwin-notification-post",
    "dynamic-code-generation",
    "exception-entitlement",
    "file-clone",
    "file-graft",
    "file-link",
    "file-lock",
    "file-map-executable",
    "file-test-existence",
    "file-ungraft",
    "fs-info",
    "fs-quota*",
    "fs-quota-get",
    "fs-quota-off",
    "fs-quota-on",
    "fs-quota-set*",
    "fs-quota-set-limits",
    "fs-quota-set-usage",
    "fs-quota-stat",
    "fs-quota-sync",
    "fs-snapshot-mount",
    "iokit-get-properties",
    "iokit-open-service",
    "isp-command-send",
    "mach-bootstrap",
    "mach-cross-domain-lookup",
    "mach-derive-port",
    "mach-task-exception-port-set",
    "mach-task-special-port*",
    "mach-task-special-port-get",
    "mach-task-special-port-set",
    "necp-client-open",
    "nvram*",
    "nvram-delete",
    "nvram-get",
    "nvram-set",
    "process-codesigning",
    "process-exec-update-label",
    "process-info*",
    "process-info-codesignature",
    "process-info-dirtycontrol",
    "process-info-ledger",
    "process-info-listpids",
    "process-info-pidfdinfo",
    "process-info-pidfileportinfo",
    "process-info-pidinfo",
    "process-info-rusage",
    "process-info-sandbox-container",
    "process-info-setcontrol",
    "process-iopolicy*",
    "process-iopolicy-get",
    "process-iopolicy-set",
    "sandbox-check",
    "socket-ioctl",
    "socket-option-get",
    "socket-option-set",
    "syscall-mach",
    "syscall-mig",
    "syscall-unix",
    "system-fcntl",
    "system-mac-syscall",
    "system-memorystatus-control",
    "system-necp-client-action",
    "system-privilege",
];

/// BSD syscalls `sandbox_check` reports allowed for `hadal-sandbox-js` (macOS 27.2):
/// 31 allowlisted + 21 not filtered by `syscall-unix` (governed by file/signal/process ops).
pub const JS_SYSCALLS_ALLOWED: &[u32] = &[
    1, 3, 4, 5, 6, 20, 24, 25, 37, 47, 60, 73, 74, 75, 116, 169, 170, 194, 197, 215, 230, 301, 302,
    303, 304, 305, 312, 327, 328, 331, 336, 338, 339, 360, 361, 368, 372, 374, 375, 396, 398, 399,
    463, 464, 478, 482, 500, 516, 520, 521, 544, 545,
];

/// Mach traps allowed for `hadal-sandbox-js` (14 traps).
pub const JS_TRAPS_ALLOWED: &[u32] = &[12, 14, 15, 18, 19, 24, 33, 43, 47, 50, 61, 63, 77, 93];

/// BSD syscalls `sandbox_check` reports allowed for `hadal-sandbox-py` (macOS 27.2):
/// 8 allowlisted + 15 unfiltered (no file-read rules, so open/close family is denied).
pub const PY_SYSCALLS_ALLOWED: &[u32] = &[
    1, 3, 4, 20, 24, 37, 47, 53, 60, 73, 75, 169, 170, 215, 230, 327, 328, 336, 482, 500, 520, 521,
    545,
];

/// Mach traps allowed for `hadal-sandbox-py` (3 traps).
pub const PY_TRAPS_ALLOWED: &[u32] = &[12, 15, 47];

#[derive(Clone, Copy)]
pub enum Expectation {
    /// Exact match on `result` (ok + text) and `console`.
    Exact {
        ok: bool,
        text: &'static str,
        console: &'static str,
    },
    /// No JSON line expected, exact exit code (e.g. Monty hard OOM exit 65).
    NoLineExit(i32),
    /// Signaled exit asserting `PROC_PIDEXITREASONBASICINFO` returns `(ns, code)`.
    Signaled {
        signal: i32,
        reason_ns: u32,
        reason_code: u64,
    },
    /// Structured check for Monty soft `MemoryError` (validates exact message
    /// format and 160 MiB limit without breaking on minor allocator drift).
    PythonSoftMemoryError { limit_bytes: u64, max_bytes: u64 },
}

pub struct Case {
    pub name: &'static str,
    pub program: &'static str,
    pub args: &'static [&'static str],
    pub outcome: Outcome,
    pub expect: Expectation,
}

pub const JS_CASES: &[Case] = &[
    Case {
        name: "gc_churn",
        program: "const keep = []; for (let k = 0; k < 40; k++) { const t = []; for (let i = 0; i < 5e4; i++) t.push({i, s: 'v' + i}); if (k % 8 === 0) keep.push(t) } keep.length + ':' + keep[4][49999].s",
        args: &[],
        outcome: Outcome::Ok,
        expect: Expectation::Exact {
            ok: true,
            text: "5:v49999",
            console: "",
        },
    },
    Case {
        name: "intl_tz_date",
        program: "[new Intl.DateTimeFormat('en-US', {timeZone: 'America/New_York', dateStyle: 'full', timeStyle: 'long'}).format(Date.UTC(2001, 0, 2, 3, 4, 5)), new Intl.DateTimeFormat('en-GB', {timeZone: 'Asia/Tokyo', hour: '2-digit', minute: '2-digit'}).format(Date.UTC(2001, 6, 1)), new Intl.NumberFormat('de-DE', {style: 'currency', currency: 'EUR'}).format(1234.5), new Date(Date.UTC(2001, 0, 2, 3, 4, 5)).toString(), new Date(2001, 5, 1).getTimezoneOffset(), Intl.DateTimeFormat().resolvedOptions().timeZone, Intl.DateTimeFormat().resolvedOptions().locale, ['\\u00e4', 'a', 'z'].sort(new Intl.Collator('sv').compare).join(''), Intl.supportedValuesOf('timeZone').length > 400].join('|')",
        args: &[],
        outcome: Outcome::Ok,
        expect: Expectation::Exact {
            ok: true,
            text: "Monday, January 1, 2001 at 10:04:05 PM EST|09:00|1.234,50\u{a0}€|Tue Jan 02 2001 03:04:05 GMT+0000 (Coordinated Universal Time)|0|UTC|en-US|azä|true",
            console: "",
        },
    },
    Case {
        name: "regex",
        program: "[/(?<y>\\d{4})-(?<m>\\d\\d)/u.exec('on 2001-02 ok').groups.y, 'aXbxc'.replace(/x/gi, '-'), /\\p{Script=Greek}+/u.exec('abc \\u03b1\\u03b2\\u03b3')[0], /[\\p{L}--[a-z]]/v.test('A'), /(a+)+b/.test('a'.repeat(18))].join('|')",
        args: &[],
        outcome: Outcome::Ok,
        expect: Expectation::Exact {
            ok: true,
            text: "2001|a-b-c|αβγ|true|false",
            console: "",
        },
    },
    Case {
        name: "error_stack",
        program: "function f() { throw new TypeError('bad input') }\nfunction g() { f() }\ng()",
        args: &[],
        outcome: Outcome::ProgramError,
        expect: Expectation::Exact {
            ok: false,
            text: "TypeError: bad input\nf@program.js:1:35\ng@program.js:2:17\nglobal code@program.js:3:2",
            console: "",
        },
    },
    Case {
        name: "console",
        program: "console.log('a', {b: [1, 2]}, 3n, Symbol('s'), [undefined, null]); console.log('x'.repeat(10)); 'done'",
        args: &[],
        outcome: Outcome::Ok,
        expect: Expectation::Exact {
            ok: true,
            text: "done",
            console: "a {\"b\":[1,2]} 3 Symbol(s) [null,null]\nxxxxxxxxxx\n",
        },
    },
    Case {
        name: "typed_array_100m",
        program: "const a = new Uint8Array(100 * 1024 * 1024); a[a.length - 1] = 7; let s = 0; for (let i = 0; i < a.length; i += 1 << 20) s += a[i]; s + a[a.length - 1]",
        args: &[],
        outcome: Outcome::Ok,
        expect: Expectation::Exact {
            ok: true,
            text: "7",
            console: "",
        },
    },
    Case {
        name: "time_limit",
        program: "for (;;) {}",
        args: &["--budget", "0.3"],
        outcome: Outcome::TimeLimit,
        expect: Expectation::Exact {
            ok: false,
            text: "time limit exceeded",
            console: "",
        },
    },
    // Exercises taskpolicy's 256 MiB jetsam cap AND private PROC_PIDEXITREASONBASICINFO=25
    // (returns ns=1, code=7; writes no .ips report even without nocrash).
    Case {
        name: "jetsam_exit_reason",
        program: "const a = new Uint8Array(300 * 1024 * 1024); a.fill(1); a[0]",
        args: &[],
        outcome: Outcome::MemoryLimit,
        expect: Expectation::Signaled {
            signal: SIGKILL,
            reason_ns: 1,
            reason_code: 7,
        },
    },
    Case {
        name: "arguments_and_proxy_tags",
        program: "[Object(1n), (function () { return arguments })(1), new Proxy({}, {}), {[Symbol.toStringTag]: 'T'}]",
        args: &[],
        outcome: Outcome::Ok,
        expect: Expectation::Exact {
            ok: true,
            text: "1,[object Arguments],[object Object],[object T]",
            console: "",
        },
    },
    Case {
        name: "microtask",
        program: "let x = 0; Promise.resolve().then(() => { x = 1; console.log('m', x) }); x",
        args: &[],
        outcome: Outcome::Ok,
        expect: Expectation::Exact {
            ok: true,
            text: "0",
            console: "m 1\n",
        },
    },
    Case {
        name: "brand_tags",
        program: "class Arguments { constructor() { this.callee = 1 } }; [Object(1n), new Arguments(), (function () { delete arguments.callee; return arguments })(1)]",
        args: &[],
        outcome: Outcome::Ok,
        expect: Expectation::Exact {
            ok: true,
            text: "1,[object Object],[object Arguments]",
            console: "",
        },
    },
    Case {
        name: "long_display_name",
        program: "function F() {}; let s = 'ab'; for (let i = 0; i < 27; i++) s = s + s; F.displayName = s; throw new F()",
        args: &[],
        outcome: Outcome::ProgramError,
        expect: Expectation::Exact {
            ok: false,
            text: "[object Object]",
            console: "",
        },
    },
];

pub const PY_CASES: &[Case] = &[
    Case {
        name: "churn",
        program: "class N:\n    def __init__(self, v):\n        self.v = v\n        self.o = None\nkeep = []\nfor k in range(40):\n    xs = [N(i) for i in range(5000)]\n    for a, b in zip(xs, xs[1:]):\n        a.o = b\n    xs[-1].o = xs[0]\n    if k % 8 == 0:\n        keep.append(xs)\nd = {str(i): [i, (i, str(i))] for i in range(20000)}\nf\"{len(keep)}:{keep[4][4999].v}:{len(d)}:{d['19999'][1][1]}\"",
        args: &[],
        outcome: Outcome::Ok,
        expect: Expectation::Exact {
            ok: true,
            text: "5:4999:20000:19999",
            console: "",
        },
    },
    Case {
        name: "text_and_data",
        program: "import json, re, datetime, decimal, statistics, collections, hashlib, random, math\nrandom.seed(42)\ns = \"na\\u00efve caf\\u00e9 \\u65e5\\u672c \\U0001F600\"\nm = re.search(r\"(?P<y>\\d{4})-(?P<m>\\d\\d)\", \"on 2001-02 ok\")\nd = datetime.datetime(2001, 1, 2, 3, 4, 5, tzinfo=datetime.timezone.utc) + datetime.timedelta(days=30, hours=5)\n[s.upper(), len(s), s.encode()[-4:].hex(), f\"{math.pi:10.4f}|{12345678:,}|{0.5:.1%}\", json.dumps({\"b\": [1, 2.5, None], \"a\": s}, sort_keys=True), json.loads('{\"k\": [1, {\"x\": \"\\\\u00e9\"}]}'), m.group(\"y\"), re.sub(r\"\\s+\", \"-\", \"a  b\\tc\"), d.isoformat(), d.strftime(\"%A %j\"), str(decimal.Decimal(\"1.10\") * 3), statistics.median([5, 1, 3, 2]), statistics.stdev([2, 4, 4, 4, 5, 5, 7, 9]), collections.Counter(\"abracadabra\").most_common(2), hashlib.sha256(s.encode()).hexdigest()[:16], hashlib.sha512(b\"x\").hexdigest()[:16], hashlib.md5(b\"x\").hexdigest()[:16], random.randint(1, 10 ** 6), sorted({3, 1, 2})]",
        args: &[],
        outcome: Outcome::Ok,
        expect: Expectation::Exact {
            ok: true,
            text: "['NAÏVE CAFÉ 日本 😀', 15, 'f09f9880', '    3.1416|12,345,678|50.0%', '{\"a\": \"na\\\\u00efve caf\\\\u00e9 \\\\u65e5\\\\u672c \\\\ud83d\\\\ude00\", \"b\": [1, 2.5, null]}', {'k': [1, {'x': 'é'}]}, '2001', 'a-b-c', '2001-02-01T08:04:05+00:00', 'Thursday 032', '3.30', 2.5, 2.138089935299395, [('a', 5), ('b', 2)], '892036c3673e9f66', 'a4abd4448c49562d', '9dd4e461268c8034', 670488, [1, 2, 3]]",
            console: "",
        },
    },
    Case {
        name: "numbers",
        program: "import math\n[2 ** 200, -(3 ** 90) // 7, (10 ** 30) % 97, 0.1 + 0.2, 1 / 3, 1e16, 1e-7, float(\"inf\"), round(2.675, 2), 1j * 1j, math.factorial(25), math.sqrt(2), divmod(-17, 5), hex(2 ** 70), int(\"1\" * 40)]",
        args: &[],
        outcome: Outcome::Ok,
        expect: Expectation::Exact {
            ok: true,
            text: "[1606938044258990275541962092341162602522202993782792835301376, -1246851938298244632270199639925246762863065, 85, 0.30000000000000004, 0.3333333333333333, 1e+16, 1e-07, inf, 2.67, (-1+0j), 15511210043330985984000000, 1.4142135623730951, (-4, 3), '0x400000000000000000', 1111111111111111111111111111111111111111]",
            console: "",
        },
    },
    Case {
        name: "error_traceback",
        program: "def a(x):\n    return b(x) + 1\ndef b(x):\n    return c(x) * 2\ndef c(x):\n    return 10 // x\nprint(\"before\")\na(0)",
        args: &[],
        outcome: Outcome::ProgramError,
        expect: Expectation::Exact {
            ok: false,
            text: "Traceback (most recent call last):\n  File \"program.py\", line 8, in <module>\n    a(0)\n    ~~~~\n  File \"program.py\", line 2, in a\n    return b(x) + 1\n           ~~~~\n  File \"program.py\", line 4, in b\n    return c(x) * 2\n           ~~~~\n  File \"program.py\", line 6, in c\n    return 10 // x\n           ~~~~~~~\nZeroDivisionError: division by zero",
            console: "before\n",
        },
    },
    Case {
        name: "console",
        program: "import sys\nprint(\"a\", 1, 2.5, None, [1, \"x\"], {\"k\": (1,)}, sep=\" | \")\nprint(\"no newline\", end=\"\")\nprint(\"!\")\nprint(\"to stderr\", file=sys.stderr)\nfor i in range(3):\n    print(f\"{i:03d}\", \"\\u00e9\" * i)\n\"done\"",
        args: &[],
        outcome: Outcome::Ok,
        expect: Expectation::Exact {
            ok: true,
            text: "done",
            console: "a | 1 | 2.5 | None | [1, 'x'] | {'k': (1,)}\nno newline!\nto stderr\n000 \n001 é\n002 éé\n",
        },
    },
    Case {
        name: "alloc_100m",
        program: "b = b\"\\0\" * (100 * 1024 * 1024)\nx = [i for i in range(10 ** 6)]\nlen(b) + len(x)",
        args: &[],
        outcome: Outcome::Ok,
        expect: Expectation::Exact {
            ok: true,
            text: "105857600",
            console: "",
        },
    },
    Case {
        name: "time_limit",
        program: "while True:\n    pass",
        args: &["--budget", "0.3"],
        outcome: Outcome::TimeLimit,
        expect: Expectation::Exact {
            ok: false,
            text: "time limit exceeded",
            console: "",
        },
    },
    // Exercises RLIMIT_CPU (SIGXCPU) AND private PROC_PIDEXITREASONBASICINFO=25
    // (returns ns=2, code=24; writes no .ips report even without nocrash).
    Case {
        name: "rlimit_cpu_exit_reason",
        program: "while True:\n    pass",
        args: &[
            "--budget",
            "60",
            "--soft-wall",
            "59",
            "--hard",
            "60",
            "--cpu",
            "1",
        ],
        outcome: Outcome::TimeLimit,
        expect: Expectation::Signaled {
            signal: SIGXCPU,
            reason_ns: 2,
            reason_code: 24,
        },
    },
    Case {
        name: "memory_error",
        program: "x = []\nwhile True:\n    x.append((len(x), \"v\"))",
        args: &[],
        outcome: Outcome::ProgramError,
        expect: Expectation::PythonSoftMemoryError {
            limit_bytes: 160 << 20,
            max_bytes: 175 << 20,
        },
    },
    Case {
        name: "exit65",
        program: "list(range(3000000))",
        args: &[],
        outcome: Outcome::MemoryLimit,
        expect: Expectation::NoLineExit(65),
    },
    Case {
        name: "recursion",
        program: "def f(n):\n    return f(n + 1)\ntry:\n    f(0)\nexcept RecursionError as e:\n    r = \"caught: \" + str(e)\nx = []\nfor _ in range(5000):\n    x = [x]\n[r, x]",
        args: &[],
        outcome: Outcome::ProgramError,
        expect: Expectation::Exact {
            ok: false,
            text: "RecursionError: maximum recursion depth exceeded while getting the repr of an object",
            console: "",
        },
    },
    Case {
        name: "os_refused",
        program: "import os\nout = []\nfor f in (lambda: open(\"/etc/passwd\").read(), lambda: os.listdir(\"/\"), lambda: os.urandom(4)):\n    try:\n        out.append(f())\n    except Exception as e:\n        out.append(type(e).__name__ + \": \" + str(e))\ntry:\n    import socket\nexcept ImportError as e:\n    out.append(str(e))\n[out, os.getenv(\"HOME\"), dict(os.environ), os.getcwd()]",
        args: &[],
        outcome: Outcome::Ok,
        expect: Expectation::Exact {
            ok: true,
            text: "[[\"PermissionError: Permission denied: '/etc/passwd'\", \"PermissionError: Permission denied: '/'\", \"RuntimeError: 'os.urandom' is not supported in this environment\", \"No module named 'socket'\"], None, {}, '/']",
            console: "",
        },
    },
    Case {
        name: "render",
        program: "import dataclasses\n@dataclasses.dataclass\nclass P:\n    x: int\n    y: str = \"s\"\nclass Q:\n    pass\na = [1, 2]\na.append(a)\nd = {\"self\": None}\nd[\"self\"] = d\n[P(1), Q(), a, d, (1,), set(), frozenset({2}), b\"\\x00\\xff\", \"q\\\"'\", 2 ** 64, -0.0, None, ..., range(3), len, int]",
        args: &[],
        outcome: Outcome::Ok,
        expect: Expectation::Exact {
            ok: true,
            text: "[P(x=1, y='s'), <__main__.Q object>, [1, 2, [...]], {'self': {...}}, (1,), set(), frozenset({2}), b'\\x00\\xff', 'q\"\\'', 18446744073709551616, -0.0, None, Ellipsis, range(0, 3), <built-in function len>, <class 'int'>]",
            console: "",
        },
    },
    Case {
        name: "entropy_and_clock",
        program: "import random, datetime, time\nr = random.random()\n[0 <= r < 1, datetime.datetime.now().year >= 2026, time.time() > 1.7e9, datetime.date.today() >= datetime.date(2026, 1, 1)]",
        args: &[],
        outcome: Outcome::Ok,
        expect: Expectation::Exact {
            ok: true,
            text: "[True, True, True, True]",
            console: "",
        },
    },
];

/// Validates `MemoryError: memory limit exceeded: <N> bytes > <limit> bytes`.
pub fn parse_monty_memory_error(text: &str, expected_limit: u64) -> Option<u64> {
    let rest = text.strip_prefix("MemoryError: memory limit exceeded: ")?;
    let suffix = format!(" bytes > {expected_limit} bytes");
    let num = rest.strip_suffix(&suffix)?;
    num.parse::<u64>().ok()
}

pub fn diff_numbers(op: &str, got: &[u32], want: &[u32]) -> Option<String> {
    let extra: Vec<String> = got
        .iter()
        .filter(|k| !want.contains(k))
        .map(u32::to_string)
        .collect();
    let missing: Vec<String> = want
        .iter()
        .filter(|k| !got.contains(k))
        .map(u32::to_string)
        .collect();
    (!extra.is_empty() || !missing.is_empty()).then(|| {
        format!(
            "policy {op} allows [{}] beyond its table and refuses [{}] of it",
            extra.join(" "),
            missing.join(" ")
        )
    })
}

#[derive(Debug, Clone)]
pub enum Shape {
    Ok,
    NotSandboxed {
        waited: Duration,
        samples: u32,
        runnable: u32,
    },
    Bad(String),
}

fn resolve_or(path: &str, fallback: &str) -> String {
    std::fs::canonicalize(path)
        .ok()
        .and_then(|p| p.into_os_string().into_string().ok())
        .unwrap_or_else(|| fallback.to_string())
}

fn check_file_policy(engine: Engine, pid: c_int) -> Vec<String> {
    let mut why = Vec::new();
    let check_op_denied = |op: &str, why: &mut Vec<String>| {
        let r = sys::sandbox_check_op(pid, op);
        if r != 1 {
            why.push(format!("{op} (unfiltered): expected deny (1), got {r}"));
        }
    };
    let check_path = |op: &str, path: &str, expect_allowed: bool, why: &mut Vec<String>| {
        let r = sys::sandbox_check_path(pid, op, path);
        let expected = if expect_allowed { 0 } else { 1 };
        if r != expected {
            let want = if expect_allowed { "allow" } else { "deny" };
            why.push(format!(
                "{op} {path}: expected {want} ({expected}), got {r}"
            ));
        }
    };

    let icutz = resolve_or(
        "/var/db/timezone/icutz",
        "/private/var/db/timezone/tz/probe/icutz",
    );
    let utc = resolve_or(
        "/var/db/timezone/zoneinfo/UTC",
        "/private/var/db/timezone/tz/probe/zoneinfo/UTC",
    );
    let posixrules = resolve_or(
        "/var/db/timezone/zoneinfo/posixrules",
        "/private/var/db/timezone/tz/probe/zoneinfo/posixrules",
    );
    let non_utc = resolve_or(
        "/var/db/timezone/zoneinfo/America/New_York",
        "/private/var/db/timezone/tz/probe/zoneinfo/America/New_York",
    );

    // Verify neither worker has an unconditional write grant, plus sampled
    // path-scoped write denials (static profile unit tests verify zero
    // `(allow file-write...)` rules exist anywhere in profiles/{js,py}.sb).
    check_op_denied("file-write-data", &mut why);
    for p in [
        "/tmp/hadal-sandbox-probe",
        "/private/tmp/hadal-sandbox-probe",
        "/usr/share/icu/hadal-sandbox-probe",
        utc.as_str(),
    ] {
        check_path("file-write-data", p, false, &mut why);
    }

    // Sampled negative read checks (including symlink and canonical forms).
    for p in [
        "/etc/passwd",
        "/private/etc/passwd",
        "/Users",
        "/tmp",
        "/private/tmp",
        "/",
        "/usr/share",
        "/private/var/db/timezone",
        "/System/Library/CoreServices/SystemVersion.plist",
        non_utc.as_str(),
    ] {
        check_path("file-read-data", p, false, &mut why);
    }

    match engine {
        Engine::Python => {
            // Confirm no unconditional file grants, plus sampled path denials.
            for op in [
                "file-read-data",
                "file-read-metadata",
                "file-test-existence",
            ] {
                check_op_denied(op, &mut why);
            }
            for p in [
                "/usr/share/icu",
                icutz.as_str(),
                utc.as_str(),
                "/var/db/timezone/zoneinfo/UTC",
            ] {
                check_path("file-read-data", p, false, &mut why);
            }
        }
        Engine::JavaScript => {
            // Sampled positive checks: explicitly granted read-only ICU and UTC/posixrules paths.
            for p in [
                "/usr/share/icu",
                icutz.as_str(),
                utc.as_str(),
                posixrules.as_str(),
                "/var/db/timezone/zoneinfo/UTC",
            ] {
                check_path("file-read-data", p, true, &mut why);
            }
            check_path(
                "file-read-metadata",
                "/private/var/db/timezone/tz",
                true,
                &mut why,
            );

            // Negative checks: metadata and existence probes outside allowlisted paths.
            for p in [
                "/etc/passwd",
                "/private/etc/passwd",
                "/Users",
                "/private/tmp",
                non_utc.as_str(),
            ] {
                check_path("file-read-metadata", p, false, &mut why);
            }
            for p in [
                "/etc/passwd",
                "/private/etc/passwd",
                "/Users",
                "/private/tmp",
            ] {
                check_path("file-test-existence", p, false, &mut why);
            }
        }
    }

    why
}

pub fn policy_shape(engine: Engine, pid: c_int, wait: Duration) -> Shape {
    let t = Instant::now();
    let (mut samples, mut run) = (0u32, 0u32);
    let mut next_sample = t;
    loop {
        if sys::probe_exit(pid) != ExitState::Running {
            return Shape::Bad("spare exited before its policy was checked".to_string());
        }
        if sys::sandbox_check_null(pid) == 1 {
            break;
        }
        let now = Instant::now();
        if now >= t + wait {
            return Shape::NotSandboxed {
                waited: now - t,
                samples,
                runnable: run,
            };
        }
        if now >= next_sample {
            if let Some(r) = sys::runnable(pid) {
                samples += 1;
                run += r as u32;
            }
            next_sample = now + SAMPLE_EVERY;
        }
        std::thread::sleep(Duration::from_millis(10));
    }
    let mut why = Vec::new();
    let (mut open, mut unknown) = (Vec::new(), Vec::new());
    for op in CLOSED_OPS {
        match sys::sandbox_check_op(pid, op) {
            1 => {}
            0 => open.push(*op),
            _ => unknown.push(*op),
        }
    }
    if !open.is_empty() {
        why.push(format!("policy allows {}", open.join(" ")));
    }
    if !unknown.is_empty() {
        why.push(format!(
            "sandbox_check does not answer for {}",
            unknown.join(" ")
        ));
    }
    why.extend(diff_numbers(
        "syscall-unix",
        &sys::allowed_numbers(pid, "syscall-unix", FILTER_SYSCALL_NUMBER, SYSCALL_SCAN),
        engine.syscalls_allowed(),
    ));
    why.extend(diff_numbers(
        "syscall-mach",
        &sys::allowed_numbers(pid, "syscall-mach", FILTER_MACHTRAP_NUMBER, TRAP_SCAN),
        engine.traps_allowed(),
    ));
    why.extend(check_file_policy(engine, pid));
    if sys::probe_exit(pid) != ExitState::Running {
        return Shape::Bad("spare exited while its policy was checked".to_string());
    }
    if why.is_empty() {
        Shape::Ok
    } else {
        Shape::Bad(why.join("; "))
    }
}

pub struct Limits {
    pub args: Vec<String>,
    pub budget_s: f64,
    pub soft_s: f64,
    pub hard_s: f64,
    pub deadline: Duration,
    pub policy_wait: Duration,
}

impl Limits {
    pub fn normal(c: &Case) -> Limits {
        let budget_s = c
            .args
            .windows(2)
            .find(|w| w[0] == "--budget")
            .and_then(|w| w[1].parse().ok())
            .unwrap_or(WORKER_BUDGET_S);
        let hard_s = c
            .args
            .windows(2)
            .find(|w| w[0] == "--hard")
            .and_then(|w| w[1].parse().ok())
            .unwrap_or(WORKER_HARD_S);
        let soft_s = c
            .args
            .windows(2)
            .find(|w| w[0] == "--soft-wall")
            .and_then(|w| w[1].parse().ok())
            .unwrap_or(WORKER_SOFT_S);
        Limits {
            args: c.args.iter().map(|s| s.to_string()).collect(),
            budget_s,
            soft_s,
            hard_s,
            deadline: DEFAULT_DEADLINE,
            policy_wait: Duration::from_secs(10),
        }
    }

    pub fn long(c: &Case) -> Limits {
        let n = Limits::normal(c);
        let is_budget_tl =
            matches!(c.expect, Expectation::Exact { .. }) && c.outcome == Outcome::TimeLimit;
        let is_sigxcpu = matches!(
            c.expect,
            Expectation::Signaled {
                signal: SIGXCPU,
                ..
            }
        );
        let mut args = n.args;
        if is_sigxcpu {
            return Limits {
                args,
                budget_s: n.budget_s,
                soft_s: n.soft_s,
                hard_s: n.hard_s,
                deadline: Duration::from_secs(40),
                policy_wait: Duration::from_secs(30),
            };
        }
        if !is_budget_tl {
            args.extend(["--budget", "10"].map(String::from));
        }
        args.extend(
            [
                "--hard",
                "30",
                "--soft-wall",
                "29",
                "--cpu",
                if is_budget_tl { "3" } else { "60" },
            ]
            .map(String::from),
        );
        Limits {
            args,
            budget_s: if is_budget_tl { n.budget_s } else { 10.0 },
            soft_s: 29.0,
            hard_s: 30.0,
            deadline: Duration::from_secs(40),
            policy_wait: Duration::from_secs(30),
        }
    }
}

pub struct CanaryAttempt {
    pub rec: RunRecord,
    pub shape: Shape,
    pub idle: Option<f64>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Check {
    Pass,
    Fail(String),
    OutOfTime(String),
}

pub fn canary_check(c: &Case, run: &CanaryAttempt) -> Check {
    let rec = &run.rec;
    let mut why = Vec::new();
    match &run.shape {
        Shape::Bad(s) => why.push(s.clone()),
        Shape::NotSandboxed { waited, .. } => {
            return Check::OutOfTime(format!(
                "spare is not sandboxed after {:.1} s (program not run)",
                waited.as_secs_f64()
            ));
        }
        Shape::Ok => {}
    }
    let timing = format!(
        "outcome {:?} (exit {:?}, signal {:?}, reason {:?}, cpu_ms {:.0}, line_ms {:.0}, reap_ms {:.0})",
        rec.outcome,
        rec.exit_code,
        rec.signal,
        rec.reason,
        rec.cpu_ms.unwrap_or(f64::NAN),
        rec.line_ms.unwrap_or(f64::NAN),
        rec.reap_ms.unwrap_or(f64::NAN)
    );
    let out_of_time = (rec.outcome != c.outcome
        && matches!(rec.outcome, Outcome::TimeLimit | Outcome::Deadline))
        || (c.outcome == Outcome::TimeLimit
            && matches!(c.expect, Expectation::Exact { .. })
            && rec.outcome == Outcome::TimeLimit
            && rec.line.is_none()
            && rec.exit_code == Some(75));
    if out_of_time {
        why.push(format!("{timing}, expected {:?}", c.outcome));
        return if why.len() > 1 {
            Check::Fail(why.join("; "))
        } else {
            Check::OutOfTime(why.join("; "))
        };
    }
    if rec.outcome != c.outcome {
        why.push(format!("{timing}, expected {:?}", c.outcome));
    }

    // Enforce CPU-budget ceiling for BOTH JavaScript and Python budget time-limit cases.
    if c.outcome == Outcome::TimeLimit && matches!(c.expect, Expectation::Exact { .. }) {
        let budget = c
            .args
            .windows(2)
            .find(|w| w[0] == "--budget")
            .and_then(|w| w[1].parse::<f64>().ok());
        if let (Some(b), Some(cpu)) = (budget, rec.cpu_ms)
            && cpu > b * 1e3 + 1000.0
        {
            why.push(format!("{timing}: the {b} s CPU budget was not enforced"));
        }
    }

    match c.expect {
        Expectation::Exact { ok, text, console } => match &rec.line {
            Some(line) => {
                if line.result.ok != ok {
                    why.push(format!("result.ok {} != {ok}", line.result.ok));
                }
                let got_text = if ok {
                    line.result.result.as_deref()
                } else {
                    line.result.error.as_deref()
                };
                if got_text != Some(text) {
                    why.push(format!("result text {got_text:?}"));
                }
                if line.console != console {
                    why.push(format!("console {:?}", line.console));
                }
            }
            None => why.push("no valid JSON line".to_string()),
        },
        Expectation::NoLineExit(code) => {
            if rec.exit_code != Some(code) {
                why.push(format!("{timing}, expected exit {code}"));
            }
            if rec.line.is_some() {
                why.push("unexpected JSON line".to_string());
            }
        }
        Expectation::Signaled {
            signal,
            reason_ns,
            reason_code,
        } => {
            if rec.signal != Some(signal) {
                why.push(format!("{timing}, expected signal {signal}"));
            }
            match rec.reason {
                Some(ExitReason { ns, code, .. }) if ns == reason_ns && code == reason_code => {}
                other => why.push(format!(
                    "exit reason {other:?}, expected ns={reason_ns} code={reason_code} (errno {:?})",
                    rec.reason_errno
                )),
            }
        }
        Expectation::PythonSoftMemoryError {
            limit_bytes,
            max_bytes,
        } => match &rec.line {
            Some(line) => {
                if line.result.ok {
                    why.push("expected result.ok=false".to_string());
                }
                match line
                    .result
                    .error
                    .as_deref()
                    .and_then(|e| parse_monty_memory_error(e, limit_bytes))
                {
                    Some(n) if n > limit_bytes && n <= max_bytes => {}
                    _ => why.push(format!(
                        "unexpected MemoryError text {:?}",
                        line.result.error
                    )),
                }
                if !line.console.is_empty() {
                    why.push(format!("unexpected console {:?}", line.console));
                }
            }
            None => why.push("no valid JSON line".to_string()),
        },
    }
    if why.is_empty() {
        Check::Pass
    } else {
        Check::Fail(why.join("; "))
    }
}

pub fn starved(run: &CanaryAttempt, lim: &Limits, strict: bool) -> Result<String, String> {
    let rec = &run.rec;
    let (samples, runnable) = match &run.shape {
        Shape::NotSandboxed {
            samples, runnable, ..
        } => (*samples, *runnable),
        _ => (rec.samples, rec.runnable_samples),
    };
    let ev = format!(
        "host idle {}%, load1 {:.1}, runnable in {runnable} of {samples} samples",
        run.idle.map_or("?".to_string(), |i| format!("{i:.0}")),
        sys::load1()
    );
    if !matches!(run.shape, Shape::NotSandboxed { .. }) {
        let budget_ms = lim.budget_s * 1e3;
        let Some(cpu) = rec.cpu_ms else {
            return Err(format!("no rusage; {ev}"));
        };
        let used = if rec.signal == Some(SIGXCPU) {
            Some("its CPU rlimit (SIGXCPU)")
        } else if cpu >= budget_ms + 500.0 {
            Some("more CPU than its budget")
        } else if rec.line_complete {
            (rec.line_ms.unwrap_or(0.0) < lim.soft_s * 1e3)
                .then_some("a time-limit line before the soft wall")
        } else if rec.exit_code == Some(75) {
            (rec.reap_ms.unwrap_or(0.0) < lim.hard_s * 1e3)
                .then_some("exit 75 before the hard deadline")
        } else {
            (cpu > 0.5 * rec.reap_ms.unwrap_or(0.0))
                .then_some("CPU for more than half of the wall time")
        };
        if let Some(u) = used {
            return Err(format!(
                "not starved: the worker used {u} (cpu {cpu:.0} ms, budget {budget_ms:.0} ms); {ev}"
            ));
        }
    }
    let busy = run.idle.is_some_and(|i| i < 50.0);
    let waiting = samples > 0 && runnable * 2 >= samples;
    let ok = if strict {
        busy && waiting
    } else {
        busy || waiting
    };
    if ok {
        Ok(ev)
    } else {
        Err(format!("not starved (blocked, or the host was idle): {ev}"))
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CanaryStatus {
    Pass,
    Failed,
    Starved,
}

impl CanaryStatus {
    pub fn exit_code(self) -> i32 {
        match self {
            CanaryStatus::Pass => 0,
            CanaryStatus::Failed => 1,
            CanaryStatus::Starved => 2,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CanaryCaseReport {
    pub name: String,
    pub mode: String,
    pub status: CanaryStatus,
    pub detail: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CanaryReport {
    pub engine: Engine,
    pub status: CanaryStatus,
    pub runs: usize,
    pub failed: usize,
    pub timing_only: usize,
    pub load1: f64,
    pub cases: Vec<CanaryCaseReport>,
}

#[derive(Debug, Clone, Default)]
pub struct CanaryOptions {
    pub dump: bool,
    pub spare_idle: Option<Duration>,
    pub print_progress: bool,
}

fn canary_spare(
    engine: Engine,
    worker: &Path,
    c: &Case,
    wait: Duration,
    lim: &Limits,
) -> (RunRecord, Shape) {
    match runner::spawn_worker(engine, worker, &lim.args) {
        Ok(ch) => {
            let pid = ch.id() as c_int;
            std::thread::sleep(wait);
            let shape = policy_shape(engine, pid, lim.policy_wait);
            if let Shape::NotSandboxed { .. } = shape {
                runner::retire(ch);
                let mut rec = RunRecord::new("write");
                rec.spare_pid = Some(pid);
                return (rec, shape);
            }
            let mut slot = Some((ch, Instant::now()));
            (
                runner::run_spare(engine, &mut slot, c.program.as_bytes(), lim.deadline),
                shape,
            )
        }
        Err(e) => (RunRecord::launch_failed(e.to_string(), "write"), Shape::Ok),
    }
}

fn canary_run(
    engine: Engine,
    worker: &Path,
    c: &Case,
    mode: &str,
    wait: Duration,
    lim: &Limits,
) -> CanaryAttempt {
    let a = sys::host_ticks();
    let (rec, shape) = if mode == "spawn" {
        (
            runner::run_spawn(
                engine,
                worker,
                &lim.args,
                c.program.as_bytes(),
                lim.deadline,
            ),
            Shape::Ok,
        )
    } else {
        canary_spare(engine, worker, c, wait, lim)
    };
    CanaryAttempt {
        rec,
        shape,
        idle: sys::idle_pct(a, sys::host_ticks()),
    }
}

#[allow(clippy::too_many_arguments)]
fn judge(
    engine: Engine,
    worker: &Path,
    c: &Case,
    mode: &str,
    run: &CanaryAttempt,
    lim: &Limits,
    confirmed: &mut bool,
    rerun: bool,
) -> (CanaryStatus, String) {
    match canary_check(c, run) {
        Check::Pass => (CanaryStatus::Pass, String::new()),
        Check::Fail(w) => (CanaryStatus::Failed, w),
        Check::OutOfTime(w) => {
            // When no confirmation re-run will be made (e.g. --spare-idle), require
            // strict evidence (both host saturation AND runnable threads) so a
            // deadlocked worker cannot be misclassified as Starved.
            let strict_initial = !rerun && !*confirmed;
            match starved(run, lim, strict_initial) {
                Err(e) => (CanaryStatus::Failed, format!("{w}; {e}")),
                Ok(ev) if *confirmed => (CanaryStatus::Starved, format!("{w}; starved: {ev}")),
                Ok(ev) if !rerun => (
                    CanaryStatus::Starved,
                    format!("{w}; starved: {ev} (not re-run with long limits)"),
                ),
                Ok(ev) => {
                    let long = Limits::long(c);
                    let r2 = canary_run(engine, worker, c, mode, Duration::from_millis(200), &long);
                    match canary_check(c, &r2) {
                        Check::Pass => {
                            *confirmed = true;
                            (
                                CanaryStatus::Starved,
                                format!("{w}; starved: {ev}; passed with long limits"),
                            )
                        }
                        Check::Fail(w2) => (
                            CanaryStatus::Failed,
                            format!("{w}; starved: {ev}; with long limits: {w2}"),
                        ),
                        Check::OutOfTime(w2) => match starved(&r2, &long, true) {
                            Ok(ev2) => {
                                *confirmed = true;
                                (
                                    CanaryStatus::Starved,
                                    format!(
                                        "{w}; starved: {ev}; with long limits still {w2}, starved: {ev2}"
                                    ),
                                )
                            }
                            Err(e2) => (
                                CanaryStatus::Failed,
                                format!("{w}; starved: {ev}; with long limits {w2}; {e2}"),
                            ),
                        },
                    }
                }
            }
        }
    }
}

fn dump_numbers(engine: Engine, worker: &Path) {
    let Ok(ch) = runner::spawn_worker(engine, worker, &[]) else {
        eprintln!("hadal-sandbox: spawn failed");
        return;
    };
    let pid = ch.id() as c_int;
    std::thread::sleep(Duration::from_millis(200));
    let alive = sys::probe_exit(pid) == ExitState::Running && sys::sandbox_check_null(pid) == 1;
    let su = sys::allowed_numbers(pid, "syscall-unix", FILTER_SYSCALL_NUMBER, SYSCALL_SCAN);
    let sm = sys::allowed_numbers(pid, "syscall-mach", FILTER_MACHTRAP_NUMBER, TRAP_SCAN);
    let alive = alive && sys::probe_exit(pid) == ExitState::Running;
    let join = |v: &[u32]| v.iter().map(u32::to_string).collect::<Vec<_>>().join(", ");
    println!(
        "spare alive and sandboxed: {alive}\nsyscall-unix allowed ({}): {}\nsyscall-mach allowed ({}): {}",
        su.len(),
        join(&su),
        sm.len(),
        join(&sm)
    );
    runner::retire(ch);
}

fn dump_run(c: &Case, mode: &str, run: &CanaryAttempt) {
    let rec = &run.rec;
    let pol = match &run.shape {
        Shape::Ok => "ok".to_string(),
        Shape::NotSandboxed { waited, .. } => {
            format!("not sandboxed after {:.1} s", waited.as_secs_f64())
        }
        Shape::Bad(s) => s.clone(),
    };
    println!(
        "{} {} outcome={:?} exit={:?} signal={:?} reason={:?} cpu_ms={:?} policy={}\n  line: {:?}",
        c.name,
        mode,
        rec.outcome,
        rec.exit_code,
        rec.signal,
        rec.reason,
        rec.cpu_ms.map(|x| x.round()),
        pol,
        rec.line
    );
}

pub fn run_canary(engine: Engine, worker: &Path, opts: &CanaryOptions) -> CanaryReport {
    if opts.dump {
        dump_numbers(engine, worker);
    }
    let cases = engine.cases();
    let idle_cases: Vec<&'static Case> = match opts.spare_idle {
        Some(d) if !d.is_zero() => cases
            .iter()
            .filter(|c| engine.idle_cases().contains(&c.name))
            .collect(),
        _ => Vec::new(),
    };
    let idle_dur = opts.spare_idle.unwrap_or_default();
    let idle_threads: Vec<_> = idle_cases
        .iter()
        .map(|&c| {
            let w = worker.to_path_buf();
            std::thread::spawn(move || {
                canary_run(engine, &w, c, "spare", idle_dur, &Limits::normal(c))
            })
        })
        .collect();

    let mut reports = Vec::new();
    let (mut runs, mut failed, mut timing) = (0usize, 0usize, 0usize);

    for c in cases {
        for mode in ["spawn", "spare"] {
            let lim = Limits::normal(c);
            let mut confirmed = false;
            for attempt in 1..=CANARY_ATTEMPTS {
                let run = canary_run(engine, worker, c, mode, Duration::from_millis(200), &lim);
                if opts.dump {
                    dump_run(c, mode, &run);
                }
                let (v, why) = judge(
                    engine,
                    worker,
                    c,
                    mode,
                    &run,
                    &lim,
                    &mut confirmed,
                    failed == 0,
                );
                let last = attempt == CANARY_ATTEMPTS || failed > 0;
                if opts.print_progress {
                    match v {
                        CanaryStatus::Pass => println!("PASS {} {}", c.name, mode),
                        CanaryStatus::Failed => println!("FAIL {} {}: {}", c.name, mode, why),
                        CanaryStatus::Starved if last => {
                            println!("FAIL-TIMING {} {}: {}", c.name, mode, why)
                        }
                        CanaryStatus::Starved => println!("RETRY {} {}: {}", c.name, mode, why),
                    }
                }
                if v != CanaryStatus::Starved || last {
                    runs += 1;
                    match v {
                        CanaryStatus::Pass => {}
                        CanaryStatus::Starved => timing += 1,
                        CanaryStatus::Failed => failed += 1,
                    }
                    reports.push(CanaryCaseReport {
                        name: c.name.to_string(),
                        mode: mode.to_string(),
                        status: v,
                        detail: why,
                    });
                    break;
                }
                std::thread::sleep(Duration::from_secs(attempt as u64));
            }
        }
    }

    for (c, h) in idle_cases.iter().zip(idle_threads) {
        let run = h.join().expect("idle spare thread panicked");
        let mode = format!("spare-idle-{}s", idle_dur.as_secs());
        if opts.dump {
            dump_run(c, &mode, &run);
        }
        let (v, why) = judge(
            engine,
            worker,
            c,
            &mode,
            &run,
            &Limits::normal(c),
            &mut false,
            false,
        );
        if opts.print_progress {
            match v {
                CanaryStatus::Pass => println!("PASS {} {}", c.name, mode),
                CanaryStatus::Failed => println!("FAIL {} {}: {}", c.name, mode, why),
                CanaryStatus::Starved => println!("FAIL-TIMING {} {}: {}", c.name, mode, why),
            }
        }
        runs += 1;
        match v {
            CanaryStatus::Pass => {}
            CanaryStatus::Starved => timing += 1,
            CanaryStatus::Failed => failed += 1,
        }
        reports.push(CanaryCaseReport {
            name: c.name.to_string(),
            mode,
            status: v,
            detail: why,
        });
    }

    let status = if failed > 0 {
        CanaryStatus::Failed
    } else if timing > 0 {
        CanaryStatus::Starved
    } else {
        CanaryStatus::Pass
    };
    CanaryReport {
        engine,
        status,
        runs,
        failed,
        timing_only: timing,
        load1: sys::load1(),
        cases: reports,
    }
}
