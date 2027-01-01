use std::collections::{BTreeMap, HashSet};
use std::path::PathBuf;
use std::time::Duration;

use hadal_sandbox::canary::{
    CLOSED_OPS, CanaryAttempt, Check, Expectation, JS_CASES, JS_SYSCALLS_ALLOWED, JS_TRAPS_ALLOWED,
    Limits, PY_CASES, PY_SYSCALLS_ALLOWED, PY_TRAPS_ALLOWED, Shape, canary_check, diff_numbers,
    parse_monty_memory_error, starved,
};
use hadal_sandbox::runner::classify_outcome;
use hadal_sandbox::{
    Engine, ExitReason, FRAME_V2_MAGIC, MAX_FILES_BYTES, MAX_FRAME_V2, MAX_PROGRAM, Outcome,
    ReadinessError, RunRecord, TimingsUs, WorkerLine, WorkerResult, encoded_v2_len,
    files_total_bytes,
};

fn workspace_root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .unwrap()
        .parent()
        .unwrap()
        .to_path_buf()
}

fn parse_top_level_forms(sb: &str) -> Vec<String> {
    let mut forms = Vec::new();
    let mut chars = sb.chars().peekable();
    while let Some(c) = chars.next() {
        if c == ';' {
            for nc in chars.by_ref() {
                if nc == '\n' {
                    break;
                }
            }
            continue;
        }
        if c == '(' {
            let mut form = String::new();
            let mut depth = 1usize;
            for nc in chars.by_ref() {
                if nc == '(' {
                    depth += 1;
                } else if nc == ')' {
                    depth -= 1;
                    if depth == 0 {
                        break;
                    }
                }
                form.push(nc);
            }
            forms.push(form);
        }
    }
    forms
}

fn parse_top_level_denies(sb: &str) -> HashSet<String> {
    let mut ops = HashSet::new();
    for form in parse_top_level_forms(sb) {
        let trimmed = form.trim_start();
        if let Some(rest) = trimmed.strip_prefix("deny")
            && rest.starts_with(char::is_whitespace)
            && !rest.contains('(')
        {
            for tok in rest.split_whitespace() {
                ops.insert(tok.to_string());
            }
        }
    }
    ops
}

/// Extracts every operation name granted by any `(allow ...)` top-level form.
/// Stops before nested filter forms `(subpath ...)` / `(target ...)` / `(with ...)`.
fn parse_allowed_ops(sb: &str) -> HashSet<String> {
    let mut ops = HashSet::new();
    for form in parse_top_level_forms(sb) {
        let trimmed = form.trim_start();
        if let Some(rest) = trimmed.strip_prefix("allow")
            && rest.starts_with(char::is_whitespace)
        {
            let head = rest.split('(').next().unwrap_or(rest);
            for tok in head.split_whitespace() {
                ops.insert(tok.to_string());
            }
        }
    }
    ops
}

#[test]
fn profiles_only_allow_expected_operations_and_zero_writes() {
    let root = workspace_root();
    let expected_py: HashSet<&str> = [
        "process-info-codesignature",
        "process-codesigning",
        "syscall-unix",
        "syscall-mig",
        "syscall-mach",
    ]
    .into_iter()
    .collect();
    let expected_js: HashSet<&str> = [
        "process-info-codesignature",
        "process-codesigning",
        "file-read*",
        "file-read-metadata",
        "file-test-existence",
        "syscall-unix",
        "syscall-mig",
        "syscall-mach",
    ]
    .into_iter()
    .collect();

    for (file, expected) in [
        ("profiles/py.sb", expected_py),
        ("profiles/js.sb", expected_js),
    ] {
        let text = std::fs::read_to_string(root.join(file)).expect("read profile");
        let allowed = parse_allowed_ops(&text);
        let allowed_refs: HashSet<&str> = allowed.iter().map(String::as_str).collect();
        assert_eq!(allowed_refs, expected, "{file} allowed operations drifted");
        assert!(
            !allowed.iter().any(|op| op.starts_with("file-write")),
            "{file} must not contain any file-write allow rule: {allowed:?}"
        );
    }
}

#[test]
fn profiles_explicitly_deny_all_closed_ops_and_have_no_shadowed_syscalls() {
    let root = workspace_root();
    let closed: HashSet<&str> = CLOSED_OPS.iter().copied().collect();
    assert_eq!(
        closed.len(),
        67,
        "CLOSED_OPS must contain 67 unique operation names"
    );

    for file in ["profiles/js.sb", "profiles/py.sb"] {
        let text = std::fs::read_to_string(root.join(file)).expect("read profile");
        let denied = parse_top_level_denies(&text);
        for op in CLOSED_OPS {
            assert!(
                denied.contains(*op),
                "{file} does not explicitly deny CLOSED_OPS entry {op:?}"
            );
        }
        // Verify no legacy per-number syscall/MIG deny appears before the blanket deny.
        let unix_pos = text
            .find("(deny syscall-unix)")
            .expect("blanket syscall-unix deny");
        let mig_pos = text
            .find("(deny syscall-mig)")
            .expect("blanket syscall-mig deny");
        assert!(
            !text[..unix_pos].contains("(deny syscall-unix "),
            "{file} has dead shadowed syscall-unix rules before (deny syscall-unix)"
        );
        assert!(
            !text[..mig_pos].contains("(deny syscall-mig "),
            "{file} has dead shadowed syscall-mig rules before (deny syscall-mig)"
        );
    }
}

#[test]
fn canary_tables_are_sorted_and_unique() {
    for (name, tbl, expected_len) in [
        ("JS_SYSCALLS_ALLOWED", JS_SYSCALLS_ALLOWED, 52),
        ("JS_TRAPS_ALLOWED", JS_TRAPS_ALLOWED, 14),
        ("PY_SYSCALLS_ALLOWED", PY_SYSCALLS_ALLOWED, 23),
        ("PY_TRAPS_ALLOWED", PY_TRAPS_ALLOWED, 3),
    ] {
        assert_eq!(tbl.len(), expected_len, "{name} length mismatch");
        assert!(
            tbl.windows(2).all(|w| w[0] < w[1]),
            "{name} must be strictly sorted"
        );
    }
}

#[test]
fn serde_worker_line_enforces_strict_json_and_rejects_lone_surrogates() {
    let ok_json = r#"{"result":{"ok":true,"result":"42"},"console":"hi\n","console_truncated":false,"timed_out":false,"callbacks":0,"t_us":{"engine":100,"sandbox":200,"read":210,"eval":220}}"#;
    let parsed: WorkerLine = serde_json::from_str(ok_json).expect("valid worker line");
    assert!(parsed.result.ok);
    assert_eq!(parsed.result.result.as_deref(), Some("42"));
    assert!(!parsed.result.truncated);
    assert_eq!(parsed.console, "hi\n");

    // Lone surrogate escape must be rejected by serde_json (why workers apply toWellFormed()).
    let lone_surrogate = r#"{"result":{"ok":true,"result":"a\ud800b"},"console":"","console_truncated":false,"timed_out":false,"callbacks":0,"t_us":{"engine":1,"sandbox":2,"read":3,"eval":4}}"#;
    assert!(serde_json::from_str::<WorkerLine>(lone_surrogate).is_err());
}

#[test]
fn classify_outcome_covers_all_modes() {
    let make_line = |ok: bool, timed_out: bool| WorkerLine {
        result: WorkerResult {
            ok,
            result: ok.then(|| "42".into()),
            error: (!ok).then(|| "err".into()),
            truncated: false,
        },
        console: String::new(),
        console_truncated: false,
        timed_out,
        callbacks: 1,
        t_us: TimingsUs {
            engine: 1,
            sandbox: 2,
            read: 3,
            eval: 4,
        },
    };

    // Normal ok & error
    let mut r = RunRecord::new("spawn");
    r.exit_code = Some(0);
    r.line = Some(make_line(true, false));
    assert_eq!(classify_outcome(&r, Engine::JavaScript), Outcome::Ok);

    r.line = Some(make_line(false, false));
    assert_eq!(classify_outcome(&r, Engine::Python), Outcome::ProgramError);

    r.line = Some(make_line(false, true));
    assert_eq!(classify_outcome(&r, Engine::JavaScript), Outcome::TimeLimit);

    // A valid success line must NOT report Outcome::Ok if the worker did not exit 0.
    let mut r = RunRecord::new("spawn");
    r.line = Some(make_line(true, false));
    r.killed_by_host = true;
    r.signal = Some(9);
    assert_eq!(classify_outcome(&r, Engine::JavaScript), Outcome::Deadline);

    let mut r = RunRecord::new("spawn");
    r.line = Some(make_line(true, false));
    r.exit_code = Some(75);
    assert_eq!(classify_outcome(&r, Engine::JavaScript), Outcome::TimeLimit);

    let mut r = RunRecord::new("spawn");
    r.line = Some(make_line(true, false));
    r.exit_code = Some(74);
    assert_eq!(
        classify_outcome(&r, Engine::JavaScript),
        Outcome::InputClosed
    );

    // Line overflow takes priority over everything except too_large / launch_failed.
    let mut r = RunRecord::new("spawn");
    r.line_overflow = true;
    r.killed_by_host = true;
    assert_eq!(
        classify_outcome(&r, Engine::JavaScript),
        Outcome::LineOverflow
    );

    // Jetsam memory limit (ns 1 code 7)
    let mut r = RunRecord::new("spawn");
    r.signal = Some(9);
    r.reason = Some(ExitReason {
        ns: 1,
        code: 7,
        flags: 2,
    });
    assert_eq!(
        classify_outcome(&r, Engine::JavaScript),
        Outcome::MemoryLimit
    );

    // Engine trap (ns 19)
    let mut r = RunRecord::new("spawn");
    r.signal = Some(9);
    r.reason = Some(ExitReason {
        ns: 19,
        code: 1,
        flags: 2,
    });
    assert_eq!(
        classify_outcome(&r, Engine::JavaScript),
        Outcome::EngineTrap
    );

    // SIGXCPU -> TimeLimit
    let mut r = RunRecord::new("spawn");
    r.signal = Some(24);
    r.reason = Some(ExitReason {
        ns: 2,
        code: 24,
        flags: 0,
    });
    assert_eq!(classify_outcome(&r, Engine::Python), Outcome::TimeLimit);

    // Crash (SIGABRT/SIGSEGV/SIGTRAP with ns 2)
    let mut r = RunRecord::new("spawn");
    r.signal = Some(11);
    r.reason = Some(ExitReason {
        ns: 2,
        code: 11,
        flags: 0,
    });
    assert_eq!(classify_outcome(&r, Engine::JavaScript), Outcome::Crash);

    // Exit 65 is MemoryLimit ONLY for Python
    let mut r = RunRecord::new("spawn");
    r.exit_code = Some(65);
    assert_eq!(classify_outcome(&r, Engine::Python), Outcome::MemoryLimit);
    assert_eq!(classify_outcome(&r, Engine::JavaScript), Outcome::Other);

    // Sandbox failed (71, 72, 73), InputClosed (74), Hard deadline (75), Usage (64), Launch (66)
    for (code, expected) in [
        (64, Outcome::UsageError),
        (66, Outcome::LaunchFailed),
        (71, Outcome::SandboxFailed),
        (72, Outcome::SandboxFailed),
        (73, Outcome::SandboxFailed),
        (74, Outcome::InputClosed),
        (75, Outcome::TimeLimit),
    ] {
        let mut r = RunRecord::new("spawn");
        r.exit_code = Some(code);
        assert_eq!(classify_outcome(&r, Engine::JavaScript), expected);
    }
}

#[test]
fn canary_enforces_js_cpu_budget_and_signaled_exit_reasons() {
    // JS time_limit must fail if CPU budget was not enforced (e.g., fell through to 6s soft wall).
    let js_tl = JS_CASES.iter().find(|c| c.name == "time_limit").unwrap();
    let mut rec = RunRecord::new("spawn");
    rec.outcome = Outcome::TimeLimit;
    rec.exit_code = Some(0);
    rec.cpu_ms = Some(5900.0);
    rec.line = Some(WorkerLine {
        result: WorkerResult {
            ok: false,
            result: None,
            error: Some("time limit exceeded".into()),
            truncated: false,
        },
        console: String::new(),
        console_truncated: false,
        timed_out: true,
        callbacks: 10,
        t_us: TimingsUs {
            engine: 1,
            sandbox: 2,
            read: 3,
            eval: 4,
        },
    });
    let res = canary_check(
        js_tl,
        &CanaryAttempt {
            rec,
            shape: Shape::Ok,
            idle: Some(90.0),
        },
    );
    assert!(
        matches!(res, Check::Fail(ref msg) if msg.contains("CPU budget was not enforced")),
        "{res:?}"
    );

    // Signaled case must fail if PROC_PIDEXITREASONBASICINFO returned None (e.g. broken private flavor).
    let js_jetsam = JS_CASES
        .iter()
        .find(|c| c.name == "jetsam_exit_reason")
        .unwrap();
    let mut rec = RunRecord::new("spawn");
    rec.outcome = Outcome::MemoryLimit;
    rec.signal = Some(9);
    rec.reason = None;
    let res = canary_check(
        js_jetsam,
        &CanaryAttempt {
            rec,
            shape: Shape::Ok,
            idle: Some(90.0),
        },
    );
    assert!(
        matches!(res, Check::Fail(ref msg) if msg.contains("exit reason")),
        "{res:?}"
    );

    // Verify both JS and Python canaries include a Signaled exit-reason check.
    assert!(
        JS_CASES
            .iter()
            .any(|c| matches!(c.expect, Expectation::Signaled { .. }))
    );
    assert!(
        PY_CASES
            .iter()
            .any(|c| matches!(c.expect, Expectation::Signaled { .. }))
    );
}

#[test]
fn monty_memory_error_parser_is_fail_closed() {
    let lim = 160 << 20;
    assert_eq!(
        parse_monty_memory_error(
            "MemoryError: memory limit exceeded: 167793221 bytes > 167772160 bytes",
            lim
        ),
        Some(167793221)
    );
    assert_eq!(
        parse_monty_memory_error(
            "MemoryError: memory limit exceeded: 167793221 bytes > 999 bytes",
            lim
        ),
        None
    );
    assert_eq!(
        parse_monty_memory_error("MemoryError: out of memory", lim),
        None
    );
}

#[test]
fn strict_starvation_rejects_blocked_worker_on_busy_host() {
    let c = &JS_CASES[0];
    let lim = Limits::normal(c);
    let mut rec = RunRecord::new("write");
    rec.outcome = Outcome::Deadline;
    rec.cpu_ms = Some(10.0);
    rec.reap_ms = Some(9000.0);
    rec.samples = 50;
    rec.runnable_samples = 0; // blocked/deadlocked, never runnable
    let attempt = CanaryAttempt {
        rec,
        shape: Shape::Ok,
        idle: Some(10.0),
    }; // host busy (<50% idle)
    // Non-strict (triggers confirmation rerun) accepts busy host; strict (no rerun, e.g. --spare-idle) must reject!
    assert!(starved(&attempt, &lim, false).is_ok());
    assert!(starved(&attempt, &lim, true).is_err());
}

#[test]
fn diff_numbers_reports_extra_and_missing() {
    assert_eq!(diff_numbers("syscall-unix", &[1, 3, 4], &[1, 3, 4]), None);
    let msg = diff_numbers("syscall-unix", &[1, 3, 99], &[1, 3, 4]).unwrap();
    assert!(msg.contains("allows [99]"));
    assert!(msg.contains("refuses [4]"));
    let _ = Duration::from_secs(1);
}

#[test]
fn v2_framing_magic_and_encoded_len_match_budget() {
    assert_eq!(FRAME_V2_MAGIC, 0x3242_5348);
    assert_eq!(MAX_PROGRAM, 256 * 1024);
    assert_eq!(MAX_FILES_BYTES, 4 * 1024 * 1024);
    assert_eq!(MAX_FRAME_V2, MAX_PROGRAM + MAX_FILES_BYTES + 4096);
    assert!(FRAME_V2_MAGIC as usize > MAX_PROGRAM);
    assert!(FRAME_V2_MAGIC as usize > MAX_FRAME_V2);

    let empty = BTreeMap::new();
    assert_eq!(files_total_bytes(&empty), Some(0));
    assert_eq!(encoded_v2_len(b"", &empty), Some(8));
    assert_eq!(encoded_v2_len(b"1 + 1", &empty), Some(13));

    let mut files = BTreeMap::new();
    files.insert("a.csv".to_string(), "x,y\n1,2\n".to_string());
    assert_eq!(files_total_bytes(&files), Some(13));
    // 4 (code_len) + 3 + 4 (file_count) + 4 + 5 + 4 + 8 = 32
    assert_eq!(encoded_v2_len(b"1+1", &files), Some(32));

    // 32 files totaling 4 MiB (4,194,304 B) plus a full 256 KiB program fit inside MAX_FRAME_V2.
    let mut full = BTreeMap::new();
    let mut sum = 0usize;
    for i in 0..32 {
        let name = format!("f{i:02}.txt"); // 7 bytes
        let body_len = (MAX_FILES_BYTES / 32) - name.len();
        sum += name.len() + body_len;
        full.insert(name, "x".repeat(body_len));
    }
    assert_eq!(sum, MAX_FILES_BYTES);
    assert_eq!(files_total_bytes(&full), Some(MAX_FILES_BYTES));
    let full_payload = encoded_v2_len(&vec![b'a'; MAX_PROGRAM], &full).unwrap();
    assert_eq!(full_payload, 8 + 32 * 8 + MAX_PROGRAM + MAX_FILES_BYTES);
    assert!(full_payload <= MAX_FRAME_V2);
    assert_eq!(MAX_FRAME_V2 - full_payload, 4096 - 8 - 32 * 8);
}

#[test]
fn readiness_error_display_covers_all_variants() {
    let variants = [
        ReadinessError::EnvDirMissing {
            dir: PathBuf::from("/missing"),
        },
        ReadinessError::WorkerMissing {
            engine: Engine::JavaScript,
            searched: vec![PathBuf::from("/bin")],
        },
        ReadinessError::NotHardenedRuntime {
            engine: Engine::Python,
            worker: PathBuf::from("/bin/hadal-sandbox-py"),
        },
        ReadinessError::OuterSandbox {
            engine: Engine::JavaScript,
            worker: PathBuf::from("/bin/hadal-sandbox-js-adhoc-hr"),
        },
        ReadinessError::PolicyViolation {
            engine: Engine::Python,
            worker: PathBuf::from("/bin/hadal-sandbox-py-adhoc-hr"),
            detail: "policy allows file-read-data".into(),
        },
        ReadinessError::ProbeFailed {
            engine: Engine::JavaScript,
            worker: PathBuf::from("/bin/hadal-sandbox-js-adhoc-hr"),
            detail: "exit 70".into(),
        },
    ];
    for err in variants {
        assert!(!err.to_string().is_empty());
    }
}
