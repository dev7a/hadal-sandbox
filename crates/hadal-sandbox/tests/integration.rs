//! End-to-end Seatbelt integration tests against built, signed binaries in `out/`.
//!
//! Run outside an outer Seatbelt sandbox after `./build_sign.sh`:
//!   out/nocrash cargo test --test integration -- --nocapture
//!
//! If the test process itself is already inside a macOS Seatbelt sandbox,
//! nested `sandbox_init` is disallowed by macOS (exit 71), so these tests skip
//! cleanly unless `HADAL_SANDBOX_INTEGRATION=1` is set.

use std::collections::BTreeMap;
use std::ffi::c_int;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::Duration;

use hadal_sandbox::canary::{CanaryOptions, CanaryStatus, Shape, policy_shape};
use hadal_sandbox::sys::{self, ExitState};
use hadal_sandbox::{
    Engine, FRAME_V2_MAGIC, MAX_FILES_BYTES, MAX_FRAME_V2, MAX_LINE, MAX_PROGRAM, Outcome,
    PoolConfig, ReadinessError, RunOptions, Sandbox, encoded_v2_len, runner,
};

fn out_dir() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .unwrap()
        .parent()
        .unwrap()
        .join("out")
}

fn require_unsandboxed_and_built() -> Option<PathBuf> {
    let already_sandboxed = hadal_sandbox::sys::sandbox_check_null(std::process::id() as i32) == 1;
    let force = std::env::var_os("HADAL_SANDBOX_INTEGRATION").is_some();
    if already_sandboxed && !force {
        eprintln!(
            "skipping integration test: current process is already inside a macOS Seatbelt sandbox"
        );
        return None;
    }
    let out = out_dir();
    for bin in [
        "hadal-sandbox",
        "hadal-sandbox-js-adhoc-hr",
        "hadal-sandbox-js-plain",
        "hadal-sandbox-py-adhoc-hr",
        "hadal-sandbox-py-plain",
    ] {
        let p = out.join(bin);
        assert!(
            p.exists(),
            "missing {}: run ./build_sign.sh first",
            p.display()
        );
    }
    Some(out)
}

fn sandbox_from(out: &Path) -> Sandbox {
    Sandbox::from_dir(out)
}

#[test]
fn canaries_pass_for_javascript_and_python() {
    let Some(out) = require_unsandboxed_and_built() else {
        return;
    };
    let sb = sandbox_from(&out);
    let opts = CanaryOptions {
        dump: false,
        spare_idle: None,
        print_progress: true,
    };

    for engine in [Engine::JavaScript, Engine::Python] {
        let report = sb.canary(engine, &opts);
        assert_eq!(
            report.status,
            CanaryStatus::Pass,
            "{engine:?} canary failed: {:?}",
            report
                .cases
                .iter()
                .filter(|c| c.status != CanaryStatus::Pass)
                .collect::<Vec<_>>()
        );
    }
}

#[test]
fn plain_non_hardened_workers_fail_self_check_with_exit_72() {
    let Some(out) = require_unsandboxed_and_built() else {
        return;
    };
    for (engine, name) in [
        (Engine::JavaScript, "hadal-sandbox-js-plain"),
        (Engine::Python, "hadal-sandbox-py-plain"),
    ] {
        let rec = runner::run_spawn(engine, &out.join(name), &[], b"6*7", Duration::from_secs(9));
        assert_eq!(rec.outcome, Outcome::SandboxFailed, "{name}: {rec:?}");
        assert_eq!(rec.exit_code, Some(72), "{name}: {rec:?}");
    }
}

#[test]
fn shipped_workers_reject_test_switches_with_exit_64() {
    let Some(out) = require_unsandboxed_and_built() else {
        return;
    };
    let sb = sandbox_from(&out);
    for engine in [Engine::JavaScript, Engine::Python] {
        for flag in ["--no-sandbox", "--profile"] {
            let extra = if flag == "--profile" {
                vec![flag.into(), "none".into()]
            } else {
                vec![flag.into()]
            };
            let rec = sb.run_spawn(
                engine,
                b"6*7",
                &RunOptions {
                    extra_args: extra,
                    ..Default::default()
                },
            );
            assert_eq!(
                rec.outcome,
                Outcome::UsageError,
                "{engine:?} {flag}: {rec:?}"
            );
            assert_eq!(rec.exit_code, Some(64));
        }
    }
}

#[test]
fn js_console_truncation_does_not_corrupt_tail_and_stays_o1() {
    let Some(out) = require_unsandboxed_and_built() else {
        return;
    };
    let sb = sandbox_from(&out);

    // 1. CJK over 65,536 UTF-16 units: subsequent 'X' must NOT be glued onto the cut line.
    let prog = "console.log('中'.repeat(70000)); console.log('X'); 'ok'";
    let rec = sb.run_spawn(Engine::JavaScript, prog.as_bytes(), &RunOptions::default());
    assert_eq!(rec.outcome, Outcome::Ok, "{rec:?}");
    let line = rec.line.expect("valid line");
    assert!(line.console_truncated);
    assert_eq!(line.console.encode_utf16().count(), 65536);
    assert!(
        !line.console.contains('X'),
        "post-truncation write leaked into console"
    );

    // 2. Astral emoji straddling 65,536 units: no split pair, subsequent 'hi' must NOT be appended.
    let prog = "console.log('a' + '😀'.repeat(32768)); console.log('hi'); 'ok'";
    let rec = sb.run_spawn(Engine::JavaScript, prog.as_bytes(), &RunOptions::default());
    assert_eq!(rec.outcome, Outcome::Ok, "{rec:?}");
    let line = rec.line.expect("valid line");
    assert!(line.console_truncated);
    assert_eq!(line.console.encode_utf16().count(), 65535);
    assert!(!line.console.contains("hi"));

    // 3. UTF-16 parity with Python: 30,000 CJK chars (30,000 UTF-16 units) fit without truncation.
    let prog = "console.log('中'.repeat(30000)); 'ok'";
    let rec = sb.run_spawn(Engine::JavaScript, prog.as_bytes(), &RunOptions::default());
    assert_eq!(rec.outcome, Outcome::Ok, "{rec:?}");
    let line = rec.line.expect("valid line");
    assert!(!line.console_truncated);
    assert_eq!(line.console.chars().count(), 30001); // 30000 + '\n'
}

#[test]
fn js_lone_surrogates_serialize_as_strict_rfc8259_json() {
    let Some(out) = require_unsandboxed_and_built() else {
        return;
    };
    let sb = sandbox_from(&out);

    let rec = sb.run_spawn(Engine::JavaScript, b"'a\\ud800b'", &RunOptions::default());
    assert_eq!(rec.outcome, Outcome::Ok, "{rec:?}");
    assert_eq!(
        rec.line.unwrap().result.result.as_deref(),
        Some("a\u{fffd}b")
    );

    let rec = sb.run_spawn(
        Engine::JavaScript,
        b"throw 'e\\ud800f'",
        &RunOptions::default(),
    );
    assert_eq!(rec.outcome, Outcome::ProgramError, "{rec:?}");
    assert_eq!(
        rec.line.unwrap().result.error.as_deref(),
        Some("e\u{fffd}f")
    );
}

#[test]
fn js_promise_result_is_rejected() {
    let Some(out) = require_unsandboxed_and_built() else {
        return;
    };
    let sb = sandbox_from(&out);

    let rec = sb.run_spawn(
        Engine::JavaScript,
        b"Promise.resolve(42)",
        &RunOptions::default(),
    );
    assert_eq!(rec.outcome, Outcome::ProgramError, "{rec:?}");
    assert!(rec.line.unwrap().result.error.unwrap().contains("Promise"));
}

#[test]
fn host_rejects_oversized_stdout_line_even_with_trailing_newline() {
    let Some(_out) = require_unsandboxed_and_built() else {
        return;
    };
    // Create a temporary fake worker that writes MAX_LINE + 100 bytes followed by '\n'.
    let script =
        std::env::temp_dir().join(format!("hadal_overflow_test_{}.sh", std::process::id()));
    let body = format!(
        "#!/bin/sh\n/usr/bin/python3 -I -c 'import sys; sys.stdout.buffer.write(b\"A\" * {} + b\"\\n\"); sys.stdout.buffer.flush()'\n",
        MAX_LINE + 100
    );
    std::fs::write(&script, body).expect("write fake worker");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&script, std::fs::Permissions::from_mode(0o755)).unwrap();
    }
    let rec = runner::run_spawn(
        Engine::JavaScript,
        &script,
        &[],
        b"1",
        Duration::from_secs(5),
    );
    let _ = std::fs::remove_file(&script);
    assert_eq!(rec.outcome, Outcome::LineOverflow, "{rec:?}");
    assert!(rec.line_overflow);
    assert!(rec.line.is_none());
}

#[test]
fn cli_bounds_stdin_read_and_returns_program_too_large() {
    let Some(out) = require_unsandboxed_and_built() else {
        return;
    };
    let mut child = Command::new(out.join("hadal-sandbox"))
        .args(["run", "--json", "--engine", "python"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn cli");
    let big = vec![b'x'; MAX_PROGRAM + 65536];
    let _ = child.stdin.take().unwrap().write_all(&big);
    let output = child.wait_with_output().expect("wait cli");
    assert_eq!(
        output.status.code(),
        Some(1),
        "non-Ok outcome must exit 1; stderr: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    let rec: hadal_sandbox::RunRecord =
        serde_json::from_slice(&output.stdout).expect("valid RunRecord JSON");
    assert_eq!(rec.outcome, Outcome::ProgramTooLarge);
    assert_eq!(rec.worker_pid, None);
}

#[test]
fn cli_run_exit_codes_match_outcome() {
    let Some(out) = require_unsandboxed_and_built() else {
        return;
    };
    let cli = out.join("hadal-sandbox");

    let run_cli = |args: &[&str], input: &[u8]| {
        let mut child = Command::new(&cli)
            .args(args)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .expect("spawn cli");
        child.stdin.take().unwrap().write_all(input).unwrap();
        let output = child.wait_with_output().expect("wait cli");
        let rec: hadal_sandbox::RunRecord =
            serde_json::from_slice(&output.stdout).expect("valid RunRecord JSON");
        (output.status.code(), rec)
    };

    // Outcome::Ok exits 0
    let (code, rec) = run_cli(&["--engine", "python", "run", "--json"], b"6 * 7");
    assert_eq!(code, Some(0));
    assert_eq!(rec.outcome, Outcome::Ok);

    // ProgramError exits 1 while still writing RunRecord JSON
    let (code, rec) = run_cli(&["--engine", "python", "run", "--json"], b"1 / 0");
    assert_eq!(code, Some(1));
    assert_eq!(rec.outcome, Outcome::ProgramError);

    // SandboxFailed exits 1
    let plain = out.join("hadal-sandbox-js-plain");
    let (code, rec) = run_cli(
        &[
            "--engine",
            "javascript",
            "run",
            "--json",
            "--worker",
            plain.to_str().unwrap(),
        ],
        b"6 * 7",
    );
    assert_eq!(code, Some(1));
    assert_eq!(rec.outcome, Outcome::SandboxFailed);

    // LaunchFailed exits 1
    let (code, rec) = run_cli(
        &[
            "--engine",
            "python",
            "run",
            "--json",
            "--worker",
            "/nonexistent/hadal-worker",
        ],
        b"6 * 7",
    );
    assert_eq!(code, Some(1));
    assert_eq!(rec.outcome, Outcome::LaunchFailed);
}

#[test]
fn worker_writing_success_line_then_hanging_is_not_ok() {
    let Some(_out) = require_unsandboxed_and_built() else {
        return;
    };
    let script =
        std::env::temp_dir().join(format!("hadal_hang_after_line_{}.sh", std::process::id()));
    let body = concat!(
        "#!/bin/sh\n",
        "printf '{\"result\":{\"ok\":true,\"result\":\"42\"},\"console\":\"\",\"console_truncated\":false,",
        "\"timed_out\":false,\"callbacks\":0,\"t_us\":{\"engine\":1,\"sandbox\":2,\"read\":3,\"eval\":4}}\\n'\n",
        "exec /bin/sleep 30\n"
    );
    std::fs::write(&script, body).expect("write fake worker");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&script, std::fs::Permissions::from_mode(0o755)).unwrap();
    }
    let rec = runner::run_spawn(
        Engine::JavaScript,
        &script,
        &[],
        b"1",
        Duration::from_secs(6),
    );
    let _ = std::fs::remove_file(&script);
    assert_eq!(rec.outcome, Outcome::Deadline, "{rec:?}");
    assert!(rec.killed_by_host, "{rec:?}");
    assert!(
        rec.line.is_some(),
        "diagnostic line should still be retained"
    );
}

#[test]
fn canary_dump_mode_judges_failures_and_exits_nonzero() {
    let Some(out) = require_unsandboxed_and_built() else {
        return;
    };
    // A plain (non-hardened) worker fails self-check (exit 72); --dump must still fail and exit 1.
    let output = Command::new(out.join("hadal-sandbox"))
        .args([
            "--engine",
            "python",
            "canary",
            "--dump",
            "--worker",
            out.join("hadal-sandbox-py-plain").to_str().unwrap(),
        ])
        .output()
        .expect("run canary --dump");
    assert_eq!(
        output.status.code(),
        Some(1),
        "canary --dump must fail on broken worker; stdout:\n{}",
        String::from_utf8_lossy(&output.stdout)
    );
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(
        stdout.contains("outcome=SandboxFailed"),
        "missing dump diagnostics:\n{stdout}"
    );
    assert!(
        stdout.contains("FAIL "),
        "missing judgment verdict:\n{stdout}"
    );
}

#[test]
fn canary_path_checks_reject_overbroad_file_read_profile() {
    let Some(out) = require_unsandboxed_and_built() else {
        return;
    };
    let root = out.parent().unwrap();
    let base_js = std::fs::read_to_string(root.join("profiles/js.sb")).expect("read js.sb");
    // Construct a profile that mistakenly grants read access to /private/etc/passwd.
    let bad_profile =
        format!("{base_js}\n(allow file-read-data (literal \"/private/etc/passwd\"))\n");
    let prof_path = std::env::temp_dir().join(format!("hadal_bad_js_{}.sb", std::process::id()));
    std::fs::write(&prof_path, bad_profile).expect("write bad profile");

    let test_worker = out.join("hadal-sandbox-js-test-adhoc-hr");
    assert!(test_worker.exists(), "missing {}", test_worker.display());
    let child = runner::spawn_worker(
        Engine::JavaScript,
        &test_worker,
        &[
            "--profile".to_string(),
            prof_path.to_string_lossy().into_owned(),
        ],
    )
    .expect("spawn test worker");
    let pid = child.id() as c_int;
    let shape = policy_shape(Engine::JavaScript, pid, Duration::from_secs(5));
    runner::retire(child);
    let _ = std::fs::remove_file(&prof_path);

    match shape {
        Shape::Bad(why) => {
            assert!(
                why.contains("/etc/passwd"),
                "expected /etc/passwd path failure, got: {why}"
            );
        }
        other => panic!("expected Shape::Bad for overbroad file-read profile, got {other:?}"),
    }
}

#[test]
fn spare_pool_proactively_retires_idle_spares_and_replaces_after_errors() {
    let Some(out) = require_unsandboxed_and_built() else {
        return;
    };
    let sb = sandbox_from(&out);

    // 1. Proactive timer retirement while pool is unused + warm-start preserved.
    let pool = sb.pool(
        Engine::Python,
        PoolConfig {
            capacity: 1,
            max_idle_age: Duration::from_millis(350),
        },
    );
    let mut first_pid = None;
    for _ in 0..40 {
        if let Some(&pid) = pool.spare_pids().first() {
            first_pid = Some(pid);
            break;
        }
        std::thread::sleep(Duration::from_millis(10));
    }
    let first_pid = first_pid.expect("initial spare should be queued");

    // Wait past max_idle_age without calling run(); maintainer must retire and replace it.
    std::thread::sleep(Duration::from_millis(550));
    let mut replaced_pid = None;
    for _ in 0..40 {
        if let Some(&pid) = pool.spare_pids().first()
            && pid != first_pid
        {
            replaced_pid = Some(pid);
            break;
        }
        std::thread::sleep(Duration::from_millis(10));
    }
    let replaced_pid = replaced_pid.expect("maintainer must proactively replace expired spare");
    assert_ne!(first_pid, replaced_pid);
    // The retired first spare must already be reaped (ECHILD -> Gone).
    assert!(matches!(sys::probe_exit(first_pid), ExitState::Gone(_)));

    // Checkout still hits a warm spare (t0 == "write"), not cold run_spawn.
    let rec = pool.run(b"6 * 7", Duration::from_secs(9));
    assert_eq!(rec.outcome, Outcome::Ok, "{rec:?}");
    assert_eq!(
        rec.t0, "write",
        "expected warm spare after idle rollover: {rec:?}"
    );
    assert_eq!(rec.spare_pid, Some(replaced_pid));

    // 2. After an error outcome, the pool still spawns a replacement spare.
    std::thread::sleep(Duration::from_millis(100));
    let err_rec = pool.run(b"1 / 0", Duration::from_secs(9));
    assert_eq!(err_rec.outcome, Outcome::ProgramError, "{err_rec:?}");
    let mut next_pid = None;
    for _ in 0..40 {
        if let Some(&pid) = pool.spare_pids().first() {
            next_pid = Some(pid);
            break;
        }
        std::thread::sleep(Duration::from_millis(10));
    }
    assert!(
        next_pid.is_some(),
        "pool should spawn a replacement worker after an error run"
    );
    let ok_rec = pool.run(b"21 * 2", Duration::from_secs(9));
    assert_eq!(ok_rec.outcome, Outcome::Ok, "{ok_rec:?}");
    assert_eq!(ok_rec.t0, "write");
    drop(pool);

    // 3. Rapid create/drop stress test: synchronized Drop must retire every spawned worker.
    for _ in 0..6 {
        let p = sb.pool(
            Engine::Python,
            PoolConfig {
                capacity: 2,
                ..PoolConfig::default()
            },
        );
        std::thread::sleep(Duration::from_millis(15));
        drop(p);
    }
}

#[test]
fn spare_pool_serves_multiple_requests_for_both_engines() {
    let Some(out) = require_unsandboxed_and_built() else {
        return;
    };
    let sb = sandbox_from(&out);

    for (engine, prog) in [
        (Engine::JavaScript, b"21 * 2" as &[u8]),
        (Engine::Python, b"21 * 2"),
    ] {
        let pool = sb.pool(
            engine,
            PoolConfig {
                capacity: 2,
                ..PoolConfig::default()
            },
        );
        std::thread::sleep(Duration::from_millis(120));
        for _ in 0..4 {
            let rec = pool.run(prog, Duration::from_secs(9));
            assert_eq!(rec.outcome, Outcome::Ok, "{engine:?}: {rec:?}");
            assert_eq!(rec.line.unwrap().result.result.as_deref(), Some("42"));
        }
        drop(pool);
    }
}

#[test]
fn python_worker_is_framework_free_and_requires_malloc_large_cache_zero() {
    let Some(out) = require_unsandboxed_and_built() else {
        return;
    };
    let py = out.join("hadal-sandbox-py-adhoc-hr");

    let otool = Command::new("/usr/bin/otool")
        .args(["-L"])
        .arg(&py)
        .output()
        .expect("otool");
    let libs = String::from_utf8_lossy(&otool.stdout);
    for fw in [
        "CoreFoundation",
        "Foundation",
        "IOKit",
        "Security",
        "Metal",
        "SystemConfiguration",
    ] {
        assert!(
            !libs.contains(fw),
            "hadal-sandbox-py unexpectedly links {fw}:\n{libs}"
        );
    }

    // Without MallocLargeCache=0, the Python worker must refuse with exit 64.
    let status = Command::new(&py)
        .env_clear()
        .env("TZ", "UTC")
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .expect("run python worker");
    assert_eq!(status.code(), Some(64));
}

#[test]
fn probe_readiness_passes_for_signed_workers_and_rejects_unsigned() {
    let Some(out) = require_unsandboxed_and_built() else {
        return;
    };
    let sb = sandbox_from(&out);
    sb.probe_readiness()
        .expect("signed workers must pass readiness probe");

    let plain_js = out.join("hadal-sandbox-js-plain");
    let bad_js = Sandbox::new(
        plain_js.clone(),
        sb.worker_path(Engine::Python).to_path_buf(),
    );
    assert_eq!(
        bad_js
            .probe_readiness()
            .expect_err("unsigned JS worker must fail readiness probe"),
        ReadinessError::NotHardenedRuntime {
            engine: Engine::JavaScript,
            worker: plain_js,
        }
    );

    let plain_py = out.join("hadal-sandbox-py-plain");
    let bad_py = Sandbox::new(
        sb.worker_path(Engine::JavaScript).to_path_buf(),
        plain_py.clone(),
    );
    assert_eq!(
        bad_py
            .probe_readiness()
            .expect_err("unsigned Python worker must fail readiness probe"),
        ReadinessError::NotHardenedRuntime {
            engine: Engine::Python,
            worker: plain_py,
        }
    );
}

#[test]
fn python_v2_files_injection_csv_future_traceback_and_empty() {
    let Some(out) = require_unsandboxed_and_built() else {
        return;
    };
    let sb = sandbox_from(&out);
    let pool = sb.pool(
        Engine::Python,
        PoolConfig {
            capacity: 1,
            ..PoolConfig::default()
        },
    );
    std::thread::sleep(Duration::from_millis(120));

    // 1. csv.reader and csv.DictReader over FILES["sales.csv"].splitlines() via both spawn and spare pool.
    let mut files = BTreeMap::new();
    files.insert(
        "sales.csv".to_string(),
        "item,qty,price\napple,3,2.50\npear,4,1.25\n".to_string(),
    );
    files.insert(
        "café.txt".to_string(),
        "line1\n\"quoted\"\\back 😀".to_string(),
    );
    let csv_prog = concat!(
        "import csv\n",
        "rows = list(csv.reader(FILES['sales.csv'].splitlines()))\n",
        "drows = list(csv.DictReader(FILES['sales.csv'].splitlines()))\n",
        "total = sum(int(r['qty']) * float(r['price']) for r in drows)\n",
        "f\"{len(rows)}|{total:.2f}|{FILES['café.txt']}\""
    );
    for rec in [
        sb.run_spawn_with_files(
            Engine::Python,
            csv_prog.as_bytes(),
            &files,
            &RunOptions::default(),
        ),
        pool.run_with_files(csv_prog.as_bytes(), &files, Duration::from_secs(9)),
    ] {
        assert_eq!(rec.outcome, Outcome::Ok, "{rec:?}");
        assert_eq!(
            rec.line.unwrap().result.result.as_deref(),
            Some("3|12.50|line1\n\"quoted\"\\back 😀")
        );
    }

    // 2. `from __future__ import annotations` must remain valid on line 1 with v2 FILES.
    let future_prog = concat!(
        "from __future__ import annotations\n",
        "def count_lines(name: str) -> int:\n",
        "    return len(FILES[name].splitlines())\n",
        "count_lines('sales.csv')"
    );
    let rec = pool.run_with_files(future_prog.as_bytes(), &files, Duration::from_secs(9));
    assert_eq!(rec.outcome, Outcome::Ok, "{rec:?}");
    assert_eq!(rec.line.unwrap().result.result.as_deref(), Some("3"));

    // 3. Traceback line numbers must stay 1-based without any prologue offset.
    let rec = sb.run_spawn_with_files(Engine::Python, b"1 / 0", &files, &RunOptions::default());
    assert_eq!(rec.outcome, Outcome::ProgramError, "{rec:?}");
    let err = rec.line.unwrap().result.error.unwrap();
    assert!(
        err.contains("File \"program.py\", line 1, in <module>"),
        "expected line-1 traceback, got:\n{err}"
    );

    // 4. Empty files map still binds FILES = {} on v2.
    let empty = BTreeMap::new();
    let rec = pool.run_with_files(
        b"isinstance(FILES, dict) and FILES == {}",
        &empty,
        Duration::from_secs(9),
    );
    assert_eq!(rec.outcome, Outcome::Ok, "{rec:?}");
    assert_eq!(rec.line.unwrap().result.result.as_deref(), Some("True"));
}

#[test]
fn javascript_v2_files_frozen_proto_safe_strict_empty_and_null_completion() {
    let Some(out) = require_unsandboxed_and_built() else {
        return;
    };
    let sb = sandbox_from(&out);
    let pool = sb.pool(
        Engine::JavaScript,
        PoolConfig {
            capacity: 1,
            ..PoolConfig::default()
        },
    );
    std::thread::sleep(Duration::from_millis(120));

    let mut files = BTreeMap::new();
    files.insert(
        "sales.csv".to_string(),
        "item,qty\napple,3\npear,4\n".to_string(),
    );
    files.insert("__proto__".to_string(), "proto-body".to_string());
    files.insert("constructor".to_string(), "ctor-body".to_string());
    files.insert("toString".to_string(), "str-body".to_string());
    files.insert(
        "café.txt".to_string(),
        "line1\n\"quoted\"\\back 😀".to_string(),
    );

    // 1. Frozen null-prototype FILES, __proto__ safety, descriptor lock, and leading 'use strict'.
    let strict_prog = concat!(
        "'use strict';\n",
        "const isStrict = (function () { return this === undefined; })();\n",
        "const d = Object.getOwnPropertyDescriptor(globalThis, 'FILES');\n",
        "let frozeMut = false; try { FILES['sales.csv'] = 'x'; } catch (e) { frozeMut = e instanceof TypeError; }\n",
        "let frozeAdd = false; try { FILES.extra = 'y'; } catch (e) { frozeAdd = e instanceof TypeError; }\n",
        "let frozeRebind = false; try { FILES = {}; } catch (e) { frozeRebind = e instanceof TypeError; }\n",
        "let frozeDel = false; try { delete globalThis.FILES; } catch (e) { frozeDel = e instanceof TypeError; }\n",
        "[\n",
        "  isStrict,\n",
        "  Object.isFrozen(FILES),\n",
        "  Object.getPrototypeOf(FILES) === null,\n",
        "  d.writable === false && d.enumerable === true && d.configurable === false,\n",
        "  frozeMut && frozeAdd && frozeRebind && frozeDel,\n",
        "  FILES['__proto__'],\n",
        "  FILES['constructor'],\n",
        "  FILES['toString'],\n",
        "  ({}).polluted === undefined,\n",
        "  FILES['café.txt'],\n",
        "].join('|')"
    );
    for rec in [
        sb.run_spawn_with_files(
            Engine::JavaScript,
            strict_prog.as_bytes(),
            &files,
            &RunOptions::default(),
        ),
        pool.run_with_files(strict_prog.as_bytes(), &files, Duration::from_secs(9)),
    ] {
        assert_eq!(rec.outcome, Outcome::Ok, "{rec:?}");
        assert_eq!(
            rec.line.unwrap().result.result.as_deref(),
            Some(
                "true|true|true|true|true|proto-body|ctor-body|str-body|true|line1\n\"quoted\"\\back 😀"
            )
        );
    }

    // 2. Line-1 stack traces must stay unshifted.
    let rec = sb.run_spawn_with_files(
        Engine::JavaScript,
        b"throw new Error('boom')",
        &files,
        &RunOptions::default(),
    );
    assert_eq!(rec.outcome, Outcome::ProgramError, "{rec:?}");
    let err = rec.line.unwrap().result.error.unwrap();
    assert!(
        err.contains("program.js:1:"),
        "expected line-1 stack trace, got:\n{err}"
    );

    // 3. Declaration-only user code must still return completion value null (no leak).
    let rec = pool.run_with_files(
        b"const n = FILES['sales.csv'].length;",
        &files,
        Duration::from_secs(9),
    );
    assert_eq!(rec.outcome, Outcome::Ok, "{rec:?}");
    assert_eq!(rec.line.unwrap().result.result, None);

    // 4. Empty files map still binds frozen null-prototype FILES on v2.
    let empty = BTreeMap::new();
    let rec = pool.run_with_files(
        b"Object.keys(FILES).length === 0 && Object.isFrozen(FILES) && Object.getPrototypeOf(FILES) === null",
        &empty,
        Duration::from_secs(9),
    );
    assert_eq!(rec.outcome, Outcome::Ok, "{rec:?}");
    assert_eq!(rec.line.unwrap().result.result.as_deref(), Some("true"));
}

#[test]
fn v2_oversized_payload_is_rejected_without_killing_spare() {
    let Some(out) = require_unsandboxed_and_built() else {
        return;
    };
    let sb = sandbox_from(&out);

    // 1. Code > MAX_PROGRAM (256 KiB), empty files.
    let over_code = vec![b' '; MAX_PROGRAM + 1];
    let empty_files = BTreeMap::new();
    // 2. Files > MAX_FILES_BYTES (4 MiB), tiny code.
    let mut over_files = BTreeMap::new();
    over_files.insert("big.txt".to_string(), "a".repeat(MAX_FILES_BYTES));
    assert!(
        over_files
            .iter()
            .map(|(k, v)| k.len() + v.len())
            .sum::<usize>()
            > MAX_FILES_BYTES
    );

    for engine in [Engine::JavaScript, Engine::Python] {
        for (label, code, files) in [
            ("code > 256 KiB", over_code.as_slice(), &empty_files),
            ("files > 4 MiB", b"1 + 1" as &[u8], &over_files),
        ] {
            let rec = sb.run_spawn_with_files(engine, code, files, &RunOptions::default());
            assert_eq!(
                rec.outcome,
                Outcome::ProgramTooLarge,
                "{engine:?} ({label}): {rec:?}"
            );
            assert_eq!(rec.worker_pid, None);
        }

        let pool = sb.pool(
            engine,
            PoolConfig {
                capacity: 1,
                ..PoolConfig::default()
            },
        );
        let mut spare_pid = None;
        for _ in 0..40 {
            if let Some(&pid) = pool.spare_pids().first() {
                spare_pid = Some(pid);
                break;
            }
            std::thread::sleep(Duration::from_millis(10));
        }
        let spare_pid = spare_pid.expect("initial spare should be queued");

        for (label, code, files) in [
            ("code > 256 KiB", over_code.as_slice(), &empty_files),
            ("files > 4 MiB", b"1 + 1" as &[u8], &over_files),
        ] {
            let rec = pool.run_with_files(code, files, Duration::from_secs(9));
            assert_eq!(
                rec.outcome,
                Outcome::ProgramTooLarge,
                "{engine:?} ({label}): {rec:?}"
            );
            assert_eq!(
                pool.spare_pids().first().copied(),
                Some(spare_pid),
                "oversized v2 ({label}) must leave spare intact"
            );
        }

        let ok = pool.run_with_files(b"6 * 7", &BTreeMap::new(), Duration::from_secs(9));
        assert_eq!(ok.outcome, Outcome::Ok, "{engine:?}: {ok:?}");
        assert_eq!(ok.t0, "write");
        assert_eq!(ok.spare_pid, Some(spare_pid));
        assert_eq!(ok.line.unwrap().result.result.as_deref(), Some("42"));

        // Exact 4 MiB boundary (sum(name.len() + body.len()) == MAX_FILES_BYTES) must succeed.
        let mut exact_files = BTreeMap::new();
        let name = "full.txt";
        let exact_body_len = MAX_FILES_BYTES - name.len();
        exact_files.insert(name.to_string(), "a".repeat(exact_body_len));
        let len_prog = match engine {
            Engine::Python => b"len(FILES['full.txt'])" as &[u8],
            Engine::JavaScript => b"FILES['full.txt'].length",
        };
        let exact = sb.run_spawn_with_files(engine, len_prog, &exact_files, &RunOptions::default());
        assert_eq!(
            exact.outcome,
            Outcome::Ok,
            "{engine:?} (exact 4 MiB): {exact:?}"
        );
        assert_eq!(
            exact.line.unwrap().result.result.as_deref(),
            Some(exact_body_len.to_string().as_str())
        );
    }
}

/// Builds a realistic 10,000-row (~1.72 MB) `customers-10000.csv` fixture with
/// 12 columns and quoted commas in company names.
fn build_customers_10000_csv() -> (String, Vec<String>) {
    let top10: [(usize, &str, &str); 10] = [
        (8421, "Alice", "Aaberg"),
        (1307, "Bruno", "Aalbers"),
        (9912, "Clara", "Aaronson"),
        (421, "Diego", "Abad"),
        (5500, "Elena", "Abadi"),
        (3199, "Farid", "Abbas"),
        (7777, "Grace", "Abbey"),
        (2048, "Hector", "Abbott"),
        (6111, "Imani", "Abdalla"),
        (9001, "Jonas", "Abdel"),
    ];
    let firsts = [
        "Sheryl", "Preston", "Roy", "Linda", "Joanna", "Aimee", "Darren", "Brett", "Sheryl",
        "Michelle", "Carl", "Jenna", "Tracey", "Kristine", "Faith", "Miranda",
    ];
    let lasts = [
        "Baxter",
        "Lozano",
        "Berry",
        "Olsen",
        "Bender",
        "Downs",
        "Peck",
        "Mullen",
        "Meyers",
        "Gallagher",
        "Schroeder",
        "Dodson",
        "Mata",
        "Cox",
        "Lutz",
        "Vance",
        "Stephens",
        "Keller",
        "Zimmerman",
        "Rasmussen",
        "Vargas",
        "Hancock",
        "Castillo",
        "Morales",
        "Sutton",
    ];
    let companies = [
        "\"Rasmussen, Group\"",
        "\"Vega-Gentry, LLC\"",
        "\"Murillo-Perry, Inc\"",
        "\"Dominguez, Mcmillan\"",
        "\"Martin, Lang & Fry\"",
        "\"Steele, Group Ltd\"",
        "\"Lester, Woodard Co\"",
        "\"Sanford, Davenport\"",
    ];
    let cities = [
        "East Leonard",
        "East Jimmychester",
        "Isabelborough",
        "Bensonview",
        "West Priscilla",
        "Chavezborough",
        "Lake Ana",
        "Kimport",
    ];
    let countries = [
        "Chile",
        "Djibouti",
        "Antigua and Barbuda",
        "Dominican Republic",
        "Slovakia",
        "Bosnia",
        "Pitcairn Islands",
        "Bulgaria",
    ];

    let mut csv = String::with_capacity(1_800_000);
    csv.push_str(
        "Index,Customer Id,First Name,Last Name,Company,City,Country,Phone 1,Phone 2,Email,Subscription Date,Website\n",
    );
    let mut top_map = BTreeMap::new();
    for (idx, first, last) in top10 {
        top_map.insert(idx, (first, last));
    }

    for i in 1usize..=10_000 {
        let (first, last) = top_map.get(&i).copied().unwrap_or_else(|| {
            (
                firsts[(i * 7 + 3) % firsts.len()],
                lasts[(i * 13 + 5) % lasts.len()],
            )
        });
        let company = companies[i % companies.len()];
        let city = cities[(i * 3) % cities.len()];
        let country = countries[(i * 5) % countries.len()];
        let cid = (i as u64).wrapping_mul(0x9e37_79b9_7f4a_7c15) ^ 0x55aa_1234_5678_9abc;
        let month = (i % 12) + 1;
        let day = (i % 28) + 1;
        let year = 2020 + (i % 5);
        use std::fmt::Write as _;
        let _ = writeln!(
            csv,
            "{i},{cid:015X},{first},{last},{company},{city},{country},229-{:03}-{:04},397-{:03}-{:04},user{i:05}@example-corp.info,{year}-{month:02}-{day:02},https://www.customer-{:04}.com/",
            (i * 17) % 1000,
            (i * 31) % 10000,
            (i * 19) % 1000,
            (i * 37) % 10000,
            i % 10000,
        );
    }
    let expected = top10
        .iter()
        .map(|(idx, first, last)| format!("{last},{first},{idx}"))
        .collect();
    (csv, expected)
}

#[test]
fn v2_large_csv_10000_rows_sorts_in_python_and_javascript() {
    let Some(out) = require_unsandboxed_and_built() else {
        return;
    };
    let sb = sandbox_from(&out);
    let (csv, expected_rows) = build_customers_10000_csv();
    let expected = expected_rows.join("\n");
    assert!(
        (1_650_000..=1_850_000).contains(&csv.len()),
        "expected ~1.72 MB CSV, got {} bytes",
        csv.len()
    );
    assert_eq!(csv.lines().count(), 10_001);

    let mut files = BTreeMap::new();
    files.insert("customers-10000.csv".to_string(), csv);
    assert!(encoded_v2_len(b"", &files).unwrap() <= MAX_FRAME_V2);

    let py_prog = concat!(
        "import csv\n",
        "rows = list(csv.DictReader(FILES['customers-10000.csv'].splitlines()))\n",
        "rows.sort(key=lambda r: r['Last Name'])\n",
        "'\\n'.join(f\"{r['Last Name']},{r['First Name']},{r['Index']}\" for r in rows[:10])\n",
    );
    let js_prog = concat!(
        "function parseCsv(text) {\n",
        "  const lines = text.split(/\\r?\\n/);\n",
        "  const parseLine = (line) => {\n",
        "    const out = []; let cur = ''; let inQ = false;\n",
        "    for (let i = 0; i < line.length; i++) {\n",
        "      const ch = line[i];\n",
        "      if (inQ) {\n",
        "        if (ch === '\"' && line[i + 1] === '\"') { cur += '\"'; i++; }\n",
        "        else if (ch === '\"') { inQ = false; }\n",
        "        else { cur += ch; }\n",
        "      } else if (ch === '\"') { inQ = true; }\n",
        "      else if (ch === ',') { out.push(cur); cur = ''; }\n",
        "      else { cur += ch; }\n",
        "    }\n",
        "    out.push(cur); return out;\n",
        "  };\n",
        "  const hdr = parseLine(lines[0]);\n",
        "  const idxCol = hdr.indexOf('Index');\n",
        "  const firstCol = hdr.indexOf('First Name');\n",
        "  const lastCol = hdr.indexOf('Last Name');\n",
        "  const rows = [];\n",
        "  for (let i = 1; i < lines.length; i++) {\n",
        "    if (!lines[i]) continue;\n",
        "    const c = parseLine(lines[i]);\n",
        "    rows.push({ idx: c[idxCol], first: c[firstCol], last: c[lastCol] });\n",
        "  }\n",
        "  return rows;\n",
        "}\n",
        "const rows = parseCsv(FILES['customers-10000.csv']);\n",
        "rows.sort((a, b) => (a.last < b.last ? -1 : a.last > b.last ? 1 : 0));\n",
        "rows.slice(0, 10).map(r => `${r.last},${r.first},${r.idx}`).join('\\n')\n",
    );

    for (engine, prog) in [
        (Engine::Python, py_prog.as_bytes()),
        (Engine::JavaScript, js_prog.as_bytes()),
    ] {
        let pool = sb.pool(
            engine,
            PoolConfig {
                capacity: 1,
                ..PoolConfig::default()
            },
        );
        for _ in 0..40 {
            if !pool.is_empty() {
                break;
            }
            std::thread::sleep(Duration::from_millis(10));
        }

        for (mode, rec) in [
            (
                "spawn",
                sb.run_spawn_with_files(engine, prog, &files, &RunOptions::default()),
            ),
            (
                "spare",
                pool.run_with_files(prog, &files, Duration::from_secs(9)),
            ),
        ] {
            let line = rec.line.as_ref();
            eprintln!(
                "csv10k engine={engine} mode={mode} bytes={} outcome={:?} line_ms={:?} reap_ms={:?} cpu_ms={:?} read_us={:?} eval_us={:?} peak_footprint={:?} maxrss={:?}",
                files["customers-10000.csv"].len(),
                rec.outcome,
                rec.line_ms,
                rec.reap_ms,
                rec.cpu_ms,
                line.map(|l| l.t_us.read),
                line.map(|l| l.t_us.eval),
                rec.peak_footprint,
                rec.maxrss,
            );
            assert_eq!(rec.outcome, Outcome::Ok, "{engine} ({mode}): {rec:?}");
            assert_eq!(
                rec.line.as_ref().and_then(|l| l.result.result.as_deref()),
                Some(expected.as_str()),
                "{engine} ({mode}): unexpected sorted output"
            );
        }
    }
}

#[test]
fn v2_worker_rejects_oversized_code_files_and_frame_directly() {
    let Some(out) = require_unsandboxed_and_built() else {
        return;
    };
    let sb = sandbox_from(&out);

    // 1. payload_len > MAX_FRAME_V2
    let mut frame_too_big = Vec::new();
    frame_too_big.extend_from_slice(&FRAME_V2_MAGIC.to_le_bytes());
    frame_too_big.extend_from_slice(&((MAX_FRAME_V2 + 1) as u32).to_le_bytes());

    // 2. code_len > MAX_PROGRAM while payload_len <= MAX_FRAME_V2
    let bad_code_len = MAX_PROGRAM + 1;
    let payload_bad_code = 4 + bad_code_len + 4;
    let mut code_too_big = Vec::with_capacity(8 + payload_bad_code);
    code_too_big.extend_from_slice(&FRAME_V2_MAGIC.to_le_bytes());
    code_too_big.extend_from_slice(&(payload_bad_code as u32).to_le_bytes());
    code_too_big.extend_from_slice(&(bad_code_len as u32).to_le_bytes());
    code_too_big.resize(code_too_big.len() + bad_code_len, b' ');
    code_too_big.extend_from_slice(&0u32.to_le_bytes());

    // 3. cumulative file bytes > MAX_FILES_BYTES while payload_len <= MAX_FRAME_V2 and code_len == 1
    let name = b"a";
    let body_len = MAX_FILES_BYTES;
    let payload_bad_files = 4 + 1 + 4 + 4 + name.len() + 4 + body_len;
    assert!(payload_bad_files <= MAX_FRAME_V2);
    let mut files_too_big = Vec::with_capacity(8 + payload_bad_files);
    files_too_big.extend_from_slice(&FRAME_V2_MAGIC.to_le_bytes());
    files_too_big.extend_from_slice(&(payload_bad_files as u32).to_le_bytes());
    files_too_big.extend_from_slice(&1u32.to_le_bytes());
    files_too_big.push(b'1');
    files_too_big.extend_from_slice(&1u32.to_le_bytes());
    files_too_big.extend_from_slice(&(name.len() as u32).to_le_bytes());
    files_too_big.extend_from_slice(name);
    files_too_big.extend_from_slice(&(body_len as u32).to_le_bytes());
    files_too_big.resize(files_too_big.len() + body_len, b'x');

    for engine in [Engine::JavaScript, Engine::Python] {
        for (label, raw) in [
            ("payload_len > MAX_FRAME_V2", &frame_too_big),
            ("code_len > MAX_PROGRAM", &code_too_big),
            ("files > MAX_FILES_BYTES", &files_too_big),
        ] {
            let mut child =
                runner::spawn_worker(engine, sb.worker_path(engine), &[]).expect("spawn worker");
            let mut stdin = child.stdin.take().expect("stdin");
            let bytes = raw.clone();
            let writer = std::thread::spawn(move || {
                let _ = stdin.write_all(&bytes);
                stdin
            });
            let pid = child.id() as c_int;
            let state = sys::wait_exit(pid, std::time::Instant::now() + Duration::from_secs(5));
            if state != ExitState::Zombie {
                let _ = child.kill();
            }
            let status = child.wait().expect("wait worker");
            let _stdin = writer.join().expect("join writer");
            assert_eq!(state, ExitState::Zombie, "{engine} ({label}): did not exit");
            assert_eq!(
                status.code(),
                Some(74),
                "{engine} ({label}): worker must exit 74, got {status:?}"
            );
        }
    }
}

#[test]
fn multi_mb_frame_handles_early_exit_and_deadline_without_deadlock() {
    let Some(_out) = require_unsandboxed_and_built() else {
        return;
    };
    let mut files = BTreeMap::new();
    files.insert("two_mb.txt".to_string(), "a".repeat(2 * 1024 * 1024));

    // 1. Worker exits immediately without reading stdin: must not deadlock or crash on SIGPIPE.
    let exit_script = std::env::temp_dir().join(format!(
        "hadal_sandbox_early_exit_{}.sh",
        std::process::id()
    ));
    std::fs::write(&exit_script, "#!/bin/sh\nexit 74\n").expect("write early-exit script");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&exit_script, std::fs::Permissions::from_mode(0o755)).unwrap();
    }
    let rec = runner::run_spawn_with_files(
        Engine::Python,
        &exit_script,
        &[],
        b"1",
        &files,
        Duration::from_secs(3),
    );
    let _ = std::fs::remove_file(&exit_script);
    assert_eq!(rec.outcome, Outcome::InputClosed, "{rec:?}");
    assert_eq!(rec.exit_code, Some(74), "{rec:?}");
    assert!(rec.stdin_write_failed, "{rec:?}");

    // 2. Worker sleeps without reading stdin while host sends 2 MiB: deadline SIGKILL unblocks writer cleanly.
    let sleep_script = std::env::temp_dir().join(format!(
        "hadal_sandbox_sleep_unread_{}.sh",
        std::process::id()
    ));
    std::fs::write(&sleep_script, "#!/bin/sh\nexec /bin/sleep 30\n").expect("write sleep script");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&sleep_script, std::fs::Permissions::from_mode(0o755)).unwrap();
    }
    let rec = runner::run_spawn_with_files(
        Engine::Python,
        &sleep_script,
        &[],
        b"1",
        &files,
        Duration::from_millis(400),
    );
    let _ = std::fs::remove_file(&sleep_script);
    assert_eq!(rec.outcome, Outcome::Deadline, "{rec:?}");
    assert!(rec.killed_by_host, "{rec:?}");
    assert!(rec.stdin_write_failed, "{rec:?}");
}
