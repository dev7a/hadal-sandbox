//! End-to-end Seatbelt integration tests against built, signed binaries in `out/`.
//!
//! Run outside an outer Seatbelt sandbox after `./build_sign.sh`:
//!   out/nocrash cargo test --test integration -- --nocapture
//!
//! If the test process itself is already inside a macOS Seatbelt sandbox,
//! nested `sandbox_init` is disallowed by macOS (exit 71), so these tests skip
//! cleanly unless `HADAL_SANDBOX_INTEGRATION=1` is set.

use std::ffi::c_int;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::Duration;

use hadal_sandbox::canary::{CanaryOptions, CanaryStatus, Shape, policy_shape};
use hadal_sandbox::sys::{self, ExitState};
use hadal_sandbox::{Engine, MAX_LINE, MAX_PROGRAM, Outcome, PoolConfig, RunOptions, Sandbox, runner};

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
        eprintln!("skipping integration test: current process is already inside a macOS Seatbelt sandbox");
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
        assert!(p.exists(), "missing {}: run ./build_sign.sh first", p.display());
    }
    Some(out)
}

fn sandbox_from(out: &Path) -> Sandbox {
    Sandbox::from_dir(out)
}

#[test]
fn canaries_pass_for_javascript_and_python() {
    let Some(out) = require_unsandboxed_and_built() else { return };
    let sb = sandbox_from(&out);
    let opts = CanaryOptions { dump: false, spare_idle: None, print_progress: true };

    for engine in [Engine::JavaScript, Engine::Python] {
        let report = sb.canary(engine, &opts);
        assert_eq!(
            report.status,
            CanaryStatus::Pass,
            "{engine:?} canary failed: {:?}",
            report.cases.iter().filter(|c| c.status != CanaryStatus::Pass).collect::<Vec<_>>()
        );
    }
}

#[test]
fn plain_non_hardened_workers_fail_self_check_with_exit_72() {
    let Some(out) = require_unsandboxed_and_built() else { return };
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
    let Some(out) = require_unsandboxed_and_built() else { return };
    let sb = sandbox_from(&out);
    for engine in [Engine::JavaScript, Engine::Python] {
        for flag in ["--no-sandbox", "--profile"] {
            let extra = if flag == "--profile" {
                vec![flag.into(), "none".into()]
            } else {
                vec![flag.into()]
            };
            let rec = sb.run_spawn(engine, b"6*7", &RunOptions { extra_args: extra, ..Default::default() });
            assert_eq!(rec.outcome, Outcome::UsageError, "{engine:?} {flag}: {rec:?}");
            assert_eq!(rec.exit_code, Some(64));
        }
    }
}

#[test]
fn js_console_truncation_does_not_corrupt_tail_and_stays_o1() {
    let Some(out) = require_unsandboxed_and_built() else { return };
    let sb = sandbox_from(&out);

    // 1. CJK over 65,536 UTF-16 units: subsequent 'X' must NOT be glued onto the cut line.
    let prog = "console.log('中'.repeat(70000)); console.log('X'); 'ok'";
    let rec = sb.run_spawn(Engine::JavaScript, prog.as_bytes(), &RunOptions::default());
    assert_eq!(rec.outcome, Outcome::Ok, "{rec:?}");
    let line = rec.line.expect("valid line");
    assert!(line.console_truncated);
    assert_eq!(line.console.encode_utf16().count(), 65536);
    assert!(!line.console.contains('X'), "post-truncation write leaked into console");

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
    let Some(out) = require_unsandboxed_and_built() else { return };
    let sb = sandbox_from(&out);

    let rec = sb.run_spawn(Engine::JavaScript, b"'a\\ud800b'", &RunOptions::default());
    assert_eq!(rec.outcome, Outcome::Ok, "{rec:?}");
    assert_eq!(rec.line.unwrap().result.result.as_deref(), Some("a\u{fffd}b"));

    let rec = sb.run_spawn(Engine::JavaScript, b"throw 'e\\ud800f'", &RunOptions::default());
    assert_eq!(rec.outcome, Outcome::ProgramError, "{rec:?}");
    assert_eq!(rec.line.unwrap().result.error.as_deref(), Some("e\u{fffd}f"));
}

#[test]
fn js_promise_result_is_rejected() {
    let Some(out) = require_unsandboxed_and_built() else { return };
    let sb = sandbox_from(&out);

    let rec = sb.run_spawn(Engine::JavaScript, b"Promise.resolve(42)", &RunOptions::default());
    assert_eq!(rec.outcome, Outcome::ProgramError, "{rec:?}");
    assert!(rec.line.unwrap().result.error.unwrap().contains("Promise"));
}

#[test]
fn host_rejects_oversized_stdout_line_even_with_trailing_newline() {
    let Some(_out) = require_unsandboxed_and_built() else { return };
    // Create a temporary fake worker that writes MAX_LINE + 100 bytes followed by '\n'.
    let script = std::env::temp_dir().join(format!("hadal_overflow_test_{}.sh", std::process::id()));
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
    let rec = runner::run_spawn(Engine::JavaScript, &script, &[], b"1", Duration::from_secs(5));
    let _ = std::fs::remove_file(&script);
    assert_eq!(rec.outcome, Outcome::LineOverflow, "{rec:?}");
    assert!(rec.line_overflow);
    assert!(rec.line.is_none());
}

#[test]
fn cli_bounds_stdin_read_and_returns_program_too_large() {
    let Some(out) = require_unsandboxed_and_built() else { return };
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
    let Some(out) = require_unsandboxed_and_built() else { return };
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
        &["--engine", "javascript", "run", "--json", "--worker", plain.to_str().unwrap()],
        b"6 * 7",
    );
    assert_eq!(code, Some(1));
    assert_eq!(rec.outcome, Outcome::SandboxFailed);

    // LaunchFailed exits 1
    let (code, rec) = run_cli(
        &["--engine", "python", "run", "--json", "--worker", "/nonexistent/hadal-worker"],
        b"6 * 7",
    );
    assert_eq!(code, Some(1));
    assert_eq!(rec.outcome, Outcome::LaunchFailed);
}

#[test]
fn worker_writing_success_line_then_hanging_is_not_ok() {
    let Some(_out) = require_unsandboxed_and_built() else { return };
    let script = std::env::temp_dir().join(format!("hadal_hang_after_line_{}.sh", std::process::id()));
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
    let rec = runner::run_spawn(Engine::JavaScript, &script, &[], b"1", Duration::from_secs(6));
    let _ = std::fs::remove_file(&script);
    assert_eq!(rec.outcome, Outcome::Deadline, "{rec:?}");
    assert!(rec.killed_by_host, "{rec:?}");
    assert!(rec.line.is_some(), "diagnostic line should still be retained");
}

#[test]
fn canary_dump_mode_judges_failures_and_exits_nonzero() {
    let Some(out) = require_unsandboxed_and_built() else { return };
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
    assert!(stdout.contains("outcome=SandboxFailed"), "missing dump diagnostics:\n{stdout}");
    assert!(stdout.contains("FAIL "), "missing judgment verdict:\n{stdout}");
}

#[test]
fn canary_path_checks_reject_overbroad_file_read_profile() {
    let Some(out) = require_unsandboxed_and_built() else { return };
    let root = out.parent().unwrap();
    let base_js = std::fs::read_to_string(root.join("profiles/js.sb")).expect("read js.sb");
    // Construct a profile that mistakenly grants read access to /private/etc/passwd.
    let bad_profile = format!("{base_js}\n(allow file-read-data (literal \"/private/etc/passwd\"))\n");
    let prof_path = std::env::temp_dir().join(format!("hadal_bad_js_{}.sb", std::process::id()));
    std::fs::write(&prof_path, bad_profile).expect("write bad profile");

    let test_worker = out.join("hadal-sandbox-js-test-adhoc-hr");
    assert!(test_worker.exists(), "missing {}", test_worker.display());
    let child = runner::spawn_worker(
        Engine::JavaScript,
        &test_worker,
        &["--profile".to_string(), prof_path.to_string_lossy().into_owned()],
    )
    .expect("spawn test worker");
    let pid = child.id() as c_int;
    let shape = policy_shape(Engine::JavaScript, pid, Duration::from_secs(5));
    runner::retire(child);
    let _ = std::fs::remove_file(&prof_path);

    match shape {
        Shape::Bad(why) => {
            assert!(why.contains("/etc/passwd"), "expected /etc/passwd path failure, got: {why}");
        }
        other => panic!("expected Shape::Bad for overbroad file-read profile, got {other:?}"),
    }
}

#[test]
fn spare_pool_proactively_retires_idle_spares_and_replaces_after_errors() {
    let Some(out) = require_unsandboxed_and_built() else { return };
    let sb = sandbox_from(&out);

    // 1. Proactive timer retirement while pool is unused + warm-start preserved.
    let pool = sb.pool(
        Engine::Python,
        PoolConfig { capacity: 1, max_idle_age: Duration::from_millis(350) },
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
        if let Some(&pid) = pool.spare_pids().first() {
            if pid != first_pid {
                replaced_pid = Some(pid);
                break;
            }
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
    assert_eq!(rec.t0, "write", "expected warm spare after idle rollover: {rec:?}");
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
    assert!(next_pid.is_some(), "pool should spawn a replacement worker after an error run");
    let ok_rec = pool.run(b"21 * 2", Duration::from_secs(9));
    assert_eq!(ok_rec.outcome, Outcome::Ok, "{ok_rec:?}");
    assert_eq!(ok_rec.t0, "write");
    drop(pool);

    // 3. Rapid create/drop stress test: synchronized Drop must retire every spawned worker.
    for _ in 0..6 {
        let p = sb.pool(Engine::Python, PoolConfig { capacity: 2, ..PoolConfig::default() });
        std::thread::sleep(Duration::from_millis(15));
        drop(p);
    }
}

#[test]
fn spare_pool_serves_multiple_requests_for_both_engines() {
    let Some(out) = require_unsandboxed_and_built() else { return };
    let sb = sandbox_from(&out);

    for (engine, prog) in [(Engine::JavaScript, b"21 * 2" as &[u8]), (Engine::Python, b"21 * 2")] {
        let pool = sb.pool(engine, PoolConfig { capacity: 2, ..PoolConfig::default() });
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
    let Some(out) = require_unsandboxed_and_built() else { return };
    let py = out.join("hadal-sandbox-py-adhoc-hr");

    let otool = Command::new("/usr/bin/otool").args(["-L"]).arg(&py).output().expect("otool");
    let libs = String::from_utf8_lossy(&otool.stdout);
    for fw in ["CoreFoundation", "Foundation", "IOKit", "Security", "Metal", "SystemConfiguration"] {
        assert!(!libs.contains(fw), "hadal-sandbox-py unexpectedly links {fw}:\n{libs}");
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
