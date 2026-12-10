//! Worker spawning, framed stdin/stdout I/O, deadline enforcement, exit-reason
//! reading, and outcome classification.

use std::ffi::c_int;
use std::io::{Read, Write};
use std::os::fd::AsRawFd;
use std::path::Path;
use std::process::{Child, ChildStdin, Command, Stdio};
use std::time::{Duration, Instant};

use crate::sys::{
    self, EINTR, ETIMEDOUT, ExitState, PollFd, SIGKILL, SIGXCPU,
};
use crate::{Engine, MAX_LINE, MAX_PROGRAM, Outcome, RunRecord, WorkerLine};

const TASKPOLICY: &str = "/usr/sbin/taskpolicy";
const KILL_GRACE: Duration = Duration::from_secs(10);
const POST_LINE_EXIT_GRACE: Duration = Duration::from_secs(2);
const SAMPLE_EVERY: Duration = Duration::from_millis(100);
const MEMORY_LIMIT_MB: &str = "256";

/// Spawns a worker binary under `taskpolicy -m 256 -c utility` with a cleared
/// environment and `/` working directory.
pub fn spawn_worker(engine: Engine, worker: &Path, extra: &[String]) -> std::io::Result<Child> {
    let mut c = Command::new(TASKPOLICY);
    c.args(["-m", MEMORY_LIMIT_MB, "-c", "utility"]).arg(worker);
    if engine == Engine::JavaScript {
        c.args(["-AppleLanguages", "(en-US)"]);
    }
    c.args(extra).env_clear().env("TZ", "UTC");
    match engine {
        Engine::JavaScript => {
            c.env("__CF_USER_TEXT_ENCODING", sys::cf_text_encoding());
        }
        Engine::Python => {
            // Disables libmalloc's large-allocation cache so freed large blocks
            // do not stay counted in phys_footprint against the 256 MiB cap.
            c.env("MallocLargeCache", "0");
        }
    }
    c.current_dir("/")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
}

enum Writer {
    Done(ChildStdin, bool),
    Thread(std::thread::JoinHandle<(ChildStdin, bool)>),
}

fn write_program(mut stdin: ChildStdin, program: &[u8]) -> Writer {
    let mut frame = (program.len() as u32).to_le_bytes().to_vec();
    frame.extend_from_slice(program);
    if frame.len() <= 8192 {
        let ok = stdin.write_all(&frame).is_ok();
        Writer::Done(stdin, ok)
    } else {
        Writer::Thread(std::thread::spawn(move || {
            let ok = stdin.write_all(&frame).is_ok();
            (stdin, ok)
        }))
    }
}

fn host_kill(pid: c_int, rec: &mut RunRecord) {
    if sys::probe_exit(pid) == ExitState::Running {
        unsafe { sys::kill(pid, SIGKILL) };
        rec.host_sent_kill = true;
    }
}

fn ms(d: Duration) -> f64 {
    d.as_secs_f64() * 1e3
}

/// Pure outcome classification from a completed `RunRecord`'s fields.
pub fn classify_outcome(rec: &RunRecord, engine: Engine) -> Outcome {
    if rec.too_large {
        return Outcome::ProgramTooLarge;
    }
    if rec.spawn_error.is_some() {
        return Outcome::LaunchFailed;
    }
    if rec.line_overflow {
        return Outcome::LineOverflow;
    }
    if let Some(line) = &rec.line {
        if rec.exit_code == Some(0) {
            return if line.timed_out {
                Outcome::TimeLimit
            } else if line.result.ok {
                Outcome::Ok
            } else {
                Outcome::ProgramError
            };
        }
    }
    if rec.killed_by_host {
        return Outcome::Deadline;
    }
    if let Some(r) = rec.reason {
        if r.ns == 1 && r.code == 7 {
            return Outcome::MemoryLimit;
        }
        if r.ns == 19 {
            return Outcome::EngineTrap;
        }
    }
    if let Some(sig) = rec.signal {
        if sig == SIGXCPU {
            return Outcome::TimeLimit;
        }
        if rec.reason.map(|r| r.ns) == Some(2) && matches!(sig, 5 | 6 | 11) {
            return Outcome::Crash;
        }
        return Outcome::Other;
    }
    match rec.exit_code {
        Some(75) => Outcome::TimeLimit,
        Some(71 | 72 | 73) => Outcome::SandboxFailed,
        Some(74) => Outcome::InputClosed,
        Some(64) => Outcome::UsageError,
        Some(65) if engine == Engine::Python => Outcome::MemoryLimit,
        Some(66) => Outcome::LaunchFailed,
        _ => Outcome::Other,
    }
}

/// Drives an already-spawned worker through writing the framed program, reading
/// one bounded JSON line, enforcing the wall-clock deadline, reading the kernel
/// exit reason before reaping, and classifying the outcome.
pub fn drive(
    engine: Engine,
    mut child: Child,
    program: &[u8],
    t0: Instant,
    deadline: Instant,
    mut rec: RunRecord,
) -> RunRecord {
    let pid = child.id() as c_int;
    rec.worker_pid = Some(pid);
    let (mut stdin, mut writer) = match write_program(child.stdin.take().expect("stdin"), program) {
        Writer::Done(s, ok) => {
            rec.stdin_write_failed = !ok;
            (Some(s), None)
        }
        Writer::Thread(h) => (None, Some(h)),
    };
    let mut stdout = child.stdout.take().expect("stdout");
    let fd = stdout.as_raw_fd();
    let mut out: Vec<u8> = Vec::new();
    let mut buf = vec![0u8; 1 << 16];
    let mut eof = false;
    let mut next_sample = t0 + SAMPLE_EVERY;
    loop {
        let now = Instant::now();
        if now >= deadline {
            break;
        }
        if now >= next_sample {
            if let Some(r) = sys::runnable(pid) {
                rec.samples += 1;
                rec.runnable_samples += r as u32;
            }
            next_sample = now + SAMPLE_EVERY;
        }
        let wait = ((deadline.min(next_sample) - now).as_micros() / 1000 + 1).min(i32::MAX as u128) as c_int;
        let mut p = PollFd { fd, events: 0x1, revents: 0 };
        let n = unsafe { sys::poll(&mut p, 1, wait) };
        if n == 0 || (n < 0 && sys::errno() == EINTR) {
            continue;
        }
        if n < 0 {
            eof = true;
            break;
        }
        match stdout.read(&mut buf) {
            Ok(0) => {
                eof = true;
                break;
            }
            Ok(k) => {
                let start = out.len();
                out.extend_from_slice(&buf[..k]);
                if let Some(i) = out[start..].iter().position(|&b| b == b'\n') {
                    let nl = start + i;
                    if nl > MAX_LINE {
                        rec.line_overflow = true;
                        out.clear();
                        break;
                    }
                    rec.line_ms = Some(ms(t0.elapsed()));
                    out.truncate(nl);
                    rec.line_complete = true;
                    // Stop reading stdout immediately after the first line so a
                    // compromised worker cannot force unbounded draining.
                    break;
                } else if out.len() > MAX_LINE {
                    rec.line_overflow = true;
                    out.clear();
                    break;
                }
            }
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(_) => {
                eof = true;
                break;
            }
        }
    }
    // Drop stdout immediately once reading ends (sends EPIPE if a worker tries
    // to flood extra lines after the first newline).
    drop(stdout);

    if !rec.line_complete && !eof {
        host_kill(pid, &mut rec);
    }
    let exit_wait_until = if rec.line_complete {
        deadline.min(Instant::now() + POST_LINE_EXIT_GRACE)
    } else {
        deadline
    };
    let mut state = sys::wait_exit(pid, exit_wait_until);
    if state == ExitState::Running {
        host_kill(pid, &mut rec);
        state = sys::wait_exit(pid, Instant::now() + KILL_GRACE);
    }
    // Keep stdin open until the worker exits so its watcher cannot exit 74
    // ahead of a host SIGKILL.
    drop(stdin.take());
    if state != ExitState::Running {
        if let Some(h) = writer.take() {
            if let Ok((s, ok)) = h.join() {
                rec.stdin_write_failed = !ok;
                drop(s);
            }
        }
    }

    if rec.line_complete {
        let s = String::from_utf8_lossy(&out).into_owned();
        match serde_json::from_str::<WorkerLine>(&s) {
            Ok(parsed) => rec.line = Some(parsed),
            Err(_) => rec.raw_line = Some(s),
        }
    } else if !out.is_empty() {
        rec.raw_line = Some(String::from_utf8_lossy(&out).into_owned());
    }

    match state {
        ExitState::Zombie => {
            match sys::read_exit_reason(pid) {
                Ok(er) => rec.reason = Some(er),
                Err(e) => rec.reason_errno = Some(e),
            }
            rec.peak_footprint = sys::peak_footprint(pid);
            match sys::reap(pid) {
                Ok((st, ru)) => {
                    rec.reap_ms = Some(ms(t0.elapsed()));
                    let sig = st & 0x7f;
                    if sig == 0 {
                        rec.exit_code = Some((st >> 8) & 0xff);
                    } else if sig != 0x7f {
                        rec.signal = Some(sig);
                    }
                    rec.cpu_ms = Some(
                        (ru.utime.sec as f64
                            + ru.utime.usec as f64 / 1e6
                            + ru.stime.sec as f64
                            + ru.stime.usec as f64 / 1e6)
                            * 1e3,
                    );
                    rec.maxrss = Some(ru.maxrss);
                }
                Err(e) => rec.reap_errno = Some(e),
            }
        }
        ExitState::Gone(e) => rec.reap_errno = Some(e),
        ExitState::Running => rec.reap_errno = Some(ETIMEDOUT),
    }

    rec.killed_by_host = rec.host_sent_kill
        && rec.signal == Some(SIGKILL)
        && rec.reason.map_or(true, |r| r.ns == 2 && r.code == 9);
    rec.outcome = classify_outcome(&rec, engine);
    if matches!(rec.outcome, Outcome::ProgramTooLarge | Outcome::LaunchFailed) {
        rec.worker_pid = None;
    }
    if rec.outcome == Outcome::LaunchFailed {
        rec.spare_pid = None;
    }
    drop(child);
    rec
}

/// Runs a program in a freshly spawned worker.
pub fn run_spawn(engine: Engine, worker: &Path, extra: &[String], program: &[u8], deadline: Duration) -> RunRecord {
    if program.len() > MAX_PROGRAM {
        return RunRecord::program_too_large("spawn", None);
    }
    let t0 = Instant::now();
    match spawn_worker(engine, worker, extra) {
        Ok(child) => drive(engine, child, program, t0, t0 + deadline, RunRecord::new("spawn")),
        Err(e) => RunRecord::launch_failed(e.to_string(), "spawn"),
    }
}

/// Runs a program on a pre-spawned spare worker. If the program exceeds
/// `MAX_PROGRAM`, the spare is left untouched.
pub fn run_spare(
    engine: Engine,
    spare: &mut Option<(Child, Instant)>,
    program: &[u8],
    deadline: Duration,
) -> RunRecord {
    let spare_pid = spare.as_ref().map(|(c, _)| c.id() as i32);
    if program.len() > MAX_PROGRAM {
        return RunRecord::program_too_large("write", spare_pid);
    }
    let Some((child, spawned_at)) = spare.take() else {
        return RunRecord::launch_failed("no spare available".into(), "write");
    };
    let t0 = Instant::now();
    let mut rec = RunRecord::new("write");
    rec.spawn_to_write_ms = Some(ms(t0.saturating_duration_since(spawned_at)));
    rec.spare_pid = spare_pid;
    drive(engine, child, program, t0, t0 + deadline, rec)
}

/// Retires an unused spare cleanly: closes stdin (exit 74), kills if still alive
/// after 2 s, and reaps.
pub fn retire(mut child: Child) {
    drop(child.stdin.take());
    let pid = child.id() as c_int;
    let mut state = sys::wait_exit(pid, Instant::now() + Duration::from_secs(2));
    if state == ExitState::Running {
        unsafe { sys::kill(pid, SIGKILL) };
        state = sys::wait_exit(pid, Instant::now() + KILL_GRACE);
    }
    if state == ExitState::Zombie {
        let _ = sys::reap(pid);
    }
}
