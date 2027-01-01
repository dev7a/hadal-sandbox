//! `hadal-sandbox`: macOS Seatbelt sandbox host library for executing untrusted
//! JavaScript (JavaScriptCore) and Python (Monty 1.7.0) inside self-sandboxing
//! worker processes (`hadal-sandbox-js`, `hadal-sandbox-py`).
//!
//! # Usage
//! ```no_run
//! use std::collections::BTreeMap;
//! use hadal_sandbox::{Engine, PoolConfig, RunOptions, Sandbox};
//!
//! let sb = Sandbox::discover_strict().expect("locate worker binaries");
//! sb.probe_readiness().expect("verify workers");
//! let rec = sb.run_spawn(Engine::Python, b"6 * 7", &RunOptions::default());
//! assert_eq!(rec.outcome, hadal_sandbox::Outcome::Ok);
//!
//! let pool = sb.pool(Engine::JavaScript, PoolConfig::default());
//! let mut files = BTreeMap::new();
//! files.insert("items.txt".into(), "a\nb\nc\n".into());
//! let rec = pool.run_with_files(
//!     b"FILES['items.txt'].trim().split('\\n').length",
//!     &files,
//!     RunOptions::default().deadline,
//! );
//! assert_eq!(rec.outcome, hadal_sandbox::Outcome::Ok);
//! ```

pub mod canary;
pub mod pool;
pub mod runner;
pub mod sys;

use std::collections::BTreeMap;
use std::ffi::{OsStr, c_int};
use std::fmt;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use serde::{Deserialize, Serialize};

pub use canary::{CanaryCaseReport, CanaryOptions, CanaryReport, CanaryStatus};
pub use pool::SparePool;
pub use sys::ExitReason;

/// Maximum UTF-8 program size accepted by workers (256 KiB).
pub const MAX_PROGRAM: usize = 256 * 1024;
/// Maximum total UTF-8 byte length across all `(name, body)` pairs in v2
/// `FILES` (4 MiB), decoupled from [`MAX_PROGRAM`].
pub const MAX_FILES_BYTES: usize = 4 * 1024 * 1024;
/// Maximum v2 payload byte length (`[code_len][code][file_count]...`),
/// covering [`MAX_PROGRAM`] + [`MAX_FILES_BYTES`] + 4 KiB framing overhead.
pub const MAX_FRAME_V2: usize = MAX_PROGRAM + MAX_FILES_BYTES + 4096;
/// Magic 4-byte little-endian header identifying v2 framed input (`HSB2`).
///
/// Strictly larger than both `MAX_PROGRAM` and `MAX_FRAME_V2`, so workers
/// unambiguously distinguish v2 frames (`code` + read-only `FILES`) from
/// legacy v1 frames (`[code_len][code]`).
pub const FRAME_V2_MAGIC: u32 = u32::from_le_bytes(*b"HSB2");
/// Maximum stdout line length kept before a newline (1 MiB).
pub const MAX_LINE: usize = 1 << 20;
/// Default wall-clock deadline covering startup + worker's 6.5 s hard deadline + margin.
pub const DEFAULT_DEADLINE: Duration = Duration::from_secs(9);
/// Default spare retirement age (below JS's ~180 s idle-only call window).
pub const DEFAULT_MAX_IDLE_AGE: Duration = Duration::from_secs(90);

/// Computes the total UTF-8 byte length across all `(name, body)` pairs in
/// `files` (`sum(name.len() + body.len())`).
///
/// Returns `None` if the sum overflows `usize`.
pub fn files_total_bytes(files: &BTreeMap<String, String>) -> Option<usize> {
    let mut total = 0usize;
    for (name, body) in files {
        total = total.checked_add(name.len())?.checked_add(body.len())?;
    }
    Some(total)
}

/// Computes the exact v2 payload byte length
/// (`[code_len][code][file_count]([name_len][name][body_len][body])*`),
/// excluding the 8-byte `[FRAME_V2_MAGIC][payload_len]` envelope header.
///
/// Returns `None` if any individual length or the total overflows `u32` or `usize`.
pub fn encoded_v2_len(code: &[u8], files: &BTreeMap<String, String>) -> Option<usize> {
    let _ = u32::try_from(code.len()).ok()?;
    let _ = u32::try_from(files.len()).ok()?;
    let mut total = 4usize.checked_add(code.len())?.checked_add(4)?;
    for (name, body) in files {
        let _ = u32::try_from(name.len()).ok()?;
        let _ = u32::try_from(body.len()).ok()?;
        total = total
            .checked_add(4)?
            .checked_add(name.len())?
            .checked_add(4)?
            .checked_add(body.len())?;
    }
    let _ = u32::try_from(total).ok()?;
    Some(total)
}

/// Validates that a v2 `(code, files)` input satisfies all three caps:
/// `code.len() <= MAX_PROGRAM`, `files_total_bytes(files) <= Some(MAX_FILES_BYTES)`,
/// and `encoded_v2_len(code, files) <= Some(MAX_FRAME_V2)`.
///
/// Returns the validated v2 payload length when all checks pass.
pub(crate) fn validated_v2_payload_len(
    code: &[u8],
    files: &BTreeMap<String, String>,
) -> Option<usize> {
    if code.len() > MAX_PROGRAM {
        return None;
    }
    if files_total_bytes(files)? > MAX_FILES_BYTES {
        return None;
    }
    let payload_len = encoded_v2_len(code, files)?;
    (payload_len <= MAX_FRAME_V2).then_some(payload_len)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Engine {
    JavaScript,
    Python,
}

impl Engine {
    pub fn default_worker_name(self) -> &'static str {
        match self {
            Engine::JavaScript => "hadal-sandbox-js-devid",
            Engine::Python => "hadal-sandbox-py-devid",
        }
    }

    pub fn fallback_worker_name(self) -> &'static str {
        match self {
            Engine::JavaScript => "hadal-sandbox-js-adhoc-hr",
            Engine::Python => "hadal-sandbox-py-adhoc-hr",
        }
    }

    pub fn clean_worker_name(self) -> &'static str {
        match self {
            Engine::JavaScript => "hadal-sandbox-js",
            Engine::Python => "hadal-sandbox-py",
        }
    }

    pub fn cases(self) -> &'static [canary::Case] {
        match self {
            Engine::JavaScript => canary::JS_CASES,
            Engine::Python => canary::PY_CASES,
        }
    }

    pub fn syscalls_allowed(self) -> &'static [u32] {
        match self {
            Engine::JavaScript => canary::JS_SYSCALLS_ALLOWED,
            Engine::Python => canary::PY_SYSCALLS_ALLOWED,
        }
    }

    pub fn traps_allowed(self) -> &'static [u32] {
        match self {
            Engine::JavaScript => canary::JS_TRAPS_ALLOWED,
            Engine::Python => canary::PY_TRAPS_ALLOWED,
        }
    }

    pub fn idle_cases(self) -> &'static [&'static str] {
        match self {
            Engine::JavaScript => &["gc_churn", "intl_tz_date"],
            Engine::Python => &["churn", "text_and_data"],
        }
    }
}

impl fmt::Display for Engine {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Engine::JavaScript => f.write_str("javascript"),
            Engine::Python => f.write_str("python"),
        }
    }
}

/// Structured failure returned by [`Sandbox::discover_strict`] and
/// [`Sandbox::probe_readiness`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ReadinessError {
    /// `HADAL_SANDBOX_DIR` is set but does not point to an existing directory.
    EnvDirMissing { dir: PathBuf },
    /// A required worker binary was not found in any trusted search directory.
    WorkerMissing {
        engine: Engine,
        searched: Vec<PathBuf>,
    },
    /// Worker failed post-sandbox self-check (exit 72: missing Hardened Runtime
    /// flags `CS_HARD | CS_KILL | CS_RUNTIME`).
    NotHardenedRuntime { engine: Engine, worker: PathBuf },
    /// Worker could not enter Seatbelt (exit 71: process is inside an outer
    /// Seatbelt sandbox or `sandbox_init` failed).
    OuterSandbox { engine: Engine, worker: PathBuf },
    /// Worker Seatbelt policy deviated from the audited allowlist shape.
    PolicyViolation {
        engine: Engine,
        worker: PathBuf,
        detail: String,
    },
    /// Worker failed to launch or failed the `1 + 1` readiness smoke test.
    ProbeFailed {
        engine: Engine,
        worker: PathBuf,
        detail: String,
    },
}

impl fmt::Display for ReadinessError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            ReadinessError::EnvDirMissing { dir } => {
                write!(
                    f,
                    "HADAL_SANDBOX_DIR does not point to an existing directory: {}",
                    dir.display()
                )
            }
            ReadinessError::WorkerMissing { engine, searched } => {
                let dirs: Vec<String> = searched.iter().map(|p| p.display().to_string()).collect();
                write!(
                    f,
                    "missing {engine} sandbox worker (searched: {})",
                    dirs.join(", ")
                )
            }
            ReadinessError::NotHardenedRuntime { engine, worker } => {
                write!(
                    f,
                    "{engine} sandbox worker is not signed with Hardened Runtime (exit 72): {}",
                    worker.display()
                )
            }
            ReadinessError::OuterSandbox { engine, worker } => {
                write!(
                    f,
                    "{engine} sandbox worker cannot enter Seatbelt inside an outer sandbox (exit 71): {}",
                    worker.display()
                )
            }
            ReadinessError::PolicyViolation {
                engine,
                worker,
                detail,
            } => {
                write!(
                    f,
                    "{engine} sandbox worker policy check failed ({}): {detail}",
                    worker.display()
                )
            }
            ReadinessError::ProbeFailed {
                engine,
                worker,
                detail,
            } => {
                write!(
                    f,
                    "{engine} sandbox worker readiness probe failed ({}): {detail}",
                    worker.display()
                )
            }
        }
    }
}

impl std::error::Error for ReadinessError {}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Outcome {
    Ok,
    ProgramError,
    TimeLimit,
    MemoryLimit,
    Deadline,
    EngineTrap,
    Crash,
    SandboxFailed,
    InputClosed,
    UsageError,
    LaunchFailed,
    ProgramTooLarge,
    LineOverflow,
    Other,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WorkerResult {
    pub ok: bool,
    #[serde(default)]
    pub result: Option<String>,
    #[serde(default)]
    pub error: Option<String>,
    #[serde(default)]
    pub truncated: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TimingsUs {
    pub engine: u64,
    pub sandbox: u64,
    pub read: u64,
    pub eval: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WorkerLine {
    pub result: WorkerResult,
    pub console: String,
    pub console_truncated: bool,
    pub timed_out: bool,
    pub callbacks: u64,
    pub t_us: TimingsUs,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RunRecord {
    pub outcome: Outcome,
    pub exit_code: Option<i32>,
    pub signal: Option<i32>,
    pub reason: Option<ExitReason>,
    pub reason_errno: Option<i32>,
    pub reap_errno: Option<i32>,
    pub host_sent_kill: bool,
    pub killed_by_host: bool,
    pub stdin_write_failed: bool,
    pub worker_pid: Option<i32>,
    pub spare_pid: Option<i32>,
    pub t0: String,
    pub spawn_to_write_ms: Option<f64>,
    pub line_ms: Option<f64>,
    pub reap_ms: Option<f64>,
    pub cpu_ms: Option<f64>,
    pub maxrss: Option<i64>,
    pub peak_footprint: Option<u64>,
    pub spawn_error: Option<String>,
    pub line_complete: bool,
    pub line_overflow: bool,
    pub samples: u32,
    pub runnable_samples: u32,
    pub line: Option<WorkerLine>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub raw_line: Option<String>,
    #[serde(skip)]
    pub(crate) too_large: bool,
}

impl RunRecord {
    pub fn new(t0: &str) -> Self {
        Self {
            outcome: Outcome::Other,
            exit_code: None,
            signal: None,
            reason: None,
            reason_errno: None,
            reap_errno: None,
            host_sent_kill: false,
            killed_by_host: false,
            stdin_write_failed: false,
            worker_pid: None,
            spare_pid: None,
            t0: t0.to_string(),
            spawn_to_write_ms: None,
            line_ms: None,
            reap_ms: None,
            cpu_ms: None,
            maxrss: None,
            peak_footprint: None,
            spawn_error: None,
            line_complete: false,
            line_overflow: false,
            samples: 0,
            runnable_samples: 0,
            line: None,
            raw_line: None,
            too_large: false,
        }
    }

    pub fn program_too_large(t0: &str, spare_pid: Option<i32>) -> Self {
        let mut r = Self::new(t0);
        r.outcome = Outcome::ProgramTooLarge;
        r.spare_pid = spare_pid;
        r.too_large = true;
        r
    }

    pub fn launch_failed(error: String, t0: &str) -> Self {
        let mut r = Self::new(t0);
        r.outcome = Outcome::LaunchFailed;
        r.spawn_error = Some(error);
        r
    }
}

#[derive(Debug, Clone)]
pub struct RunOptions {
    pub deadline: Duration,
    pub extra_args: Vec<String>,
}

impl Default for RunOptions {
    fn default() -> Self {
        Self {
            deadline: DEFAULT_DEADLINE,
            extra_args: Vec::new(),
        }
    }
}

#[derive(Debug, Clone)]
pub struct PoolConfig {
    pub capacity: usize,
    pub max_idle_age: Duration,
}

impl Default for PoolConfig {
    fn default() -> Self {
        Self {
            capacity: 1,
            max_idle_age: DEFAULT_MAX_IDLE_AGE,
        }
    }
}

/// High-level sandbox host handle holding resolved paths to both worker binaries.
#[derive(Debug, Clone)]
pub struct Sandbox {
    js_worker: PathBuf,
    py_worker: PathBuf,
}

impl Sandbox {
    pub fn new(js_worker: PathBuf, py_worker: PathBuf) -> Self {
        Self {
            js_worker,
            py_worker,
        }
    }

    /// Discovers worker binaries next to the current executable (`*-devid`,
    /// falling back to `*-adhoc-hr`).
    pub fn discover() -> std::io::Result<Self> {
        let dir = std::env::current_exe()?
            .parent()
            .map(Path::to_path_buf)
            .ok_or_else(|| {
                std::io::Error::new(
                    std::io::ErrorKind::NotFound,
                    "cannot determine executable directory",
                )
            })?;
        Ok(Self::from_dir(&dir))
    }

    /// Discovers worker binaries without consulting `current_dir()`.
    ///
    /// Search order:
    /// 1. `HADAL_SANDBOX_DIR` environment override (fails fast with
    ///    [`ReadinessError::EnvDirMissing`] or [`ReadinessError::WorkerMissing`],
    ///    never silently falling back).
    /// 2. Sibling of `std::env::current_exe()`: `hadal-sandbox-{js,py}-devid`,
    ///    `hadal-sandbox-{js,py}-adhoc-hr`, then clean `hadal-sandbox-{js,py}`.
    /// 3. Cargo target-sibling derived strictly from `current_exe()`: when
    ///    `current_exe()` lies under `.../target/{debug,release}/{,deps/}...`,
    ///    checks `<target>/release/hadal-sandbox-{js,py}-{devid,adhoc-hr}` before
    ///    falling back to clean siblings in `current_exe()`'s directory.
    pub fn discover_strict() -> Result<Self, ReadinessError> {
        let env_dir = std::env::var_os("HADAL_SANDBOX_DIR");
        let exe = std::env::current_exe().ok();
        Self::discover_from_parts(env_dir.as_deref(), exe.as_deref())
    }

    fn discover_from_parts(
        env_dir: Option<&OsStr>,
        exe_path: Option<&Path>,
    ) -> Result<Self, ReadinessError> {
        if let Some(raw) = env_dir {
            let dir = PathBuf::from(raw);
            if raw.is_empty() || !dir.is_dir() {
                return Err(ReadinessError::EnvDirMissing { dir });
            }
            let js = find_worker_any(&dir, Engine::JavaScript).ok_or_else(|| {
                ReadinessError::WorkerMissing {
                    engine: Engine::JavaScript,
                    searched: vec![dir.clone()],
                }
            })?;
            let py = find_worker_any(&dir, Engine::Python).ok_or_else(|| {
                ReadinessError::WorkerMissing {
                    engine: Engine::Python,
                    searched: vec![dir],
                }
            })?;
            return Ok(Self::new(js, py));
        }

        let Some(exe_dir) = exe_path.and_then(Path::parent) else {
            return Err(ReadinessError::WorkerMissing {
                engine: Engine::JavaScript,
                searched: Vec::new(),
            });
        };
        let target_release = cargo_target_release_dir(exe_dir).filter(|d| d != exe_dir);

        let mut searched = vec![exe_dir.to_path_buf()];
        if let Some(rel) = &target_release {
            searched.push(rel.clone());
        }

        let locate = |engine: Engine| -> Result<PathBuf, ReadinessError> {
            if let Some(p) = find_signed_worker(exe_dir, engine) {
                return Ok(p);
            }
            if let Some(rel) = &target_release
                && let Some(p) = find_signed_worker(rel, engine)
            {
                return Ok(p);
            }
            if let Some(p) = find_clean_worker(exe_dir, engine) {
                return Ok(p);
            }
            Err(ReadinessError::WorkerMissing {
                engine,
                searched: searched.clone(),
            })
        };

        let js = locate(Engine::JavaScript)?;
        let py = locate(Engine::Python)?;
        Ok(Self::new(js, py))
    }

    /// Runs a fast parallel readiness probe for both JavaScript and Python
    /// workers (~250 ms): verifies `canary::policy_shape(engine, pid, 2 s)` is
    /// `Shape::Ok` and evaluates `1 + 1` -> `"2"` (exercising worker
    /// `self_check` for Hardened Runtime and Seatbelt).
    pub fn probe_readiness(&self) -> Result<(), ReadinessError> {
        let (js_res, py_res) = std::thread::scope(|s| {
            let js = s.spawn(|| probe_engine(Engine::JavaScript, &self.js_worker));
            let py = s.spawn(|| probe_engine(Engine::Python, &self.py_worker));
            let js_out = js.join().unwrap_or_else(|_| {
                Err(ReadinessError::ProbeFailed {
                    engine: Engine::JavaScript,
                    worker: self.js_worker.clone(),
                    detail: "readiness probe thread panicked".to_string(),
                })
            });
            let py_out = py.join().unwrap_or_else(|_| {
                Err(ReadinessError::ProbeFailed {
                    engine: Engine::Python,
                    worker: self.py_worker.clone(),
                    detail: "readiness probe thread panicked".to_string(),
                })
            });
            (js_out, py_out)
        });
        js_res?;
        py_res?;
        Ok(())
    }

    pub fn from_dir(dir: &Path) -> Self {
        let pick = |engine: Engine| {
            let devid = dir.join(engine.default_worker_name());
            if devid.exists() {
                devid
            } else {
                dir.join(engine.fallback_worker_name())
            }
        };
        Self {
            js_worker: pick(Engine::JavaScript),
            py_worker: pick(Engine::Python),
        }
    }

    pub fn worker_path(&self, engine: Engine) -> &Path {
        match engine {
            Engine::JavaScript => &self.js_worker,
            Engine::Python => &self.py_worker,
        }
    }

    pub fn run_spawn(&self, engine: Engine, program: &[u8], opts: &RunOptions) -> RunRecord {
        runner::run_spawn(
            engine,
            self.worker_path(engine),
            &opts.extra_args,
            program,
            opts.deadline,
        )
    }

    pub fn run_spawn_with_files(
        &self,
        engine: Engine,
        program: &[u8],
        files: &BTreeMap<String, String>,
        opts: &RunOptions,
    ) -> RunRecord {
        runner::run_spawn_with_files(
            engine,
            self.worker_path(engine),
            &opts.extra_args,
            program,
            files,
            opts.deadline,
        )
    }

    pub fn pool(&self, engine: Engine, config: PoolConfig) -> SparePool {
        SparePool::new(
            engine,
            self.worker_path(engine).to_path_buf(),
            Vec::new(),
            config,
        )
    }

    pub fn canary(&self, engine: Engine, opts: &CanaryOptions) -> CanaryReport {
        canary::run_canary(engine, self.worker_path(engine), opts)
    }
}

fn find_signed_worker(dir: &Path, engine: Engine) -> Option<PathBuf> {
    let devid = dir.join(engine.default_worker_name());
    if devid.is_file() {
        return Some(devid);
    }
    let adhoc = dir.join(engine.fallback_worker_name());
    if adhoc.is_file() {
        return Some(adhoc);
    }
    None
}

fn find_clean_worker(dir: &Path, engine: Engine) -> Option<PathBuf> {
    let clean = dir.join(engine.clean_worker_name());
    clean.is_file().then_some(clean)
}

fn find_worker_any(dir: &Path, engine: Engine) -> Option<PathBuf> {
    find_signed_worker(dir, engine).or_else(|| find_clean_worker(dir, engine))
}

fn is_cargo_target_root(dir: &Path) -> bool {
    dir.file_name() == Some(OsStr::new("target")) || dir.join("CACHEDIR.TAG").is_file()
}

fn cargo_target_release_dir(exe_dir: &Path) -> Option<PathBuf> {
    let profile_dir = match exe_dir.file_name().and_then(OsStr::to_str) {
        Some("deps" | "examples") => exe_dir.parent()?,
        _ => exe_dir,
    };
    if !matches!(
        profile_dir.file_name().and_then(OsStr::to_str),
        Some("debug" | "release")
    ) {
        return None;
    }
    let parent = profile_dir.parent()?;
    if is_cargo_target_root(parent) {
        return Some(parent.join("release"));
    }
    // Support target/<triple>/{debug,release}/{,deps/} layouts as well.
    let grand = parent.parent()?;
    if is_cargo_target_root(grand) {
        return Some(grand.join("release"));
    }
    None
}

fn probe_engine(engine: Engine, worker: &Path) -> Result<(), ReadinessError> {
    if !worker.is_file() {
        let searched = worker
            .parent()
            .map(|p| vec![p.to_path_buf()])
            .unwrap_or_default();
        return Err(ReadinessError::WorkerMissing { engine, searched });
    }
    if sys::sandbox_check_null(std::process::id() as c_int) == 1 {
        return Err(ReadinessError::OuterSandbox {
            engine,
            worker: worker.to_path_buf(),
        });
    }

    let child =
        runner::spawn_worker(engine, worker, &[]).map_err(|e| ReadinessError::ProbeFailed {
            engine,
            worker: worker.to_path_buf(),
            detail: format!("failed to launch worker: {e}"),
        })?;
    let pid = child.id() as c_int;
    let shape = canary::policy_shape(engine, pid, Duration::from_secs(2));
    match shape {
        canary::Shape::Ok => {
            let mut slot = Some((child, Instant::now()));
            let rec = runner::run_spare(engine, &mut slot, b"1 + 1", Duration::from_secs(5));
            if rec.exit_code == Some(71) {
                return Err(ReadinessError::OuterSandbox {
                    engine,
                    worker: worker.to_path_buf(),
                });
            }
            if rec.exit_code == Some(72) {
                return Err(ReadinessError::NotHardenedRuntime {
                    engine,
                    worker: worker.to_path_buf(),
                });
            }
            if rec.outcome == Outcome::Ok
                && rec.line.as_ref().and_then(|l| l.result.result.as_deref()) == Some("2")
            {
                return Ok(());
            }
            let detail = format!(
                "smoke eval `1 + 1` failed (outcome={:?}, exit={:?}, signal={:?}, result={:?})",
                rec.outcome,
                rec.exit_code,
                rec.signal,
                rec.line.as_ref().map(|l| &l.result),
            );
            Err(ReadinessError::ProbeFailed {
                engine,
                worker: worker.to_path_buf(),
                detail,
            })
        }
        canary::Shape::Bad(detail) => handle_failed_policy_shape(engine, worker, child, detail),
        canary::Shape::NotSandboxed { waited, .. } => {
            let detail = format!(
                "worker did not enter Seatbelt within {:.1} s",
                waited.as_secs_f64()
            );
            handle_failed_policy_shape(engine, worker, child, detail)
        }
    }
}

fn handle_failed_policy_shape(
    engine: Engine,
    worker: &Path,
    child: std::process::Child,
    detail: String,
) -> Result<(), ReadinessError> {
    let pid = child.id() as c_int;
    match sys::probe_exit(pid) {
        sys::ExitState::Zombie => {
            let exit_code = sys::reap(pid).ok().and_then(|(st, _)| {
                let sig = st & 0x7f;
                (sig == 0).then_some((st >> 8) & 0xff)
            });
            drop(child);
            match exit_code {
                Some(71) => Err(ReadinessError::OuterSandbox {
                    engine,
                    worker: worker.to_path_buf(),
                }),
                Some(72) => Err(ReadinessError::NotHardenedRuntime {
                    engine,
                    worker: worker.to_path_buf(),
                }),
                Some(code) => Err(ReadinessError::ProbeFailed {
                    engine,
                    worker: worker.to_path_buf(),
                    detail: format!("worker exited with status {code} during startup ({detail})"),
                }),
                None => Err(ReadinessError::ProbeFailed {
                    engine,
                    worker: worker.to_path_buf(),
                    detail: format!("worker terminated during startup ({detail})"),
                }),
            }
        }
        sys::ExitState::Running => match runner::retire_status(child) {
            Some(71) => Err(ReadinessError::OuterSandbox {
                engine,
                worker: worker.to_path_buf(),
            }),
            Some(72) => Err(ReadinessError::NotHardenedRuntime {
                engine,
                worker: worker.to_path_buf(),
            }),
            _ => Err(ReadinessError::PolicyViolation {
                engine,
                worker: worker.to_path_buf(),
                detail,
            }),
        },
        sys::ExitState::Gone(e) => {
            drop(child);
            Err(ReadinessError::ProbeFailed {
                engine,
                worker: worker.to_path_buf(),
                detail: format!("worker exited unexpectedly (errno {e}): {detail}"),
            })
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicU64, Ordering};

    fn fresh_temp_dir(label: &str) -> PathBuf {
        static SEQ: AtomicU64 = AtomicU64::new(0);
        let id = SEQ.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!(
            "hadal_sandbox_discover_{}_{}_{}",
            std::process::id(),
            id,
            label
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    fn touch(path: &Path) {
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent).unwrap();
        }
        std::fs::write(path, b"stub").unwrap();
    }

    #[test]
    fn discover_env_dir_missing_and_empty_fail_fast() {
        let root = fresh_temp_dir("env_missing");
        let exe = root.join("bin/host");
        touch(&exe);
        touch(&root.join("bin/hadal-sandbox-js-adhoc-hr"));
        touch(&root.join("bin/hadal-sandbox-py-adhoc-hr"));

        let missing = root.join("no-such-dir");
        assert_eq!(
            Sandbox::discover_from_parts(Some(missing.as_os_str()), Some(&exe)).unwrap_err(),
            ReadinessError::EnvDirMissing { dir: missing }
        );
        assert_eq!(
            Sandbox::discover_from_parts(Some(OsStr::new("")), Some(&exe)).unwrap_err(),
            ReadinessError::EnvDirMissing {
                dir: PathBuf::new()
            }
        );
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn discover_env_dir_does_not_fall_back_when_worker_missing() {
        let root = fresh_temp_dir("env_partial");
        let env_dir = root.join("override");
        let exe = root.join("bin/host");
        touch(&exe);
        touch(&env_dir.join("hadal-sandbox-js-adhoc-hr"));
        // Even though sibling dir has both workers, env override must NOT fall back.
        touch(&root.join("bin/hadal-sandbox-js-devid"));
        touch(&root.join("bin/hadal-sandbox-py-devid"));

        let err = Sandbox::discover_from_parts(Some(env_dir.as_os_str()), Some(&exe)).unwrap_err();
        assert_eq!(
            err,
            ReadinessError::WorkerMissing {
                engine: Engine::Python,
                searched: vec![env_dir.clone()]
            }
        );

        touch(&env_dir.join("hadal-sandbox-py"));
        let sb = Sandbox::discover_from_parts(Some(env_dir.as_os_str()), Some(&exe)).unwrap();
        assert_eq!(
            sb.worker_path(Engine::JavaScript),
            env_dir.join("hadal-sandbox-js-adhoc-hr")
        );
        assert_eq!(
            sb.worker_path(Engine::Python),
            env_dir.join("hadal-sandbox-py")
        );
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn discover_sibling_prefers_devid_then_adhoc_then_clean() {
        let root = fresh_temp_dir("sibling");
        let bin = root.join("Contents/MacOS");
        let exe = bin.join("host");
        touch(&exe);
        touch(&bin.join("hadal-sandbox-js"));
        touch(&bin.join("hadal-sandbox-py"));

        let sb = Sandbox::discover_from_parts(None, Some(&exe)).unwrap();
        assert_eq!(
            sb.worker_path(Engine::JavaScript),
            bin.join("hadal-sandbox-js")
        );
        assert_eq!(sb.worker_path(Engine::Python), bin.join("hadal-sandbox-py"));

        touch(&bin.join("hadal-sandbox-js-adhoc-hr"));
        touch(&bin.join("hadal-sandbox-py-adhoc-hr"));
        let sb = Sandbox::discover_from_parts(None, Some(&exe)).unwrap();
        assert_eq!(
            sb.worker_path(Engine::JavaScript),
            bin.join("hadal-sandbox-js-adhoc-hr")
        );
        assert_eq!(
            sb.worker_path(Engine::Python),
            bin.join("hadal-sandbox-py-adhoc-hr")
        );

        touch(&bin.join("hadal-sandbox-js-devid"));
        let sb = Sandbox::discover_from_parts(None, Some(&exe)).unwrap();
        assert_eq!(
            sb.worker_path(Engine::JavaScript),
            bin.join("hadal-sandbox-js-devid")
        );
        assert_eq!(
            sb.worker_path(Engine::Python),
            bin.join("hadal-sandbox-py-adhoc-hr")
        );
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn discover_cargo_target_sibling_finds_signed_release_from_debug_and_deps() {
        let root = fresh_temp_dir("cargo_target");
        let rel = root.join("target/release");
        let debug_exe = root.join("target/debug/host");
        let deps_exe = root.join("target/debug/deps/integration-abc");
        touch(&debug_exe);
        touch(&deps_exe);

        // Clean unsigned binaries in target/release must NOT be picked by Tier 3.
        touch(&rel.join("hadal-sandbox-js"));
        touch(&rel.join("hadal-sandbox-py"));
        let err = Sandbox::discover_from_parts(None, Some(&deps_exe)).unwrap_err();
        assert!(matches!(
            err,
            ReadinessError::WorkerMissing {
                engine: Engine::JavaScript,
                ..
            }
        ));

        // Signed release workers in target/release ARE picked from both target/debug and target/debug/deps,
        // even if unsigned clean debug binaries sit next to debug_exe.
        touch(&root.join("target/debug/hadal-sandbox-js"));
        touch(&root.join("target/debug/hadal-sandbox-py"));
        touch(&rel.join("hadal-sandbox-js-adhoc-hr"));
        touch(&rel.join("hadal-sandbox-py-devid"));

        for exe in [&debug_exe, &deps_exe] {
            let sb = Sandbox::discover_from_parts(None, Some(exe)).unwrap();
            assert_eq!(
                sb.worker_path(Engine::JavaScript),
                rel.join("hadal-sandbox-js-adhoc-hr")
            );
            assert_eq!(
                sb.worker_path(Engine::Python),
                rel.join("hadal-sandbox-py-devid")
            );
        }
        let _ = std::fs::remove_dir_all(&root);
    }
}
