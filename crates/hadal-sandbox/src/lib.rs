//! `hadal-sandbox`: macOS Seatbelt sandbox host library for executing untrusted
//! JavaScript (JavaScriptCore) and Python (Monty 1.7.0) inside self-sandboxing
//! worker processes (`hadal-sandbox-js`, `hadal-sandbox-py`).
//!
//! # Usage
//! ```no_run
//! use hadal_sandbox::{Engine, PoolConfig, RunOptions, Sandbox};
//!
//! let sb = Sandbox::discover().expect("locate worker binaries");
//! let rec = sb.run_spawn(Engine::Python, b"6 * 7", &RunOptions::default());
//! assert_eq!(rec.outcome, hadal_sandbox::Outcome::Ok);
//!
//! let pool = sb.pool(Engine::JavaScript, PoolConfig::default());
//! let rec = pool.run(b"6 * 7", RunOptions::default().deadline);
//! assert_eq!(rec.outcome, hadal_sandbox::Outcome::Ok);
//! ```

pub mod canary;
pub mod pool;
pub mod runner;
pub mod sys;

use std::path::{Path, PathBuf};
use std::time::Duration;

use serde::{Deserialize, Serialize};

pub use canary::{CanaryCaseReport, CanaryOptions, CanaryReport, CanaryStatus};
pub use pool::SparePool;
pub use sys::ExitReason;

/// Maximum UTF-8 program size accepted by workers (256 KiB).
pub const MAX_PROGRAM: usize = 256 * 1024;
/// Maximum stdout line length kept before a newline (1 MiB).
pub const MAX_LINE: usize = 1 << 20;
/// Default wall-clock deadline covering startup + worker's 6.5 s hard deadline + margin.
pub const DEFAULT_DEADLINE: Duration = Duration::from_secs(9);
/// Default spare retirement age (below JS's ~180 s idle-only call window).
pub const DEFAULT_MAX_IDLE_AGE: Duration = Duration::from_secs(90);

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
        Self { deadline: DEFAULT_DEADLINE, extra_args: Vec::new() }
    }
}

#[derive(Debug, Clone)]
pub struct PoolConfig {
    pub capacity: usize,
    pub max_idle_age: Duration,
}

impl Default for PoolConfig {
    fn default() -> Self {
        Self { capacity: 1, max_idle_age: DEFAULT_MAX_IDLE_AGE }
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
        Self { js_worker, py_worker }
    }

    /// Discovers worker binaries next to the current executable (`*-devid`,
    /// falling back to `*-adhoc-hr`).
    pub fn discover() -> std::io::Result<Self> {
        let dir = std::env::current_exe()?.parent().map(Path::to_path_buf).ok_or_else(|| {
            std::io::Error::new(std::io::ErrorKind::NotFound, "cannot determine executable directory")
        })?;
        Ok(Self::from_dir(&dir))
    }

    pub fn from_dir(dir: &Path) -> Self {
        let pick = |engine: Engine| {
            let devid = dir.join(engine.default_worker_name());
            if devid.exists() { devid } else { dir.join(engine.fallback_worker_name()) }
        };
        Self { js_worker: pick(Engine::JavaScript), py_worker: pick(Engine::Python) }
    }

    pub fn worker_path(&self, engine: Engine) -> &Path {
        match engine {
            Engine::JavaScript => &self.js_worker,
            Engine::Python => &self.py_worker,
        }
    }

    pub fn run_spawn(&self, engine: Engine, program: &[u8], opts: &RunOptions) -> RunRecord {
        runner::run_spawn(engine, self.worker_path(engine), &opts.extra_args, program, opts.deadline)
    }

    pub fn pool(&self, engine: Engine, config: PoolConfig) -> SparePool {
        SparePool::new(engine, self.worker_path(engine).to_path_buf(), Vec::new(), config)
    }

    pub fn canary(&self, engine: Engine, opts: &CanaryOptions) -> CanaryReport {
        canary::run_canary(engine, self.worker_path(engine), opts)
    }
}
