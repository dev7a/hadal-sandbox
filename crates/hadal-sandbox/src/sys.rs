//! macOS FFI wrappers for process lifecycle, exit reasons, rusage, kqueue,
//! host CPU statistics, and outside `sandbox_check` policy inspection.
//!
//! Public SDK struct layouts and constants are verified by `tools/layout/layout.c`.
//! Private kernel constants (`PROC_PIDEXITREASONBASICINFO`, `FILTER_*`) are
//! exercised by `canary`.

use std::ffi::{CString, c_char, c_int, c_void};
use std::ptr::{null, null_mut};
use std::sync::OnceLock;
use std::time::{Duration, Instant};

use serde::{Deserialize, Serialize};

pub const P_PID: c_int = 1;
pub const WNOHANG: c_int = 0x1;
pub const WEXITED: c_int = 0x4;
pub const WNOWAIT: c_int = 0x20;
pub const CLD_EXITED: u32 = 1;
pub const CLD_DUMPED: u32 = 3;
pub const PROC_PIDTASKINFO: c_int = 4;
/// Private kernel flavor (`sys/proc_info.h` defines `struct proc_exitreasonbasicinfo`).
pub const PROC_PIDEXITREASONBASICINFO: c_int = 25;
pub const HOST_CPU_LOAD_INFO: c_int = 3;
pub const RUSAGE_INFO_V4: c_int = 4;
pub const SIGKILL: c_int = 9;
pub const SIGXCPU: c_int = 24;
pub const EINTR: i32 = 4;
pub const ETIMEDOUT: i32 = 60;
pub const F_SETNOSIGPIPE: c_int = 73;
pub const EVFILT_PROC: i16 = -5;
pub const EV_ADD: u16 = 0x1;
pub const EV_ERROR: u16 = 0x4000;
pub const NOTE_EXIT: u32 = 0x8000_0000;

/// Private libsandbox filter types for `sandbox_check` queries (macOS 27.2).
pub const FILTER_PATH: c_int = 1;
pub const FILTER_SYSCALL_NUMBER: c_int = 14;
pub const FILTER_MACHTRAP_NUMBER: c_int = 16;

#[repr(C)]
pub struct PollFd {
    pub fd: c_int,
    pub events: i16,
    pub revents: i16,
}

#[repr(C)]
#[derive(Default)]
pub struct Timeval {
    pub sec: i64,
    pub usec: i32,
}

#[repr(C)]
#[derive(Default)]
pub struct RUsage {
    pub utime: Timeval,
    pub stime: Timeval,
    pub maxrss: i64,
    pub rest: [i64; 13],
}

#[repr(C)]
pub struct Timespec {
    pub sec: i64,
    pub nsec: i64,
}

#[repr(C)]
pub struct KEvent {
    pub ident: usize,
    pub filter: i16,
    pub flags: u16,
    pub fflags: u32,
    pub data: isize,
    pub udata: *mut c_void,
}

#[repr(C, packed)]
#[derive(Default, Clone, Copy)]
struct RawExitReason {
    ns: u32,
    code: u64,
    flags: u64,
    buf_size: u32,
}

/// Kernel exit reason reported by `PROC_PIDEXITREASONBASICINFO`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExitReason {
    pub ns: u32,
    pub code: u64,
    pub flags: u64,
}

#[repr(C)]
#[derive(Default)]
struct TaskInfo {
    sizes_and_times: [u64; 6],
    counters: [i32; 9],
    threadnum: i32,
    numrunning: i32,
    priority: i32,
}

unsafe extern "C" {
    fn getuid() -> u32;
    pub fn kill(pid: c_int, sig: c_int) -> c_int;
    pub fn poll(fds: *mut PollFd, n: u32, timeout_ms: c_int) -> c_int;
    fn waitid(idtype: c_int, id: u32, info: *mut c_void, opts: c_int) -> c_int;
    fn wait4(pid: c_int, status: *mut c_int, opts: c_int, ru: *mut RUsage) -> c_int;
    fn proc_pidinfo(pid: c_int, flavor: c_int, arg: u64, buf: *mut c_void, size: c_int) -> c_int;
    fn kqueue() -> c_int;
    fn kevent(
        kq: c_int,
        changes: *const KEvent,
        nchanges: c_int,
        events: *mut KEvent,
        nevents: c_int,
        timeout: *const Timespec,
    ) -> c_int;
    fn close(fd: c_int) -> c_int;
    fn fcntl(fd: c_int, cmd: c_int, ...) -> c_int;
    fn sandbox_check(pid: c_int, op: *const c_char, ty: c_int, ...) -> c_int;
    static SANDBOX_CHECK_NO_REPORT: c_int;
    fn mach_host_self() -> u32;
    fn host_statistics(host: u32, flavor: c_int, info: *mut u32, count: *mut u32) -> c_int;
    fn getloadavg(avg: *mut f64, n: c_int) -> c_int;
    fn proc_pid_rusage(pid: c_int, flavor: c_int, buffer: *mut c_void) -> c_int;
}

pub fn errno() -> i32 {
    std::io::Error::last_os_error().raw_os_error().unwrap_or(-1)
}

/// Disables `SIGPIPE` delivery on `fd` (`fcntl(fd, F_SETNOSIGPIPE, 1)`), so
/// writing to a closed pipe always returns `EPIPE` even if `SIGPIPE` is not
/// ignored process-wide.
pub fn set_nosigpipe(fd: c_int) {
    let _ = unsafe { fcntl(fd, F_SETNOSIGPIPE, 1 as c_int) };
}

/// CoreFoundation text-encoding preset (`0x<UID>:0x0:0x0`) that prevents
/// CoreFoundation's load-time initializer from calling `getpwuid` and opening a
/// live `opendirectoryd` Mach port before `sandbox_init`.
pub fn cf_text_encoding() -> String {
    format!("0x{:X}:0x0:0x0", unsafe { getuid() })
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ExitState {
    /// Alive (running, stopped, or continued).
    Running,
    /// Exited and unreaped (`WNOWAIT` holds the zombie so its PID cannot be reused).
    Zombie,
    /// `waitid` failed with errno (e.g. already reaped externally).
    Gone(i32),
}

/// Checks whether child `pid` has exited without reaping it.
/// macOS reports `CLD_STOPPED` even without `WSTOPPED`, so only `CLD_EXITED..=CLD_DUMPED`
/// count as exited.
pub fn probe_exit(pid: c_int) -> ExitState {
    loop {
        let mut si = [0u32; 32]; // siginfo_t is 104 bytes; si_code at 8, si_pid at 12
        let r = unsafe {
            waitid(
                P_PID,
                pid as u32,
                si.as_mut_ptr() as *mut c_void,
                WEXITED | WNOWAIT | WNOHANG,
            )
        };
        if r == 0 {
            let exited = si[3] as i32 == pid && (CLD_EXITED..=CLD_DUMPED).contains(&si[2]);
            return if exited {
                ExitState::Zombie
            } else {
                ExitState::Running
            };
        }
        let e = errno();
        if e != EINTR {
            return ExitState::Gone(e);
        }
    }
}

/// Waits until `pid` enters `ExitState::Zombie` (or `Gone`), or `until` elapses.
pub fn wait_exit(pid: c_int, until: Instant) -> ExitState {
    let kq = unsafe { kqueue() };
    let change = KEvent {
        ident: pid as usize,
        filter: EVFILT_PROC,
        flags: EV_ADD,
        fflags: NOTE_EXIT,
        data: 0,
        udata: null_mut(),
    };
    let (mut registered, mut exit_seen) = (false, false);
    let state = loop {
        let s = probe_exit(pid);
        if s != ExitState::Running {
            break s;
        }
        let now = Instant::now();
        if now >= until {
            break ExitState::Running;
        }
        let wait = (until - now).min(Duration::from_millis(50));
        if kq < 0 || exit_seen {
            std::thread::sleep(wait.min(Duration::from_micros(50)));
            continue;
        }
        let ts = Timespec {
            sec: wait.as_secs() as i64,
            nsec: wait.subsec_nanos() as i64,
        };
        let mut ev = KEvent {
            ident: 0,
            filter: 0,
            flags: 0,
            fflags: 0,
            data: 0,
            udata: null_mut(),
        };
        let (chg, nchg) = if registered {
            (null(), 0)
        } else {
            (&change as *const KEvent, 1)
        };
        let n = unsafe { kevent(kq, chg, nchg, &mut ev, 1, &ts) };
        if n < 0 || (n == 1 && ev.flags & EV_ERROR != 0) {
            std::thread::sleep(Duration::from_micros(50));
            continue;
        }
        registered = true;
        if n == 1 && ev.fflags & NOTE_EXIT != 0 {
            exit_seen = true;
        }
    };
    if kq >= 0 {
        unsafe { close(kq) };
    }
    state
}

/// Non-blocking `wait4` with brief retry for a child known to be a zombie.
pub fn reap(pid: c_int) -> Result<(c_int, RUsage), i32> {
    let until = Instant::now() + Duration::from_secs(1);
    let mut st: c_int = 0;
    let mut ru = RUsage::default();
    loop {
        let r = unsafe { wait4(pid, &mut st, WNOHANG, &mut ru) };
        if r == pid {
            return Ok((st, ru));
        }
        if r < 0 {
            let e = errno();
            if e != EINTR {
                return Err(e);
            }
        }
        if Instant::now() >= until {
            return Err(-1);
        }
        std::thread::sleep(Duration::from_millis(1));
    }
}

/// Reads the kernel exit reason for an exited, unreaped child.
pub fn read_exit_reason(pid: c_int) -> Result<ExitReason, i32> {
    let mut raw = RawExitReason::default();
    let n = unsafe {
        proc_pidinfo(
            pid,
            PROC_PIDEXITREASONBASICINFO,
            0,
            &mut raw as *mut RawExitReason as *mut c_void,
            std::mem::size_of::<RawExitReason>() as c_int,
        )
    };
    if n == std::mem::size_of::<RawExitReason>() as c_int {
        Ok(ExitReason {
            ns: raw.ns,
            code: raw.code,
            flags: raw.flags,
        })
    } else {
        Err(errno())
    }
}

/// Reads `ri_lifetime_max_phys_footprint` (bytes) of an exited, unreaped child.
pub fn peak_footprint(pid: c_int) -> Option<u64> {
    // struct rusage_info_v4 is 296 bytes; ri_lifetime_max_phys_footprint is at offset 240 (u64 index 30).
    let mut ri = [0u64; 37];
    let r = unsafe { proc_pid_rusage(pid, RUSAGE_INFO_V4, ri.as_mut_ptr() as *mut c_void) };
    (r == 0).then_some(ri[30])
}

/// Samples whether at least one thread of unreaped child `pid` is runnable.
pub fn runnable(pid: c_int) -> Option<bool> {
    let mut ti = TaskInfo::default();
    let n = unsafe {
        proc_pidinfo(
            pid,
            PROC_PIDTASKINFO,
            0,
            &mut ti as *mut TaskInfo as *mut c_void,
            std::mem::size_of::<TaskInfo>() as c_int,
        )
    };
    (n == std::mem::size_of::<TaskInfo>() as c_int).then_some(ti.numrunning > 0)
}

pub fn host_ticks() -> Option<[u32; 4]> {
    let mut t = [0u32; 4];
    let mut n = 4u32;
    static HOST: OnceLock<u32> = OnceLock::new();
    let host = *HOST.get_or_init(|| unsafe { mach_host_self() });
    let r = unsafe { host_statistics(host, HOST_CPU_LOAD_INFO, t.as_mut_ptr(), &mut n) };
    (r == 0 && n == 4).then_some(t)
}

pub fn idle_pct(a: Option<[u32; 4]>, b: Option<[u32; 4]>) -> Option<f64> {
    let (a, b) = (a?, b?);
    let d: [f64; 4] = std::array::from_fn(|i| b[i].wrapping_sub(a[i]) as f64);
    let all: f64 = d.iter().sum();
    (all > 0.0).then(|| 100.0 * d[2] / all)
}

pub fn load1() -> f64 {
    let mut l = [0f64; 3];
    if unsafe { getloadavg(l.as_mut_ptr(), 3) } < 1 {
        return f64::NAN;
    }
    l[0]
}

pub fn sandbox_check_null(pid: c_int) -> c_int {
    unsafe { sandbox_check(pid, null(), 0) }
}

pub fn sandbox_check_op(pid: c_int, op: &str) -> c_int {
    let Ok(c) = CString::new(op) else { return -1 };
    unsafe { sandbox_check(pid, c.as_ptr(), SANDBOX_CHECK_NO_REPORT) }
}

/// Checks a path-scoped Seatbelt operation (`SANDBOX_FILTER_PATH`, without
/// `SANDBOX_CHECK_CANONICAL` so symlinks like `/etc` and `/var` resolve the
/// same way kernel file checks do). Returns `0` if allowed, `1` if denied,
/// `-1` on error.
pub fn sandbox_check_path(pid: c_int, op: &str, path: &str) -> c_int {
    let (Ok(c_op), Ok(c_path)) = (CString::new(op), CString::new(path)) else {
        return -1;
    };
    unsafe {
        sandbox_check(
            pid,
            c_op.as_ptr(),
            FILTER_PATH | SANDBOX_CHECK_NO_REPORT,
            c_path.as_ptr(),
        )
    }
}

pub fn allowed_numbers(pid: c_int, op: &str, filter_ty: c_int, max_exclusive: u32) -> Vec<u32> {
    let Ok(c) = CString::new(op) else {
        return Vec::new();
    };
    (0..max_exclusive)
        .filter(|&k| unsafe { sandbox_check(pid, c.as_ptr(), filter_ty | SANDBOX_CHECK_NO_REPORT, k as i64) } == 0)
        .collect()
}
