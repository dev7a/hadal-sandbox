# Seatbelt Profiles

Each worker embeds its Seatbelt profile verbatim via `include_str!` and verifies confinement immediately after calling `sandbox_init`. Both profiles were derived on **macOS 27.2 (Darwin 27.2.0, Apple Silicon)** and must be validated with `hadal-sandbox canary` after every macOS update.

## Policy Structure

1. **Explicit operation denies**: `(deny default)` on macOS 27.2 still leaves 67 operations allowed (including the three syscall filters). Both profiles explicitly deny all 64 non-syscall operations, plus `process-codesigning*` and `socket-option*`, keeping only `(target self)` exceptions for `process-info-codesignature` and `process-codesigning` (needed for the worker's `csops(CS_OPS_STATUS)` hardened-runtime self-check).
2. **File access**:
   - `py.sb`: **zero** readable files. Monty uses a fixed UTC timezone and reads no system data.
   - `js.sb`: read-only access narrowed to `/usr/share/icu`, `/private/var/db/timezone/tz/<version>/icutz`, and `zoneinfo/{UTC,posixrules}` plus ancestor directory metadata (avoiding the zoneinfo atime oracle and ICU crash traps).
3. **Syscall, MIG, and Mach trap allowlists**:
   - `py.sb` (requires `MallocLargeCache=0` in the worker environment): **8** BSD syscalls (`read`, `write`, `sigaltstack`, `munmap`, `madvise`, `poll`, `thread_selfusage`, `getentropy`), **1** MIG routine (`mach_vm_reallocate`), **3** Mach traps (`vm_deallocate`, `vm_map`, `mach_msg2`).
   - `js.sb`: **31** BSD syscalls (I/O, VM, pthreads/ulock, libdispatch `kevent_qos`/`kevent_id`, `bsdthread_*`, `stat64`/`fstat64`, `gettimeofday`, `thread_selfusage`, `getentropy`), **5** MIG routines (`thread_suspend`, `thread_resume`, `thread_get_state_to_user`, `mach_voucher_attr_command`, `mach_vm_map_external`), **14** Mach traps.

## Self-Check vs. Canary Verification

Because the self-check probes (`getppid`, `pid_for_task`, `mach_port_names`, `socket`, `fsgetpath`, `__mac_syscall`, `open`) carry explicit `(deny ... (with no-report))` rules to avoid unified-log noise on every spawn, **the self-check proves that the profile was applied, hardened runtime flags (`CS_HARD | CS_KILL | CS_RUNTIME`) are active, and `opendirectoryd` is unreachable — not that the `(deny syscall-*)` defaults are intact.**

The guard for the defaults and allowlist shape is **`hadal-sandbox canary`**, which inspects live waiting spares from outside via `sandbox_check`:
- Checks all 67 closed operations (`CLOSED_OPS`, including `syscall-unix`, `syscall-mig`, `syscall-mach`). On major macOS releases, also audit whether Apple added any new Seatbelt operations left open by `(deny default)` outside this list.
- Verifies sampled path-scoped file permissions via `SANDBOX_FILTER_PATH` (checking no unconditional `file-write-data` grant plus sampled write denials for both engines, sampled read denials for Python, and positive + negative read/metadata/existence path probes for JavaScript). Static profile unit tests (`crates/hadal-sandbox/tests/unit.rs`) additionally verify that `profiles/js.sb` and `profiles/py.sb` contain zero `file-write*` allow rules and only the audited allow operations.
- Scans `syscall-unix` (0..1023, filter 14) and `syscall-mach` (0..255, filter 16) number-by-number against embedded tables.
- Exercises MIG routines functionally via canary workloads (macOS `sandbox_check` provides no per-routine MIG filter query).

## Known Residual Channels (Assumes Compromised Native Runtime)

Normal JS/Python code cannot issue raw syscalls. If an attacker achieved native code execution inside a worker:

| Channel | `js.sb` | `py.sb` | Notes |
| --- | --- | --- | --- |
| Anonymous `R-X` execution | Blocked by hardened runtime | Blocked by hardened runtime | Seatbelt `dynamic-code-generation` does not block it; `CS_RUNTIME` (`csops` self-check) is load-bearing. |
| `proc_info(LISTCOALITIONS)` | Open | Open | Outside Seatbelt syscall filter and all 226 operations; exposes host coalition/process counts. |
| `kill(pid,0)`, `csops(pid)`, `proc_pidinfo(pid)` | Open (existence oracle) | Open (existence oracle) | `EPERM` vs. `ESRCH` for live vs. absent PIDs; outside syscall filter. |
| Commpage host facts | Open | Open | Read-only page mapped into every process (memory size, CPU counts, boot time). |
| Pre-sandbox Mach send rights (`notifyd`, `logd`) | Open | Open (reduced — no frameworks linked) | `mach-lookup` is checked at lookup time only; `mach_msg2_trap` can send to ports acquired before `sandbox_init`. The host must never trust Darwin notifications or unified-log lines from workers. |
| `kevent_qos` / `kevent_id` (`EVFILT_PROC`, `EVFILT_FS`, `EVFILT_MEMORYSTATUS`) | Open (libdispatch) | **Closed** | JS worker can watch fork/exec/exit/signal of nameable PIDs; eliminated in Python worker. |
| `mach_generate_activity_id` global counter | Open (`os_log`) | **Closed** | Host-global counter covert/side channel; eliminated in Python worker. |
| `ulock_wake` / `ulock_wait2` shared-file wake | Open (ICU `.dat`) | **Closed** | Cross-process wake channel on `MAP_SHARED` readable files; eliminated in Python worker. |
| Fine-grained wall clocks | 1 ms (`Date.now`) | 1 µs (`time.time`/`monotonic`/`perf_counter`) | `time.process_time`/`thread_time` return `0` in Python worker. |

## Spare Retirement Policy

JavaScript spares idle past ~180 s can invoke rare background calls (`mach_vm_map_external`, `getentropy`, `sysctl`). Retire idle spares before **120 s** (`SparePool` proactively retires and replaces idle spares on a timer defaulting to **90 s**), or run `hadal-sandbox canary --spare-idle <secs>` at your configured maximum spare age.
