# hadal-sandbox

Fast, VM-free execution sandboxes for running untrusted JavaScript and Python on macOS.

## Why hadal-sandbox

AI agents, local tools, and automation hosts often need to run untrusted or model-generated code — calculations, data transformations, parsing, formatting, and small scripts — without exposing the host machine.

Spinning up a container or virtual machine for every short snippet adds latency and operational overhead on macOS, while running an interpreter in-process leaves the host vulnerable to engine bugs, infinite loops, or runaway allocations. `hadal-sandbox` takes a middle path: **disposable, self-sandboxing native worker processes** confined with minimal macOS Seatbelt allowlists, Apple Hardened Runtime, Jetsam memory caps, and strict CPU/wall-clock deadlines, backed by an optional warm spare pool for low-latency execution.

### Scope

- **Built for:** short-lived, pure-compute JavaScript and Python snippets on Apple Silicon macOS — deterministic math, text/JSON/CSV wrangling, and agent code-execution tools (usable as a Rust library crate or standalone CLI).
- **Not built for:** third-party packages or native extensions (`npm`, `pip`, `numpy`), filesystem I/O, network access, or persistent REPL sessions. Every invocation runs in a fresh, stateless worker process with no network and no write access (and zero file reads for Python), then exits.

## How It Works

1. **Isolated launch:** The host (`hadal-sandbox` library or CLI) spawns a worker under `/usr/sbin/taskpolicy -m 256 -c utility` (256 MiB physical-footprint Jetsam limit, utility QoS) — or claims an already-warmed worker from `SparePool`.
2. **Self-confinement before input:** Each worker initializes its engine — system **JavaScriptCore** (JIT and WebAssembly disabled) or **Pydantic Monty 1.7.0** (a framework-free Rust Python runtime) — applies an embedded deny-by-default Seatbelt profile (`profiles/js.sb` or `profiles/py.sb`), and runs a fail-closed confinement and Hardened Runtime self-check before reading stdin.
3. **One-shot bounded execution:** The host sends either a v1 length-framed UTF-8 program (max 256 KiB) or a v2 (`HSB2`) frame carrying code (max 256 KiB) plus optional read-only `FILES` (max 4 MiB total UTF-8). The worker evaluates it under cumulative CPU, wall-clock, and memory limits, writes one strict RFC 8259 JSON line (max 1 MiB) to stdout, and terminates.
4. **OS-update verification:** Because macOS updates can change internal syscalls or Mach traps, `hadal-sandbox canary` inspects live workers from outside (`sandbox_check`, allowlist scans, CPU/memory/exit-reason checks) so hosts can verify confinement before serving traffic.

> **Platform target:** Profiles and FFI struct layouts were derived on **macOS 27.2 (Darwin 27.2.0, Apple Silicon)**. Run `out/layout` and both engine canaries after every macOS update.

## Quick Start

Requires Xcode Command Line Tools and Rust `1.98.1` (pinned in `rust-toolchain.toml`) with dependencies in the local Cargo cache (`--locked --offline`).

```bash
# Build and ad-hoc sign with hardened runtime (use ./build_sign.sh for Developer ID signing)
./build_sign.sh --adhoc

# Run a JavaScript or Python snippet from stdin
printf '6 * 7' | out/hadal-sandbox --engine javascript run --json
printf 'sum(range(10))' | out/hadal-sandbox --engine python run --json

# Verify confinement and limits on this OS build (wrapped in out/nocrash to suppress .ips files)
out/nocrash out/hadal-sandbox --engine javascript canary
out/nocrash out/hadal-sandbox --engine python canary
```

### Library Usage

```rust
use std::collections::BTreeMap;
use hadal_sandbox::{Engine, Outcome, PoolConfig, RunOptions, Sandbox};

// Strict discovery (no current_dir lookup) + ~250 ms parallel readiness probe:
let sb = Sandbox::discover_strict()?;
sb.probe_readiness()?;

let rec = sb.run_spawn(Engine::Python, b"sum(range(10))", &RunOptions::default());
assert_eq!(rec.outcome, Outcome::Ok);

// Reusable warm spare pool with proactive timer-based idle retirement (default 90 s):
let pool = sb.pool(Engine::JavaScript, PoolConfig::default());
let rec = pool.run(b"6 * 7", RunOptions::default().deadline);
assert_eq!(rec.outcome, Outcome::Ok);

// Pass read-only UTF-8 files (up to 4 MiB total) via v2 (`HSB2`) framing:
let mut files = BTreeMap::new();
files.insert("data.csv".into(), "a,b\n1,2\n3,4\n".into());
let rec = pool.run_with_files(
    b"FILES['data.csv'].trim().split('\\n').length",
    &files,
    RunOptions::default().deadline,
);
assert_eq!(rec.outcome, Outcome::Ok);
```

## Workspace Layout

| Path | Description |
| --- | --- |
| `crates/hadal-sandbox` | Host library (`Sandbox`, `SparePool`, `runner`, `canary`, `sys`) and `hadal-sandbox` CLI |
| `crates/hadal-sandbox-js` | JavaScriptCore worker binary (links `CoreFoundation`, `Foundation`, `libobjc`, `libiconv`, `libSystem`) |
| `crates/hadal-sandbox-py` | Framework-free Monty 1.7.0 Python worker binary (links only `libSystem` and `libiconv`) |
| `profiles/` | Embedded Seatbelt profiles (`js.sb`, `py.sb`) and security policy notes ([`profiles/README.md`](profiles/README.md)) |
| `tools/nocrash` | Mach exception-catching launcher that prevents expected worker kills/traps from writing ReportCrash `.ips` files |
| `tools/layout` | Prints macOS SDK struct sizes, field offsets, and constants hard-coded in Rust |
| `build_sign.sh` | Reproducible offline release build, profile-embedding check, path-leak check, and code signing into `out/` |

## Build and Sign

```bash
# Full build including Developer ID Application + hardened runtime workers:
./build_sign.sh

# Local build (ad-hoc + hardened runtime only, no Developer ID certificate required):
./build_sign.sh --adhoc
```

Outputs written to `out/` (gitignored):

| Artifact | Purpose |
| --- | --- |
| `out/hadal-sandbox` | Host CLI binary (ad-hoc signed) |
| `out/hadal-sandbox-{js,py}-devid` | Deployment workers: Developer ID + hardened runtime (omitted under `--adhoc`) |
| `out/hadal-sandbox-{js,py}-adhoc-hr` | Local workers: ad-hoc + hardened runtime |
| `out/hadal-sandbox-{js,py}-plain` | Linker-signed workers without hardened runtime (self-check must reject with exit `72`) |
| `out/hadal-sandbox-{js,py}-test-adhoc-hr` | `--features testflags` workers for policy testing (`--no-sandbox`, `--profile`, JS `--no-rearm`) |
| `out/nocrash` | Crash-report-suppressing launcher |
| `out/layout` | ABI offset verification tool |

`build_sign.sh` aborts before signing if any crate warns, if any binary embeds `$HOME/`, or if a worker does not embed its Seatbelt profile verbatim exactly once, and verifies after signing that every signed worker passes `codesign --verify --strict` with zero entitlements.

## Embedding in Another Project

Consumers can depend on `hadal-sandbox` purely from source — with no prebuilt binary dependencies — by pulling the host library crate via Cargo and building/signing the two worker executables from that same pinned checkout.

### 1. Add the library dependency

```toml
[dependencies]
hadal-sandbox = { git = "https://github.com/dev7a/hadal-sandbox.git", tag = "v0.1.0" }
```

For private GitHub repositories, enable `net.git-fetch-with-cli = true` in `.cargo/config.toml` so Cargo reuses your existing `gh` / Git credentials.

### 2. Locate the pinned checkout from `cargo metadata`

Cargo clones the entire `hadal-sandbox` repository (including `crates/hadal-sandbox-{js,py}`, `profiles/`, and its `Cargo.lock`) into its git checkout cache. Resolve the workspace root from `cargo metadata` — and **never build directly into that checkout directory** (always pass `--target-dir` and `--out-dir` outside it):

```bash
SANDBOX_ROOT=$(cargo metadata --format-version 1 \
  | /usr/bin/python3 -I -c '
import json, os, sys
meta = json.load(sys.stdin)
pkg = next(p for p in meta["packages"] if p["name"] == "hadal-sandbox")
print(os.path.dirname(os.path.dirname(os.path.dirname(pkg["manifest_path"]))))
')
```

### 3. Build and sign the worker binaries

Run worker compilation and signing from your host project's `xtask`, `Makefile`, or packaging script (not inside `build.rs`, so `cargo check` stays fast and dev vs. release signing stays under host control).

**Recommended — reuse `build_sign.sh --workers-only`** (keeps zero-warning, 1× embedded-profile, `$HOME/`-leak, and strict `codesign --verify` checks without writing into `$SANDBOX_ROOT` or wiping `--out-dir`):

```bash
# Local / dev build -> target/release/hadal-sandbox-{js,py}-adhoc-hr
"$SANDBOX_ROOT/build_sign.sh" \
  --workers-only --adhoc \
  --target-dir target/hadal-sandbox-workers \
  --out-dir target/release

# Distribution / notarized build -> target/release/hadal-sandbox-{js,py}-devid
"$SANDBOX_ROOT/build_sign.sh" \
  --workers-only --timestamp \
  --target-dir target/hadal-sandbox-workers \
  --out-dir target/release
```

Useful optional flags with `--workers-only`:
- `--toolchain default` (or `--toolchain <channel>`) to build with the host project's Rust toolchain instead of the pinned `1.98.1` (requires Rust `1.98+` for `monty = "=1.7.0"`).
- `--sign-identity <identity>` to select a specific Developer ID Application certificate.
- `--offline` to enforce offline builds once dependencies are cached.

**Manual recipe (invoking `cargo` and `codesign` directly from an `xtask`):**

```bash
CARGO_ENCODED_RUSTFLAGS="--remap-path-prefix=$HOME=~" \
  cargo build --release --locked \
    --manifest-path "$SANDBOX_ROOT/Cargo.toml" \
    --target-dir target/hadal-sandbox-workers \
    -p hadal-sandbox-js -p hadal-sandbox-py

# Copy onto fresh inodes (rm before cp avoids macOS Apple Silicon CS vnode-cache kills)
for w in js py; do
  dst="target/release/hadal-sandbox-${w}-adhoc-hr"
  rm -f "$dst"
  cp "target/hadal-sandbox-workers/release/hadal-sandbox-${w}" "$dst"
  codesign -f -s - -o runtime "$dst"
done

# For Developer ID distribution (replace -adhoc-hr with -devid):
# codesign -f -s "Developer ID Application: ..." -o runtime --timestamp "$dst"
```

### Consumer build and runtime requirements

- **Do not pass `--offline` on a cold cache:** Resolving the `hadal-sandbox` host crate only fetches `serde` and `serde_json`, not `hadal-sandbox-py`'s `monty = "=1.7.0"` dependencies. Keep `--locked` (honors `$SANDBOX_ROOT/Cargo.lock`), and only pass `--offline` after `cargo fetch --locked --manifest-path "$SANDBOX_ROOT/Cargo.toml"` (note `--workers-only` omits `--offline` unless `--offline` is explicitly given).
- **Hardened Runtime with no entitlements:** Sign workers with `-o runtime` and **no entitlements** — never grant `com.apple.security.cs.allow-jit` or `allow-unsigned-executable-memory`, because `CS_RUNTIME` without JIT exemptions blocks anonymous `R-X` pages. Plain linker-signed workers fail self-check with exit `72`.
- **Keep `testflags` off:** Never enable `--features testflags` on shipped worker binaries.
- **Locating workers at runtime:**
  - `Sandbox::discover_strict()` returns a typed `Result<Sandbox, ReadinessError>` without consulting `current_dir()`:
    1. If `HADAL_SANDBOX_DIR` is set, looks only in that directory and fails fast if the directory or either worker is missing.
    2. Otherwise checks next to `std::env::current_exe()` for `hadal-sandbox-{js,py}-devid`, then `hadal-sandbox-{js,py}-adhoc-hr`, then Cargo `target/release` signed siblings (when launched from `target/{debug,release}` or `deps/`), and finally clean `hadal-sandbox-{js,py}` names next to `current_exe()` (for app bundles where helpers live in `Contents/MacOS/`).
  - `Sandbox::discover()` looks next to `std::env::current_exe()` for `hadal-sandbox-{js,py}-devid`, falling back to `hadal-sandbox-{js,py}-adhoc-hr`.
  - `Sandbox::from_dir(dir)` runs the same lookup in a custom directory (for example, `Contents/Helpers/` inside a `.app` bundle).
  - `Sandbox::new(js_worker, py_worker)` accepts explicit binary paths directly.
- **Verify at startup, after packaging, or after OS updates:**
  - Call `sb.probe_readiness()` at host startup (~250 ms, parallel across both engines) to verify live Seatbelt policy shape and `1 + 1 == 2`, returning typed `ReadinessError` variants (`EnvDirMissing`, `WorkerMissing`, `NotHardenedRuntime` on exit `72`, `OuterSandbox` on exit `71`, `PolicyViolation`, `ProbeFailed`).
  - Call `sb.canary(Engine::JavaScript, &CanaryOptions::default())` and `sb.canary(Engine::Python, &CanaryOptions::default())` outside any enclosing Seatbelt sandbox (or wrap your verification command in `out/nocrash` to suppress `.ips` reports from expected limit tests) for the full confinement, budget, and exit-reason suite.

## CLI and Canary

```bash
# Single run (reads up to 256 KiB from stdin)
printf '6 * 7' | out/hadal-sandbox --engine javascript run --json
printf 'sum(range(10))' | out/hadal-sandbox --engine python run --json

# Test the warm-worker path (spawns, settles, then times from write)
printf '6 * 7' | out/hadal-sandbox --engine javascript run --spare --json

# Live policy and runtime canary
out/nocrash out/hadal-sandbox --engine javascript canary
out/nocrash out/hadal-sandbox --engine python canary

# Verify spare survival at a custom idle age (keep below 120 s for JavaScript; pool default is 90 s)
out/nocrash out/hadal-sandbox --engine javascript canary --spare-idle 90

# Benchmark spawn vs. spare pool latency
out/nocrash out/hadal-sandbox --engine python bench --mode spare --n 50 --pool 2
```

### CLI Options

Syntax: `hadal-sandbox [--engine javascript|python] <run|canary|bench> [options]`

| Command | Option | Default | Description |
| --- | --- | --- | --- |
| *(global)* | `--engine <javascript\|js\|python\|py>` | `javascript` | Target runtime (may appear before or after the subcommand, before `--`). |
| `run` | `--worker <path>` | auto-discovered | Explicit worker binary path (default looks for `*-devid`, then `*-adhoc-hr`, next to the CLI). |
| `run` | `--json` | off | Print the `RunRecord` as a single JSON line instead of human-readable text. |
| `run` | `--deadline <secs>` | `9` | Host wall-clock deadline in seconds. |
| `run` | `--spare` | off | Exercise the pre-warmed spare path for one run: spawn, sleep `--spare-settle-ms`, then time from program write (`t0: "write"`). Useful for testing; use `SparePool` in a host process for real warm latency. |
| `run` | `--spare-settle-ms <ms>` | `50` | Wait time before writing stdin when `--spare` is set. |
| `run` | `-- <args...>` | none | Forward remaining arguments directly to the worker binary. |
| `canary` | `--worker <path>` | auto-discovered | Explicit worker binary path. |
| `canary` | `--dump` | off | Print allowlisted syscall/Mach-trap numbers and per-run diagnostics while still evaluating pass/fail and exit status. |
| `canary` | `--spare-idle <secs>` | none | Also test spare survival after sleeping `<secs>` (`0..=86400`; keep `< 120` s for JavaScript). |
| `bench` | `--worker <path>` | auto-discovered | Explicit worker binary path. |
| `bench` | `--mode <spawn\|spare>` | `spawn` | Benchmark fresh worker spawns or a warm `SparePool`. |
| `bench` | `--n <count>` | `20` | Recorded iterations (after one unrecorded warm-up run). |
| `bench` | `--pool <count>` | `1` | `SparePool` capacity (`1..=64`, used with `--mode spare`). |
| `bench` | `--gap-ms <ms>` | `0` | Delay in milliseconds between iterations. |
| `bench` | `--program-file <path>` | `6*7` | Read benchmark program from a file (max 256 KiB). |
| `bench` | `--deadline <secs>` | `9` | Per-iteration host wall-clock deadline in seconds. |
| `bench` | `--out <path>` | none | Write each iteration's `RunRecord` as JSONL to `<path>`. |

`run` exit codes:
- `0`: execution completed cleanly (`Outcome::Ok`).
- `1`: execution, limit, sandbox, or launch error (any non-`Ok` outcome); the full `RunRecord` is still written to stdout for inspection.
- `2`: CLI argument, usage, or stdin I/O error.

`canary` (including `--dump`) exit codes:
- `0`: profile, path checks, allowlist scan, CPU budgets, and exit-reason checks passed.
- `1`: policy or runtime failure — **do not serve**.
- `2`: host was under high load (`load1` / scheduling starvation) and timing checks could not be judged; rerun when idle.

## Testing

Unit tests and doc-tests run directly via Cargo (including inside an outer sandbox):

```bash
cargo +1.98.1 test --workspace --locked --offline --test unit
cargo +1.98.1 test --workspace --locked --offline --doc
```

Integration tests spawn real self-sandboxing workers, run both full canaries, and verify security/protocol regressions (console truncation, lone surrogates, Promise rejection, `MAX_LINE` overflow, bounded CLI stdin, `SparePool`, hardened-runtime refusal, and `MallocLargeCache=0` enforcement). Because macOS Seatbelt does not permit nested `sandbox_init`, run them outside any enclosing Seatbelt sandbox and wrap them in `out/nocrash`:

```bash
./build_sign.sh --adhoc
cargo +1.98.1 test -p hadal-sandbox --locked --offline --test integration --no-run
out/nocrash target/debug/deps/integration-* --nocapture
```

(Inside an already-sandboxed process, integration tests detect `sandbox_check(getpid(), NULL, 0) == 1` and skip automatically unless `HADAL_SANDBOX_INTEGRATION=1` is set.)

## OS Update Verification

After any macOS update:

1. Run `./build_sign.sh` (or `./build_sign.sh --adhoc`).
2. Run `out/layout` and confirm every reported struct size, field offset, and constant still matches `crates/hadal-sandbox/src/sys.rs`, `crates/hadal-sandbox-js/src/main.rs`, and `crates/hadal-sandbox-py/src/main.rs`.
3. Run both canaries under `out/nocrash` and confirm exit `0`.
4. On major macOS releases, audit whether Apple introduced any new Seatbelt operations left open by `(deny default)` beyond the hard-coded 67-entry `CLOSED_OPS` table in `crates/hadal-sandbox/src/canary.rs`.

## Runtime Capabilities and Limits

Both runtimes are stateless per call, isolated from the filesystem and network (`TZ=UTC`), cap `console` and `result`/`error` at 64 KiB UTF-16 each, and evaluate the final top-level expression as `result` (`null` if ending on a statement or `None`/`undefined`).

### Read-Only `FILES` Binding (v2 Framing)

When invoked via `Sandbox::run_spawn_with_files`, `SparePool::run_with_files`, or `runner::{run_spawn_with_files,run_spare_with_files}`, the host sends a v2 (`HSB2`) frame with up to **256 KiB** of UTF-8 code and up to **4 MiB** total UTF-8 across `(name, body)` pairs:

- **Python:** bound as a native Monty input `FILES: dict[str, str]` before execution (so `from __future__` imports and 1-based traceback line numbers remain intact).
- **JavaScript:** bound as a non-writable, non-configurable, frozen null-prototype `globalThis.FILES` object (`Object.create(null)` — prototype-pollution safe for keys like `__proto__`; use `Object.keys(FILES)`, `Object.hasOwn(FILES, k)`, or `k in FILES` rather than `FILES.hasOwnProperty`).

### Python (`hadal-sandbox-py`, Monty 1.7.0)

Monty 1.7.0 implements a pure-Rust Python 3.14 subset without CPython or C extensions:

- **Available stdlib (31 modules):** `math`, `statistics`, `decimal`, `random`, `bisect`, `colorsys`, `json`, `csv`, `tomllib`, `re`, `base64`, `binascii`, `hashlib`, `unicodedata`, `fnmatch`, `keyword`, `collections` (`deque`, `namedtuple`, `defaultdict`, `Counter`), `itertools`, `functools` (`reduce`, `partial`, `cache`, `lru_cache`), `copy`, `dataclasses`, `typing`, `annotationlib`, `datetime`, `time`, `asyncio`, `os`, `os.path`/`posixpath`, `pathlib`, `stat`, `sys`.
- **Unavailable:** third-party packages (`numpy`, `pandas`, `scipy`, etc.); `io` (`StringIO`/`BytesIO`), `heapq`, `fractions`, `string`, `operator`, `enum`, `abc`, `struct`, `textwrap`, `difflib`, `pprint`, `cmath`, `calendar`, `zoneinfo`, `uuid`, `hmac`, `secrets`, `zlib`, `gzip`, `zipfile`, `tarfile`, `pickle`, `sqlite3`, `urllib`, `html`, `xml`, `contextlib`, `socket`, `subprocess`, `threading`, `multiprocessing`, `ctypes`.
- **Key runtime caveats:**
  - `open()` raises `PermissionError`, `os.environ` is `{}`, and `os.urandom()` raises `RuntimeError` (use `random`, seeded from OS entropy).
  - Generator expressions, `re.finditer()`, `zip()`, `enumerate()`, `reversed()`, and `Counter.elements()` materialize eagerly to `list` (wrap with `iter(...)` before `next(...)`; `itertools.*`, `map`, and `filter` are lazy).
  - No `del`, `yield`/`yield from`, method decorators (`@property`/`@classmethod`/`@staticmethod`), `metaclass=`, `except*`, or `async for`/`async with`.
  - Fixed UTC timezone (`datetime.timezone.utc`; no `datetime.UTC`), fixed recursion limit `1000`, and fixed 4,300-digit `int`/`Decimal` string conversion limits.
  - `csv`: pass `FILES["name.csv"].splitlines()` to `csv.reader`/`csv.DictReader`; for `csv.writer` without `io.StringIO`, pass an object with a `write(self, s)` method.

### JavaScript (`hadal-sandbox-js`, JavaScriptCore)

Runs system JavaScriptCore in interpreter-only mode (JIT and WebAssembly disabled by Apple Hardened Runtime without `allow-jit`):

- **Available:** modern ES built-ins (`Map`, `Set`, `BigInt`, `JSON`, `Math`, `Date` in UTC at 1 ms resolution, `RegExp` with `/u`, `/v`, named groups, lookbehind, and replace callbacks, `Intl` with full ICU locales/currency/collation and IANA timezones defaulting to `en-US`/UTC, `ArrayBuffer`, `DataView`, TypedArrays, Iterator helpers, `console`, and `FILES`).
- **Unavailable:** WebAssembly, `SharedArrayBuffer`, Node.js APIs (`require`, `process`, `Buffer`, `fs`, `crypto`), and DOM/Web APIs (`fetch`, `URL`, `TextEncoder`, `structuredClone`, `setTimeout`/`setInterval`, `Temporal`).
- **Synchronous only:** top-level `await` is unsupported, and returning a top-level `Promise` is rejected as an error.
- **Result formatting:** strings return verbatim; other values use `JSON.stringify(v)` falling back to `String(v)` (convert `BigInt` fields before returning objects).

## Host Contract and Caveats

- **Launch wrapper**: Workers run under `/usr/sbin/taskpolicy -m 256 -c utility`.
- **Environment**: JavaScript workers receive `__CF_USER_TEXT_ENCODING` and `-AppleLanguages (en-US)`. Python workers require `MallocLargeCache=0` (exit `64` without it) and `RLIMIT_STACK >= 4 MiB` (exit `73` below it).
- **Wire protocol**:
  - Legacy v1: `[u32 LE byte length][UTF-8 program]` (max 256 KiB).
  - v2 (`HSB2`): `[u32 LE 0x32425348][u32 LE payload_len][u32 LE code_len][code][u32 LE file_count]([u32 LE name_len][name][u32 LE body_len][body])*` (code `<= 256 KiB`, total file bytes `<= 4 MiB`).
  - Host sets `F_SETNOSIGPIPE` on worker stdin, writes large frames asynchronously so multi-MB inputs never deadlock on the 64 KiB pipe buffer, and keeps stdin open until exit. Worker writes one UTF-8 RFC 8259 JSON line (max 1 MiB) and calls `_exit(0)`. Host drops stdout immediately upon seeing the first complete line.
- **Outcome classification**: `ok`, `program_error`, `time_limit`, `memory_limit`, `deadline`, `engine_trap`, `crash`, `sandbox_failed`, `input_closed`, `usage_error`, `launch_failed`, `program_too_large`, `line_overflow`, `other`. `Outcome::Ok` requires both a valid `"ok":true` JSON line and worker exit code `0`.
- **Spare pool**: `SparePool` uses a synchronized background maintainer thread to retire spares before `max_idle_age` (default 90 s), replace checked-out or exited workers automatically (with backoff on repeated spawn errors), and explicitly reap every child on `Drop`.
- **Known engine notes**:
  - `hadal-sandbox-js`: Top-level `Promise` rejection checks `v instanceof Promise` and `Promise.resolve(v) === v`; objects with tampered `constructor`/`Symbol.species` can still bypass `Promise.resolve` identity because JSC exposes no public C API `JSValueIsPromise` check. Lone UTF-16 surrogates are sanitized via `wellFormed()` so emitted JSON is always valid RFC 8259 UTF-8.
  - `hadal-sandbox-py`: `monty-alloc` enforces an accounting memory limit (soft `MemoryError` at 160 MiB, hard exit `65` at 224 MiB). See [`profiles/README.md`](profiles/README.md) for residual native channels and self-check vs. canary scope.

## License

Dual-licensed under either of [MIT](LICENSE-MIT) or [Apache-2.0](LICENSE-APACHE), at your option.
