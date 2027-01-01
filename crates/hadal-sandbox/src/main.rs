//! CLI frontend for `hadal-sandbox`: `run`, `canary`, and `bench`.

use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use hadal_sandbox::canary::CanaryOptions;
use hadal_sandbox::{
    DEFAULT_DEADLINE, Engine, MAX_PROGRAM, Outcome, PoolConfig, RunRecord, Sandbox, runner,
};

fn die(msg: &str) -> ! {
    eprintln!("hadal-sandbox: {msg}");
    std::process::exit(2)
}

fn take_val(it: &mut std::slice::Iter<String>, flag: &str) -> String {
    it.next()
        .cloned()
        .unwrap_or_else(|| die(&format!("{flag} needs a value")))
}

fn parse_secs(it: &mut std::slice::Iter<String>, flag: &str) -> Duration {
    let s: f64 = take_val(it, flag)
        .parse()
        .ok()
        .filter(|d: &f64| d.is_finite() && *d > 0.0 && *d < 1e6)
        .unwrap_or_else(|| die(&format!("bad {flag}")));
    Duration::from_secs_f64(s)
}

fn resolve_worker(engine: Engine, explicit: Option<String>) -> PathBuf {
    match explicit {
        Some(w) => std::path::absolute(w).unwrap_or_else(|_| die("bad --worker")),
        None => Sandbox::discover()
            .unwrap_or_else(|e| die(&format!("cannot locate default worker: {e}")))
            .worker_path(engine)
            .to_path_buf(),
    }
}

fn take_engine(args: Vec<String>) -> (Engine, Vec<String>) {
    let mut out = Vec::with_capacity(args.len());
    let mut it = args.into_iter();
    let mut set = None;
    while let Some(a) = it.next() {
        if a == "--" {
            out.push(a);
            out.extend(it);
            break;
        }
        if a == "--engine" {
            let e = match it.next().as_deref() {
                Some("javascript" | "js") => Engine::JavaScript,
                Some("python" | "py") => Engine::Python,
                _ => die("--engine must be javascript or python"),
            };
            if set.replace(e).is_some() {
                die("--engine given twice");
            }
            continue;
        }
        out.push(a);
    }
    (set.unwrap_or(Engine::JavaScript), out)
}

fn print_record(rec: &RunRecord, json: bool) {
    if json {
        println!("{}", serde_json::to_string(rec).expect("serialize record"));
        return;
    }
    println!("outcome: {:?}", rec.outcome);
    println!(
        "exit_code: {:?}  signal: {:?}  reason: {:?}  killed_by_host: {}",
        rec.exit_code, rec.signal, rec.reason, rec.killed_by_host
    );
    println!(
        "worker_pid: {:?}  t0: {}  line_ms: {:?}  reap_ms: {:?}  cpu_ms: {:?}  peak_footprint: {:?}",
        rec.worker_pid, rec.t0, rec.line_ms, rec.reap_ms, rec.cpu_ms, rec.peak_footprint
    );
    match &rec.line {
        Some(l) => println!(
            "line: {}",
            serde_json::to_string(l).expect("serialize line")
        ),
        None => println!("line: {}", rec.raw_line.as_deref().unwrap_or("(none)")),
    }
}

fn cmd_run(engine: Engine, args: &[String]) {
    let mut worker = None;
    let (mut spare, mut json, mut deadline) = (false, false, DEFAULT_DEADLINE);
    let mut settle = Duration::from_millis(50);
    let mut extra = Vec::new();
    let mut it = args.iter();
    while let Some(a) = it.next() {
        match a.as_str() {
            "--worker" => worker = Some(take_val(&mut it, a)),
            "--spare" => spare = true,
            "--json" => json = true,
            "--deadline" => deadline = parse_secs(&mut it, a),
            "--spare-settle-ms" => {
                settle = Duration::from_millis(
                    take_val(&mut it, a)
                        .parse()
                        .unwrap_or_else(|_| die("bad --spare-settle-ms")),
                )
            }
            "--" => {
                extra = it.by_ref().cloned().collect();
                break;
            }
            _ => die(&format!("unknown option {a}")),
        }
    }
    let worker = resolve_worker(engine, worker);
    // Bound stdin read to MAX_PROGRAM + 1 bytes so oversized inputs cannot cause
    // unbounded memory allocation before program_too_large rejection.
    let mut program = Vec::new();
    std::io::stdin()
        .take((MAX_PROGRAM + 1) as u64)
        .read_to_end(&mut program)
        .unwrap_or_else(|_| die("cannot read program from stdin"));

    let rec = if spare {
        if program.len() > MAX_PROGRAM {
            RunRecord::program_too_large("write", None)
        } else {
            match runner::spawn_worker(engine, &worker, &extra) {
                Ok(child) => {
                    let spawned = Instant::now();
                    std::thread::sleep(settle);
                    let mut slot = Some((child, spawned));
                    runner::run_spare(engine, &mut slot, &program, deadline)
                }
                Err(e) => RunRecord::launch_failed(e.to_string(), "write"),
            }
        }
    } else {
        runner::run_spawn(engine, &worker, &extra, &program, deadline)
    };
    print_record(&rec, json);
    if rec.outcome != Outcome::Ok {
        std::process::exit(1);
    }
}

fn cmd_canary(engine: Engine, args: &[String]) {
    let mut worker = None;
    let mut opts = CanaryOptions {
        dump: false,
        spare_idle: None,
        print_progress: true,
    };
    let mut it = args.iter();
    while let Some(a) = it.next() {
        match a.as_str() {
            "--worker" => worker = Some(take_val(&mut it, a)),
            "--dump" => opts.dump = true,
            "--spare-idle" => {
                let s: f64 = take_val(&mut it, a)
                    .parse()
                    .ok()
                    .filter(|s: &f64| s.is_finite() && *s >= 0.0 && *s <= 86400.0)
                    .unwrap_or_else(|| die("bad --spare-idle"));
                opts.spare_idle = Some(Duration::from_secs_f64(s));
            }
            _ => die(&format!("unknown option {a}")),
        }
    }
    let worker = resolve_worker(engine, worker);
    let report = hadal_sandbox::canary::run_canary(engine, &worker, &opts);
    println!(
        "canary: {} runs, {} failed, {} failed on timing only (load1 {:.1})",
        report.runs, report.failed, report.timing_only, report.load1
    );
    std::process::exit(report.status.exit_code());
}

fn pct(xs: &mut [f64], q: f64) -> f64 {
    if xs.is_empty() {
        return f64::NAN;
    }
    xs.sort_by(|a, b| a.partial_cmp(b).unwrap());
    xs[((q * xs.len() as f64) as usize).min(xs.len() - 1)]
}

fn cmd_bench(engine: Engine, args: &[String]) {
    let (mut worker, mut n, mut gap, mut mode, mut out, mut deadline) = (
        None,
        20usize,
        0u64,
        "spawn".to_string(),
        None,
        DEFAULT_DEADLINE,
    );
    let mut program = b"6*7".to_vec();
    let mut pool_cap = 1usize;
    let mut it = args.iter();
    while let Some(a) = it.next() {
        match a.as_str() {
            "--worker" => worker = Some(take_val(&mut it, a)),
            "--program-file" => {
                let path = take_val(&mut it, a);
                let meta =
                    std::fs::metadata(&path).unwrap_or_else(|_| die("cannot stat --program-file"));
                if meta.len() > MAX_PROGRAM as u64 {
                    die("program too large");
                }
                program =
                    std::fs::read(&path).unwrap_or_else(|_| die("cannot read --program-file"));
            }
            "--n" => {
                n = take_val(&mut it, a)
                    .parse()
                    .unwrap_or_else(|_| die("bad --n"))
            }
            "--gap-ms" => {
                gap = take_val(&mut it, a)
                    .parse()
                    .unwrap_or_else(|_| die("bad --gap-ms"))
            }
            "--mode" => mode = take_val(&mut it, a),
            "--out" => out = Some(take_val(&mut it, a)),
            "--deadline" => deadline = parse_secs(&mut it, a),
            "--pool" => {
                pool_cap = take_val(&mut it, a)
                    .parse()
                    .ok()
                    .filter(|p| (1..=64).contains(p))
                    .unwrap_or_else(|| die("bad --pool"));
            }
            _ => die(&format!("unknown option {a}")),
        }
    }
    if mode != "spawn" && mode != "spare" {
        die("--mode must be spawn or spare");
    }
    let worker = resolve_worker(engine, worker);
    let mut out_file = out.map(|p| {
        std::fs::File::create(Path::new(&p)).unwrap_or_else(|_| die("cannot create --out"))
    });

    // One unrecorded warm-up run.
    let _ = runner::run_spawn(engine, &worker, &[], &program, deadline);

    let mut lines = Vec::with_capacity(n);
    let mut reaps = Vec::with_capacity(n);
    let pool = (mode == "spare").then(|| {
        let p = hadal_sandbox::SparePool::new(
            engine,
            worker.clone(),
            Vec::new(),
            PoolConfig {
                capacity: pool_cap,
                ..PoolConfig::default()
            },
        );
        std::thread::sleep(Duration::from_millis(100));
        p
    });

    for _ in 0..n {
        if gap > 0 {
            std::thread::sleep(Duration::from_millis(gap));
        }
        let rec = match &pool {
            Some(p) => p.run(&program, deadline),
            None => runner::run_spawn(engine, &worker, &[], &program, deadline),
        };
        if let Some(l) = rec.line_ms {
            lines.push(l);
        }
        if let Some(r) = rec.reap_ms {
            reaps.push(r);
        }
        if let Some(f) = &mut out_file {
            let _ = writeln!(
                f,
                "{}",
                serde_json::to_string(&rec).expect("serialize record")
            );
        }
    }
    let (l50, l90) = (pct(&mut lines, 0.5), pct(&mut lines, 0.9));
    let (r50, r90) = (pct(&mut reaps, 0.5), pct(&mut reaps, 0.9));
    eprintln!(
        "bench mode={mode} n={n} gap_ms={gap}: line p50 {l50:.3} ms p90 {l90:.3} ms; reap p50 {r50:.3} ms p90 {r90:.3} ms"
    );
}

fn main() {
    let args: Vec<String> = std::env::args().collect();
    let (engine, args) = take_engine(args);
    match args.get(1).map(String::as_str) {
        Some("run") => cmd_run(engine, &args[2..]),
        Some("canary") => cmd_canary(engine, &args[2..]),
        Some("bench") => cmd_bench(engine, &args[2..]),
        _ => die("usage: hadal-sandbox [--engine javascript|python] run|canary|bench ..."),
    }
}
