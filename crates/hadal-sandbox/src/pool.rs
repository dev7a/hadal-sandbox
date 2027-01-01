//! Pre-spawned spare worker pool with synchronized lifecycle, proactive
//! timer-based idle retirement, and automatic replacement.

use std::collections::{BTreeMap, VecDeque};
use std::ffi::c_int;
use std::path::PathBuf;
use std::process::Child;
use std::sync::{Arc, Condvar, Mutex};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

use crate::runner;
use crate::sys::{self, ExitState};
use crate::{Engine, PoolConfig, RunRecord};

const SPAWN_RETRY_BACKOFF: Duration = Duration::from_millis(250);
const LIVENESS_POLL_CAP: Duration = Duration::from_secs(1);

struct PoolState {
    closed: bool,
    spares: VecDeque<(Child, Instant)>,
    retire_queue: Vec<Child>,
    retry_after: Option<Instant>,
}

struct Inner {
    engine: Engine,
    worker: PathBuf,
    extra_args: Vec<String>,
    config: PoolConfig,
    state: Mutex<PoolState>,
    cv: Condvar,
}

fn retire_batch(mut children: Vec<Child>) {
    // Close stdin on every child up front so healthy spares exit in parallel.
    for child in &mut children {
        drop(child.stdin.take());
    }
    for child in children {
        runner::retire(child);
    }
}

/// Thread-safe pool of pre-spawned, already-sandboxed workers for one engine.
///
/// A background maintainer thread keeps up to `PoolConfig::capacity` warm spares
/// ready, proactively retiring and replacing spares before `PoolConfig::max_idle_age`
/// elapses (default 90 s, safely below JavaScriptCore's ~180 s idle-only call
/// window) and replacing any spare that is checked out or exits unexpectedly.
/// Dropping the pool stops the maintainer and explicitly retires and reaps every
/// worker it spawned.
pub struct SparePool {
    inner: Arc<Inner>,
    maintainer: Option<JoinHandle<()>>,
}

impl SparePool {
    pub fn new(
        engine: Engine,
        worker: PathBuf,
        extra_args: Vec<String>,
        config: PoolConfig,
    ) -> Self {
        let inner = Arc::new(Inner {
            engine,
            worker,
            extra_args,
            config,
            state: Mutex::new(PoolState {
                closed: false,
                spares: VecDeque::new(),
                retire_queue: Vec::new(),
                retry_after: None,
            }),
            cv: Condvar::new(),
        });
        let maintainer = if inner.config.capacity > 0 && !inner.config.max_idle_age.is_zero() {
            let m_inner = Arc::clone(&inner);
            Some(std::thread::spawn(move || maintainer_loop(m_inner)))
        } else {
            None
        };
        Self { inner, maintainer }
    }

    /// Checks out a live, non-expired spare if available, queuing any stale/dead
    /// spares for retirement and waking the maintainer to spawn replacements.
    fn take_spare(&self) -> Option<(Child, Instant)> {
        let mut chosen = None;
        let now = Instant::now();
        let mut st = self.inner.state.lock().unwrap_or_else(|e| e.into_inner());
        let mut had_stale = false;
        let mut early_death = false;
        while let Some((child, spawned)) = st.spares.pop_front() {
            let age = now.saturating_duration_since(spawned);
            let alive = sys::probe_exit(child.id() as c_int) == ExitState::Running;
            if alive && age <= self.inner.config.max_idle_age {
                chosen = Some((child, spawned));
                break;
            }
            if !alive && age < self.inner.config.max_idle_age {
                early_death = true;
            }
            st.retire_queue.push(child);
            had_stale = true;
        }
        if early_death && st.retry_after.is_none() {
            st.retry_after = Some(now + SPAWN_RETRY_BACKOFF);
        }
        // Preserve retry_after until the backoff expires or a maintainer spawn
        // succeeds, so repeated requests during persistent launch failures do
        // not bypass the backoff.
        if !st.closed
            && (chosen.is_some() || had_stale || st.spares.len() < self.inner.config.capacity)
        {
            self.inner.cv.notify_all();
        }
        chosen
    }

    /// Executes `program` using a warm spare when available, falling back to a
    /// fresh spawn if the pool is temporarily empty.
    pub fn run(&self, program: &[u8], deadline: Duration) -> RunRecord {
        if program.len() > crate::MAX_PROGRAM {
            return RunRecord::program_too_large("write", None);
        }
        if let Some(spare) = self.take_spare() {
            let mut slot = Some(spare);
            runner::run_spare(self.inner.engine, &mut slot, program, deadline)
        } else {
            runner::run_spawn(
                self.inner.engine,
                &self.inner.worker,
                &self.inner.extra_args,
                program,
                deadline,
            )
        }
    }

    /// Executes `program` with read-only `files` (v2 framing, always binding
    /// `FILES` in the worker even when `files` is empty) using a warm spare
    /// when available, falling back to a fresh spawn if the pool is temporarily
    /// empty.
    pub fn run_with_files(
        &self,
        program: &[u8],
        files: &BTreeMap<String, String>,
        deadline: Duration,
    ) -> RunRecord {
        if crate::validated_v2_payload_len(program, files).is_none() {
            return RunRecord::program_too_large("write", None);
        }
        if let Some(spare) = self.take_spare() {
            let mut slot = Some(spare);
            runner::run_spare_with_files(self.inner.engine, &mut slot, program, files, deadline)
        } else {
            runner::run_spawn_with_files(
                self.inner.engine,
                &self.inner.worker,
                &self.inner.extra_args,
                program,
                files,
                deadline,
            )
        }
    }

    /// Number of spares currently queued in the pool.
    pub fn len(&self) -> usize {
        self.inner
            .state
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .spares
            .len()
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// Snapshot of queued spare PIDs (oldest first).
    pub fn spare_pids(&self) -> Vec<i32> {
        self.inner
            .state
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .spares
            .iter()
            .map(|(c, _)| c.id() as i32)
            .collect()
    }
}

fn maintainer_loop(inner: Arc<Inner>) {
    loop {
        let mut to_retire = Vec::new();
        let mut need_spawn = 0usize;

        {
            let mut st = inner.state.lock().unwrap_or_else(|e| e.into_inner());
            loop {
                to_retire.append(&mut st.retire_queue);
                if st.closed {
                    to_retire.extend(st.spares.drain(..).map(|(c, _)| c));
                    break;
                }

                // Evict expired or unexpectedly dead spares proactively.
                let now = Instant::now();
                let mut kept = VecDeque::with_capacity(st.spares.len());
                let mut early_death = false;
                while let Some((child, spawned)) = st.spares.pop_front() {
                    let age = now.saturating_duration_since(spawned);
                    let alive = sys::probe_exit(child.id() as c_int) == ExitState::Running;
                    if alive && age < inner.config.max_idle_age {
                        kept.push_back((child, spawned));
                    } else {
                        if !alive && age < inner.config.max_idle_age {
                            early_death = true;
                        }
                        to_retire.push(child);
                    }
                }
                st.spares = kept;
                if early_death && st.retry_after.is_none() {
                    st.retry_after = Some(now + SPAWN_RETRY_BACKOFF);
                }

                let deficit = inner.config.capacity.saturating_sub(st.spares.len());
                let backoff_remaining = st.retry_after.and_then(|t| t.checked_duration_since(now));
                if deficit > 0 && backoff_remaining.is_none() {
                    need_spawn = deficit;
                    break;
                }
                if !to_retire.is_empty() {
                    break;
                }

                let next_expiry = st.spares.front().map(|(_, spawned)| {
                    inner
                        .config
                        .max_idle_age
                        .saturating_sub(now.saturating_duration_since(*spawned))
                });
                let wait = match (next_expiry, backoff_remaining) {
                    (Some(a), Some(b)) => Some(a.min(b)),
                    (Some(a), None) => Some(a),
                    (None, Some(b)) => Some(b),
                    (None, None) => None,
                };
                match wait {
                    Some(d) => {
                        let poll = d.min(LIVENESS_POLL_CAP);
                        let (guard, _) = inner
                            .cv
                            .wait_timeout(st, poll)
                            .unwrap_or_else(|e| e.into_inner());
                        st = guard;
                    }
                    None => {
                        st = inner.cv.wait(st).unwrap_or_else(|e| e.into_inner());
                    }
                }
            }
        }

        if !to_retire.is_empty() {
            retire_batch(to_retire);
        }

        if need_spawn > 0 {
            let mut spawned_batch = Vec::with_capacity(need_spawn);
            let mut failed = false;
            for _ in 0..need_spawn {
                if inner.state.lock().unwrap_or_else(|e| e.into_inner()).closed {
                    break;
                }
                match runner::spawn_worker(inner.engine, &inner.worker, &inner.extra_args) {
                    Ok(child) => spawned_batch.push((child, Instant::now())),
                    Err(_) => {
                        failed = true;
                        break;
                    }
                }
            }

            let mut overflow = Vec::new();
            {
                let mut st = inner.state.lock().unwrap_or_else(|e| e.into_inner());
                if failed {
                    st.retry_after = Some(Instant::now() + SPAWN_RETRY_BACKOFF);
                } else {
                    st.retry_after = None;
                }
                for (child, ts) in spawned_batch {
                    if st.closed || st.spares.len() >= inner.config.capacity {
                        overflow.push(child);
                    } else {
                        st.spares.push_back((child, ts));
                    }
                }
            }
            if !overflow.is_empty() {
                retire_batch(overflow);
            }
        }

        if inner.state.lock().unwrap_or_else(|e| e.into_inner()).closed {
            let rem: Vec<Child> = {
                let mut st = inner.state.lock().unwrap_or_else(|e| e.into_inner());
                let mut v: Vec<Child> = st.spares.drain(..).map(|(c, _)| c).collect();
                v.append(&mut st.retire_queue);
                v
            };
            if !rem.is_empty() {
                retire_batch(rem);
            }
            break;
        }
    }
}

impl Drop for SparePool {
    fn drop(&mut self) {
        let drained: Vec<Child> = {
            let mut st = self.inner.state.lock().unwrap_or_else(|e| e.into_inner());
            st.closed = true;
            let mut v: Vec<Child> = st.spares.drain(..).map(|(c, _)| c).collect();
            v.append(&mut st.retire_queue);
            self.inner.cv.notify_all();
            v
        };
        if !drained.is_empty() {
            retire_batch(drained);
        }
        if let Some(h) = self.maintainer.take() {
            let _ = h.join();
        }
        let rem: Vec<Child> = {
            let mut st = self.inner.state.lock().unwrap_or_else(|e| e.into_inner());
            let mut v: Vec<Child> = st.spares.drain(..).map(|(c, _)| c).collect();
            v.append(&mut st.retire_queue);
            v
        };
        if !rem.is_empty() {
            retire_batch(rem);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn take_spare_preserves_retry_backoff_until_expiry() {
        let deadline = Instant::now() + Duration::from_secs(5);
        let pool = SparePool {
            inner: Arc::new(Inner {
                engine: Engine::Python,
                worker: PathBuf::from("/nonexistent/hadal-sandbox-worker"),
                extra_args: Vec::new(),
                config: PoolConfig {
                    capacity: 2,
                    max_idle_age: Duration::from_secs(60),
                },
                state: Mutex::new(PoolState {
                    closed: false,
                    spares: VecDeque::new(),
                    retire_queue: Vec::new(),
                    retry_after: Some(deadline),
                }),
                cv: Condvar::new(),
            }),
            maintainer: None,
        };
        for _ in 0..5 {
            assert!(pool.take_spare().is_none());
            let st = pool.inner.state.lock().unwrap();
            assert_eq!(
                st.retry_after,
                Some(deadline),
                "take_spare must preserve active retry_after"
            );
        }
    }
}
