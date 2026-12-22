//! A process-wide limit on the decompressed data all scans hold in memory
//! together (weighted by size). The limits of one message
//! ([`super::extract::Limits`]) do not add up to one: twenty messages of 1 MB
//! may each hold hundreds of MB. The same as the Go internal/dlp/membudget.go.
//!
//! A scan takes memory piece by piece as it unpacks (nested archives), so
//! scans that each hold some and wait for more could wait for each other
//! forever. One of the waiting scans is therefore let through whatever is in
//! use (the elder); it finishes, and the next one takes its place. The memory
//! in use is thus at most the budget and what one message may take.

use std::cell::Cell;
use std::collections::VecDeque;
use std::sync::{Arc, Condvar, Mutex, MutexGuard};
use std::time::Duration;

use super::extract::Deadline;

#[derive(Debug, Default)]
struct State {
    used: u64,
    elder: Option<u64>,
    /// Leases waiting, in order.
    waiting: VecDeque<u64>,
    next_id: u64,
}

/// See the module documentation.
#[derive(Debug)]
pub struct MemBudget {
    size: u64,
    state: Mutex<State>,
    freed: Condvar,
}

impl MemBudget {
    pub fn new(size: u64) -> Arc<Self> {
        Arc::new(MemBudget {
            size: size.max(1),
            state: Mutex::default(),
            freed: Condvar::new(),
        })
    }

    fn lock(&self) -> MutexGuard<'_, State> {
        self.state.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// What one scan holds; given back when it is dropped.
    pub fn lease(self: &Arc<Self>) -> Lease {
        let mut s = self.lock();
        s.next_id += 1;
        Lease {
            id: s.next_id,
            budget: self.clone(),
            held: Cell::new(0),
        }
    }

    /// Bytes in use.
    pub fn used(&self) -> u64 {
        self.lock().used
    }
}

/// The memory one scan holds of a [`MemBudget`].
#[derive(Debug)]
pub struct Lease {
    budget: Arc<MemBudget>,
    id: u64,
    held: Cell<u64>,
}

impl Lease {
    /// Takes `n` bytes, waiting for them until `deadline`; None after that.
    /// They are given back when the [`Hold`] is dropped.
    pub fn hold(&self, n: u64, deadline: &Deadline) -> Option<Hold<'_>> {
        let mut h = Hold { lease: self, n: 0 };
        h.grow(n, deadline).then_some(h)
    }

    fn acquire(&self, n: u64, deadline: &Deadline) -> bool {
        let b = &*self.budget;
        let mut s = b.lock();
        let mut queued = false;
        loop {
            // A scan that holds memory goes before those that hold none: it
            // has to finish to give it back.
            let turn = match s.waiting.front() {
                None => true,
                Some(&id) => id == self.id || self.held.get() > 0,
            };
            let mut ok = turn && s.used.saturating_add(n) <= b.size;
            if !ok && s.waiting.front().map_or(true, |&id| id == self.id) {
                s.elder.get_or_insert(self.id);
            }
            ok = ok || s.elder == Some(self.id);
            let left = deadline.left();
            if !ok && !left.is_some_and(|l| l.is_zero()) {
                if !queued {
                    queued = true;
                    s.waiting.push_back(self.id);
                }
                // (A deadline of none: woken up by whoever finishes.)
                let left = left.unwrap_or(Duration::from_secs(3600));
                s = b
                    .freed
                    .wait_timeout(s, left)
                    .unwrap_or_else(|e| e.into_inner())
                    .0;
                continue;
            }
            if queued {
                s.waiting.retain(|&id| id != self.id);
                b.freed.notify_all();
            }
            if ok {
                s.used += n;
                self.held.set(self.held.get() + n);
            }
            return ok;
        }
    }

    fn release(&self, n: u64) {
        let mut s = self.budget.lock();
        s.used -= n;
        self.held.set(self.held.get() - n);
        self.budget.freed.notify_all();
    }
}

impl Drop for Lease {
    fn drop(&mut self) {
        let mut s = self.budget.lock();
        s.used -= self.held.get();
        if s.elder == Some(self.id) {
            s.elder = None;
        }
        self.budget.freed.notify_all();
    }
}

/// Bytes taken from a [`Lease`].
#[derive(Debug)]
pub struct Hold<'a> {
    lease: &'a Lease,
    n: u64,
}

impl Hold<'_> {
    /// Takes more, so that `n` bytes are held; false when there was no room
    /// before `deadline`.
    pub fn grow(&mut self, n: u64, deadline: &Deadline) -> bool {
        if n > self.n {
            if !self.lease.acquire(n - self.n, deadline) {
                return false;
            }
            self.n = n;
        }
        true
    }
}

impl Drop for Hold<'_> {
    fn drop(&mut self) {
        self.lease.release(self.n);
    }
}

/// The default [`MemBudget`] on a machine with `system` bytes of memory: a
/// quarter of it, at least 256 MiB and at most 8 GiB.
pub fn default_scan_memory(system: u64) -> u64 {
    (system / 4).clamp(256 << 20, 8 << 30)
}

/// The memory available to the process: that of the machine or, if lower, the
/// limit of its cgroup (container). 2 GiB when unknown.
pub fn system_memory() -> u64 {
    system_memory_from(&|f| std::fs::read_to_string(f).ok())
}

fn system_memory_from(read: &dyn Fn(&str) -> Option<String>) -> u64 {
    let mut found: Vec<u64> = Vec::new();
    if let Some(info) = read("/proc/meminfo") {
        let total = info.lines().find_map(|l| l.strip_prefix("MemTotal:"));
        let kb = total.and_then(|l| l.split_whitespace().next()?.parse::<u64>().ok());
        found.extend(kb.map(|kb| kb << 10));
    }
    // "max" (none) does not parse; cgroup v1 says a huge number.
    let mut limit = |file: &str| {
        found.extend(read(file).and_then(|s| s.trim().parse::<u64>().ok()));
    };
    limit("/sys/fs/cgroup/memory.max");
    limit("/sys/fs/cgroup/memory/memory.limit_in_bytes");
    // Outside a container the process is in a cgroup further down.
    for line in read("/proc/self/cgroup").unwrap_or_default().lines() {
        let mut f = line.splitn(3, ':');
        let (Some(id), Some(kinds), Some(path)) = (f.next(), f.next(), f.next()) else {
            continue;
        };
        let (root, file) = if id == "0" && kinds.is_empty() {
            ("/sys/fs/cgroup", "memory.max")
        } else if kinds.split(',').any(|k| k == "memory") {
            ("/sys/fs/cgroup/memory", "memory.limit_in_bytes")
        } else {
            continue;
        };
        let mut dir = path.trim_end_matches('/');
        while !dir.is_empty() {
            limit(&format!("{root}{dir}/{file}"));
            dir = dir.rsplit_once('/').map_or("", |(parent, _)| parent);
        }
    }
    found
        .into_iter()
        .filter(|&n| n > 0)
        .min()
        .unwrap_or(2 << 30)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn soon() -> Deadline {
        Deadline::after(Duration::from_millis(30))
    }

    #[test]
    fn one_scan_may_exceed_the_budget() {
        let b = MemBudget::new(100);
        let (first, second, third) = (b.lease(), b.lease(), b.lease());
        let _a = first.hold(60, &soon()).unwrap();
        let _b = second.hold(30, &soon()).unwrap();
        let _c = first.hold(60, &soon()).expect("the first to wait goes on");
        assert!(second.hold(60, &soon()).is_none());
        assert!(third.hold(1, &soon()).is_none());
        assert_eq!(b.used(), 150);
        drop((_a, _b, _c));
        assert_eq!(b.used(), 0);
        drop(first);
        assert!(second.hold(500, &soon()).is_some(), "the next elder");
    }

    #[test]
    fn scans_do_not_wait_for_each_other() {
        let b = MemBudget::new(10);
        std::thread::scope(|s| {
            for i in 0..50u64 {
                let b = &b;
                s.spawn(move || {
                    let dl = Deadline::after(Duration::from_secs(20));
                    let l = b.lease();
                    let mut held = Vec::new();
                    for n in 0..4 {
                        held.push(l.hold(1 + (i + n) % 4, &dl).expect("not granted"));
                        std::thread::sleep(Duration::from_micros(200));
                    }
                });
            }
        });
        let s = b.lock();
        assert!(s.used == 0 && s.elder.is_none() && s.waiting.is_empty());
    }

    #[test]
    fn memory_of_the_machine_or_container() {
        const GIB: u64 = 1 << 30;
        let mem = (
            "/proc/meminfo",
            "MemTotal:       16777216 kB\nMemFree: 1 kB\n",
        );
        let v1 = "/sys/fs/cgroup/memory/memory.limit_in_bytes";
        let cases: [(&[(&str, &str)], u64); 6] = [
            (&[], 2 * GIB),
            (&[mem], 16 * GIB),
            (&[mem, ("/sys/fs/cgroup/memory.max", "1073741824\n")], GIB),
            (&[mem, ("/sys/fs/cgroup/memory.max", "max\n")], 16 * GIB),
            (&[mem, (v1, "9223372036854771712\n")], 16 * GIB),
            (
                &[
                    mem,
                    ("/proc/self/cgroup", "5:cpu:/x\n0::/a.slice/b.service\n"),
                    ("/sys/fs/cgroup/a.slice/b.service/memory.max", "max"),
                    ("/sys/fs/cgroup/a.slice/memory.max", "3221225472"),
                ],
                3 * GIB,
            ),
        ];
        for (files, want) in cases {
            let read = |f: &str| {
                let hit = files.iter().find(|(name, _)| *name == f);
                hit.map(|(_, s)| s.to_string())
            };
            assert_eq!(system_memory_from(&read), want, "{files:?}");
        }
    }
}
