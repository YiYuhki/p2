//! A process-wide limit on the decompressed data all scans hold in memory
//! together (weighted by size). The limits of one message
//! ([`super::extract::Limits`]) do not add up to one: twenty messages of 1 MB
//! may each hold hundreds of MB.
//!
//! - What a scan holds up to [`SMALL`] comes from a reserve of its own and is
//!   there at once: ordinary mail never waits for the large scans.
//! - The rest waits its turn. The scans of one sender hold at most half of the
//!   budget while others wait, and of those who wait, the sender holding the
//!   least goes first; so one sender's scans wait for each other, not the
//!   others for them.
//! - A scan takes memory piece by piece as it unpacks (nested archives), so
//!   scans that each hold some and wait for more could wait for each other
//!   forever. One of the waiting scans is therefore let through whatever is in
//!   use (the elder); it finishes, and the next one takes its place.
//!
//! The memory in use is thus at most the reserve, the budget and what one
//! message may take.

use std::collections::{HashMap, HashSet};
use std::sync::{Arc, Condvar, Mutex, MutexGuard};
use std::time::Duration;

use super::extract::Deadline;

/// What a scan may hold without waiting.
pub const SMALL: u64 = 16 << 20;
/// What all scans together may hold that way: about as many as run at a time.
const RESERVE: u64 = 64 * SMALL;

#[derive(Debug, Default)]
struct State {
    /// Bytes in use of the budget, and of the reserve.
    used: u64,
    reserve: u64,
    elder: Option<u64>,
    scans: HashMap<u64, Scan>,
    /// Bytes of the budget each sender holds.
    senders: HashMap<String, u64>,
    /// Requests in order.
    waiting: Vec<Waiting>,
    next_id: u64,
}

#[derive(Debug)]
struct Scan {
    sender: String,
    held: u64,
    /// Of the reserve.
    small: u64,
}

#[derive(Debug)]
struct Waiting {
    request: u64,
    scan: u64,
    n: u64,
}

impl State {
    fn id(&mut self) -> u64 {
        self.next_id += 1;
        self.next_id
    }

    /// The request that is served next, if there is room for it.
    fn next(&mut self, size: u64) -> Option<u64> {
        let of = |w: &Waiting| {
            let scan = self.scans.get(&w.scan);
            let sender = scan.map_or("", |s| s.sender.as_str());
            let held = scan.map_or(0, |s| s.held);
            (sender, held, self.senders.get(sender).copied().unwrap_or(0))
        };
        // (More of a sender only matters when there are others.)
        let shared = self.waiting.iter().map(|w| of(w).0);
        let shared = shared.collect::<HashSet<_>>().len() > 1;
        let fits = |w: &&Waiting| {
            self.elder == Some(w.scan)
                || self.used.saturating_add(w.n) <= size
                    && (!shared || of(w).2.saturating_add(w.n) <= size / 2)
        };
        // Of one sender, a scan that holds memory goes before those that hold
        // none: it has to finish to give it back.
        let order = |w: &&Waiting| {
            let (_, held, sender) = of(w);
            (sender, held == 0, w.request)
        };
        if let Some(w) = self.waiting.iter().filter(fits).min_by_key(order) {
            return Some(w.request);
        }
        if self.elder.is_none() {
            let w = self.waiting.iter().min_by_key(order)?;
            let (scan, request) = (w.scan, w.request);
            self.elder = Some(scan);
            return Some(request);
        }
        None
    }

    fn take(&mut self, id: u64, n: u64) {
        if let Some(s) = self.scans.get_mut(&id) {
            s.held += n;
            self.used += n;
            *self.senders.entry(s.sender.clone()).or_default() += n;
        }
    }

    fn give(&mut self, id: u64, held: u64, small: u64) {
        let Some(s) = self.scans.get_mut(&id) else {
            return;
        };
        s.held -= held;
        s.small -= small;
        self.used -= held;
        self.reserve -= small;
        if let Some(n) = self.senders.get_mut(&s.sender) {
            *n -= held;
            if *n == 0 {
                self.senders.remove(&s.sender);
            }
        }
    }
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

    /// What one scan of a mail from `sender` holds; given back when it is
    /// dropped.
    pub fn lease(self: &Arc<Self>, sender: &str) -> Lease {
        let mut s = self.lock();
        let id = s.id();
        let scan = Scan {
            sender: sender.to_string(),
            held: 0,
            small: 0,
        };
        s.scans.insert(id, scan);
        Lease {
            id,
            budget: self.clone(),
        }
    }

    /// Bytes in use.
    pub fn used(&self) -> u64 {
        let s = self.lock();
        s.used + s.reserve
    }
}

/// The memory one scan holds of a [`MemBudget`].
#[derive(Debug)]
pub struct Lease {
    budget: Arc<MemBudget>,
    id: u64,
}

impl Lease {
    /// Whose mail is scanned.
    pub fn sender(&self) -> String {
        let s = self.budget.lock();
        let scan = s.scans.get(&self.id);
        scan.map_or_else(String::new, |s| s.sender.clone())
    }

    /// Takes `n` bytes, waiting for them until `deadline`; None after that.
    /// They are given back when the [`Hold`] is dropped.
    pub fn hold(&self, n: u64, deadline: &Deadline) -> Option<Hold<'_>> {
        let mut h = Hold {
            lease: self,
            held: 0,
            small: 0,
        };
        h.grow(n, deadline).then_some(h)
    }

    /// Takes `n` bytes of the reserve if they are there.
    fn small(&self, n: u64) -> bool {
        let s = &mut *self.budget.lock();
        let Some(scan) = s.scans.get_mut(&self.id) else {
            return false;
        };
        let ok = scan.small.saturating_add(n) <= SMALL && s.reserve + n <= RESERVE;
        if ok {
            scan.small += n;
            s.reserve += n;
        }
        ok
    }

    fn acquire(&self, n: u64, deadline: &Deadline) -> bool {
        let b = &*self.budget;
        let mut s = b.lock();
        let request = s.id();
        let scan = self.id;
        s.waiting.push(Waiting { request, scan, n });
        loop {
            let ok = s.next(b.size) == Some(request);
            let left = deadline.left();
            if ok || left.is_some_and(|l| l.is_zero()) {
                s.waiting.retain(|w| w.request != request);
                if ok {
                    s.take(scan, n);
                }
                b.freed.notify_all();
                return ok;
            }
            // (A deadline of none: woken up by whoever finishes.)
            let left = left.unwrap_or(Duration::from_secs(3600));
            let woken = b.freed.wait_timeout(s, left);
            s = woken.unwrap_or_else(|e| e.into_inner()).0;
        }
    }
}

impl Drop for Lease {
    fn drop(&mut self) {
        let mut s = self.budget.lock();
        if let Some((held, small)) = s.scans.get(&self.id).map(|s| (s.held, s.small)) {
            s.give(self.id, held, small);
        }
        s.scans.remove(&self.id);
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
    /// Of the budget, and of the reserve.
    held: u64,
    small: u64,
}

impl Hold<'_> {
    /// Takes more, so that `n` bytes are held; false when there was no room
    /// before `deadline`.
    pub fn grow(&mut self, n: u64, deadline: &Deadline) -> bool {
        let more = n.saturating_sub(self.held + self.small);
        if more == 0 {
            return true;
        }
        if self.lease.small(more) {
            self.small += more;
            return true;
        }
        let ok = self.lease.acquire(more, deadline);
        if ok {
            self.held += more;
        }
        ok
    }
}

impl Drop for Hold<'_> {
    fn drop(&mut self) {
        let b = &self.lease.budget;
        b.lock().give(self.lease.id, self.held, self.small);
        b.freed.notify_all();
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

    const M: u64 = 1 << 20;

    #[test]
    fn one_scan_may_exceed_the_budget() {
        let b = MemBudget::new(100 * M);
        let (first, second, third) = (b.lease("a"), b.lease("a"), b.lease("a"));
        let _a = first.hold(60 * M, &soon()).unwrap();
        let _b = second.hold(30 * M, &soon()).unwrap();
        let _c = first
            .hold(60 * M, &soon())
            .expect("the first to wait goes on");
        assert!(second.hold(60 * M, &soon()).is_none());
        assert!(third.hold(20 * M, &soon()).is_none());
        assert_eq!(b.used(), 150 * M);
        drop((_a, _b, _c));
        assert_eq!(b.used(), 0);
        drop(first);
        assert!(second.hold(500 * M, &soon()).is_some(), "the next elder");
    }

    #[test]
    fn small_scans_do_not_wait() {
        let b = MemBudget::new(100 * M);
        let big = b.lease("a");
        let _all = big.hold(300 * M, &soon()).unwrap();
        let small = b.lease("b");
        let _one = small.hold(10 * M, &soon()).expect("from the reserve");
        let _two = small.hold(6 * M, &soon()).expect("from the reserve");
        assert!(small.hold(1, &soon()).is_none());
        assert_eq!(b.used(), 316 * M);
    }

    /// One sender's scans leave room for another's, which does not wait
    /// behind them.
    #[test]
    fn senders_share() {
        let b = MemBudget::new(100 * M);
        let wait = || Deadline::after(Duration::from_secs(20));
        let greedy: Vec<_> = (0..8).map(|_| b.lease("a")).collect();
        let _first = greedy[0].hold(40 * M, &soon()).unwrap();
        let _elder = greedy[1].hold(70 * M, &soon()).unwrap();
        let other = b.lease("b");
        std::thread::scope(|s| {
            let (order, got) = std::sync::mpsc::channel();
            for l in &greedy[2..] {
                let order = order.clone();
                s.spawn(move || {
                    let h = l.hold(40 * M, &wait());
                    order.send("a").unwrap();
                    std::thread::sleep(Duration::from_millis(20));
                    drop(h.expect("not granted"));
                });
            }
            std::thread::sleep(Duration::from_millis(50));
            let o = &other;
            s.spawn(move || {
                let h = o.hold(40 * M, &wait());
                order.send("b").unwrap();
                drop(h.expect("not granted"));
            });
            std::thread::sleep(Duration::from_millis(50));
            drop((_first, _elder));
            let first: Vec<_> = got.iter().take(7).collect();
            let at = first.iter().position(|&s| s == "b");
            assert!(at < Some(3), "{first:?}");
        });
    }

    #[test]
    fn scans_do_not_wait_for_each_other() {
        let b = MemBudget::new(100 * M);
        std::thread::scope(|s| {
            for i in 0..50u64 {
                let b = &b;
                s.spawn(move || {
                    let dl = Deadline::after(Duration::from_secs(20));
                    let l = b.lease(["a", "b", "c"][i as usize % 3]);
                    let mut held = Vec::new();
                    for n in 0..4 {
                        let n = (17 + (i + n) % 4 * 10) * M;
                        held.push(l.hold(n, &dl).expect("not granted"));
                        std::thread::sleep(Duration::from_micros(200));
                    }
                });
            }
        });
        let s = b.lock();
        assert!(s.used == 0 && s.reserve == 0 && s.elder.is_none());
        assert!(s.waiting.is_empty() && s.senders.is_empty() && s.scans.is_empty());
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
