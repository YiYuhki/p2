//! SMTP greylisting: the first delivery attempt for an unseen
//! (client IP, sender, recipient) triplet is deferred, and the triplet is
//! accepted only when it is retried after a short delay. Legitimate MTAs retry
//! and succeed; much spamware does not retry at all.
//!
//! State is kept in memory (per-instance, reset on restart). Port of the Go
//! `internal/greylist` package.

use std::collections::{BTreeSet, HashMap, HashSet, VecDeque};
use std::net::IpAddr;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

struct Entry {
    first: Instant,
    last: Instant,
    passed: bool,
}

/// Tracks triplets. Construct with [`Greylist::new`].
pub struct Greylist {
    delay: Duration,
    expiry: Duration,
    // `now` is injectable for tests; it maps a logical clock to Instant-like
    // ordering via a base Instant plus elapsed nanoseconds.
    clock: Box<dyn Fn() -> Instant + Send + Sync>,
    seen: Mutex<State>,
    max_entries: usize,
    max_pending_per_ip: usize,
    max_pending_per_net: usize,
}

/// Pending (not yet passed) triplets of one network.
#[derive(Default)]
struct Net {
    count: usize,
    /// Keys inserted as pending, oldest first. Lazily cleaned: an entry
    /// that passed or was removed stays here until popped or compacted.
    keys: VecDeque<Arc<str>>,
}

#[derive(Default)]
struct State {
    entries: HashMap<Arc<str>, Entry>,
    /// Not-yet-passed entries per client IP key (bounds one client's share).
    pending: HashMap<String, usize>,
    /// Not-yet-passed entries per network (IPv4 /24, IPv6 /64), bounding
    /// what many addresses of one network can hold together.
    nets: HashMap<String, Net>,
    /// (pending count, network) for every network with pending entries:
    /// a full table evicts from the network holding the most.
    by_count: BTreeSet<(usize, String)>,
}

impl State {
    fn is_live_pending(&self, k: &str) -> bool {
        self.entries.get(k).is_some_and(|e| !e.passed)
    }

    fn net_count(&self, net: &str) -> usize {
        self.nets.get(net).map(|n| n.count).unwrap_or(0)
    }

    fn set_net_count(&mut self, net: &str, old: usize, new: usize) {
        if old > 0 {
            self.by_count.remove(&(old, net.to_string()));
        }
        if new > 0 {
            self.by_count.insert((new, net.to_string()));
        }
    }

    fn add_pending(&mut self, ip: &str, net: &str, key: Arc<str>) {
        *self.pending.entry(ip.to_string()).or_insert(0) += 1;
        let old = self.net_count(net);
        let n = self.nets.entry(net.to_string()).or_default();
        n.count += 1;
        n.keys.push_back(key);
        if n.keys.len() > 2 * n.count + 64 {
            // Compact stale keys (entries that passed, expired or were
            // evicted); amortized O(1) per insert.
            let mut keys = std::mem::take(&mut n.keys);
            let mut seen = HashSet::new();
            keys.retain(|k| {
                self.entries.get(k).is_some_and(|e| !e.passed) && seen.insert(k.clone())
            });
            if let Some(n) = self.nets.get_mut(net) {
                n.keys = keys;
            }
        }
        self.set_net_count(net, old, old + 1);
    }

    /// One pending entry of `ip` (in `net`) passed or was removed.
    fn dec_pending(&mut self, ip: &str, net: &str) {
        if let Some(c) = self.pending.get_mut(ip) {
            *c = c.saturating_sub(1);
            if *c == 0 {
                self.pending.remove(ip);
            }
        }
        let old = self.net_count(net);
        if old == 0 {
            return;
        }
        if old == 1 {
            self.nets.remove(net);
        } else if let Some(n) = self.nets.get_mut(net) {
            n.count -= 1;
        }
        self.set_net_count(net, old, old - 1);
    }

    fn remove_entry(&mut self, k: &str) {
        if let Some(old) = self.entries.remove(k) {
            if !old.passed {
                let ip = ip_of_key(k).to_string();
                self.dec_pending(&ip, &net_of(&ip));
            }
        }
    }

    /// Frees one slot: the oldest pending entry of the network with the
    /// most pending entries (a flood evicts itself, not other senders'
    /// pending triplets); with nothing pending, any entry.
    fn evict_one(&mut self) {
        while let Some((_, net)) = self.by_count.last().cloned() {
            let victim = self.nets.get_mut(&net).and_then(|n| n.keys.pop_front());
            match victim {
                Some(k) if self.is_live_pending(&k) && net_of(ip_of_key(&k)) == net => {
                    self.remove_entry(&k);
                    return;
                }
                Some(_) => continue,
                None => {
                    // Count without keys (cannot happen): drop the network's
                    // accounting rather than loop.
                    let old = self.net_count(&net);
                    self.nets.remove(&net);
                    self.set_net_count(&net, old, 0);
                }
            }
        }
        if let Some(victim) = self.entries.keys().next().cloned() {
            self.remove_entry(&victim);
        }
    }
}

/// Unpassed triplets one client IP (or /64) may have outstanding.
pub const DEFAULT_MAX_PENDING_PER_IP: usize = 2_000;

/// Unpassed triplets all clients of one network (IPv4 /24, IPv6 /64) may
/// have outstanding together.
pub const DEFAULT_MAX_PENDING_PER_NET: usize = 4_000;

/// Default cap on tracked triplets (bounds memory under a flood of unique
/// senders/recipients).
pub const DEFAULT_MAX_ENTRIES: usize = 1_000_000;
/// Longest sender/recipient stored in a key (RFC 5321 paths are <= 256).
const MAX_PART_LEN: usize = 320;

/// The client-IP part of a triplet key.
fn ip_of_key(k: &str) -> &str {
    k.split('\0').next().unwrap_or("")
}

/// The network an IP key belongs to: IPv4 /24, IPv6 /64 (the key may
/// already be a "/64" bucket); anything unparsable is its own network.
fn net_of(ip: &str) -> String {
    let addr = ip.split('/').next().unwrap_or(ip);
    match addr.parse::<IpAddr>().map(|a| a.to_canonical()) {
        Ok(IpAddr::V4(v4)) => {
            let o = v4.octets();
            format!("{}.{}.{}.0/24", o[0], o[1], o[2])
        }
        Ok(IpAddr::V6(v6)) => {
            let n = std::net::Ipv6Addr::from(u128::from(v6) & (u128::MAX << 64));
            format!("{n}/64")
        }
        Err(_) => ip.to_string(),
    }
}

impl Greylist {
    /// `delay` is the minimum wait before a retry is accepted (<=0 -> 1m);
    /// `expiry` is how long state is retained (<=0 -> 36h).
    pub fn new(delay: Duration, expiry: Duration) -> Self {
        let delay = if delay.is_zero() {
            Duration::from_secs(60)
        } else {
            delay
        };
        let expiry = if expiry.is_zero() {
            Duration::from_secs(36 * 3600)
        } else {
            expiry
        };
        Greylist {
            delay,
            expiry,
            clock: Box::new(Instant::now),
            seen: Mutex::new(State::default()),
            max_entries: DEFAULT_MAX_ENTRIES,
            max_pending_per_ip: DEFAULT_MAX_PENDING_PER_IP,
            max_pending_per_net: DEFAULT_MAX_PENDING_PER_NET,
        }
    }

    /// Caps the number of tracked triplets (0 -> [`DEFAULT_MAX_ENTRIES`]).
    /// When full, an existing entry is evicted for each new triplet; never
    /// fails open.
    pub fn with_max_entries(mut self, max: usize) -> Self {
        self.max_entries = if max == 0 { DEFAULT_MAX_ENTRIES } else { max };
        self
    }

    /// Caps unpassed triplets per client IP key (0 -> default).
    pub fn with_max_pending_per_ip(mut self, max: usize) -> Self {
        self.max_pending_per_ip = if max == 0 {
            DEFAULT_MAX_PENDING_PER_IP
        } else {
            max
        };
        self
    }

    /// Caps unpassed triplets per network, IPv4 /24 or IPv6 /64
    /// (0 -> [`DEFAULT_MAX_PENDING_PER_NET`]).
    pub fn with_max_pending_per_net(mut self, max: usize) -> Self {
        self.max_pending_per_net = if max == 0 {
            DEFAULT_MAX_PENDING_PER_NET
        } else {
            max
        };
        self
    }

    /// Replace the clock (tests only).
    pub fn with_clock(mut self, clock: Box<dyn Fn() -> Instant + Send + Sync>) -> Self {
        self.clock = clock;
        self
    }

    fn key(ip: &str, from: &str, to: &str) -> String {
        format!("{}\0{}\0{}", truncate(ip), truncate(from), truncate(to)).to_lowercase()
    }

    /// Records a delivery attempt and reports whether it may proceed now. The
    /// first attempt (and any retry sooner than `delay`) returns false — the
    /// caller should defer with a 4xx. Once the delay has elapsed the triplet
    /// passes and keeps passing until it expires.
    pub fn allow(&self, ip: &str, from: &str, to: &str) -> bool {
        let now = (self.clock)();
        let k = Self::key(ip, from, to);
        let ipk = ip_of_key(&k).to_string();
        let net = net_of(&ipk);
        let mut st = self.seen.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(e) = st.entries.get_mut(k.as_str()) {
            if e.passed {
                e.last = now;
                return true;
            }
            if now.duration_since(e.first) >= self.delay {
                e.passed = true;
                e.last = now;
                st.dec_pending(&ipk, &net);
                return true;
            }
            return false;
        }
        // New triplet. A client (or its network) over its pending quota is
        // simply deferred without being recorded (fail closed: it cannot
        // crowd others out of the table); it is recorded on a later retry,
        // once earlier triplets have passed.
        if st.pending.get(&ipk).copied().unwrap_or(0) >= self.max_pending_per_ip
            || st.net_count(&net) >= self.max_pending_per_net
        {
            return false;
        }
        if st.entries.len() >= self.max_entries {
            // Evict one entry instead of failing open.
            st.evict_one();
        }
        let k: Arc<str> = Arc::from(k);
        st.entries.insert(
            k.clone(),
            Entry {
                first: now,
                last: now,
                passed: false,
            },
        );
        st.add_pending(&ipk, &net, k);
        false
    }

    pub fn sweep(&self) {
        let now = (self.clock)();
        let mut st = self.seen.lock().unwrap_or_else(|e| e.into_inner());
        let expiry = self.expiry;
        let mut dropped: Vec<String> = Vec::new();
        st.entries.retain(|k, e| {
            let reference = if e.passed { e.last } else { e.first };
            let keep = now.duration_since(reference) <= expiry;
            if !keep && !e.passed {
                dropped.push(ip_of_key(k).to_string());
            }
            keep
        });
        for ip in dropped {
            let net = net_of(&ip);
            st.dec_pending(&ip, &net);
        }
    }

    /// Number of tracked triplets (tests/metrics).
    pub fn len(&self) -> usize {
        self.seen
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .entries
            .len()
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }
}

/// Truncates to at most [`MAX_PART_LEN`] bytes on a char boundary.
fn truncate(s: &str) -> &str {
    if s.len() <= MAX_PART_LEN {
        return s;
    }
    let mut end = MAX_PART_LEN;
    while !s.is_char_boundary(end) {
        end -= 1;
    }
    &s[..end]
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicU64, Ordering};
    use std::sync::Arc;

    // A controllable clock built on a base Instant + an atomic nanosecond offset.
    fn clock() -> (Arc<AtomicU64>, Box<dyn Fn() -> Instant + Send + Sync>) {
        let base = Instant::now();
        let off = Arc::new(AtomicU64::new(0));
        let o = off.clone();
        let f = Box::new(move || base + Duration::from_nanos(o.load(Ordering::SeqCst)));
        (off, f)
    }

    #[test]
    fn defer_then_allow_after_delay() {
        let (off, f) = clock();
        let g = Greylist::new(Duration::from_secs(60), Duration::from_secs(3600)).with_clock(f);
        assert!(!g.allow("192.0.2.1", "a@ext", "b@us"), "first deferred");
        off.store(30_000_000_000, Ordering::SeqCst); // +30s
        assert!(
            !g.allow("192.0.2.1", "a@ext", "b@us"),
            "retry within delay deferred"
        );
        off.store(61_000_000_000, Ordering::SeqCst); // +61s
        assert!(
            g.allow("192.0.2.1", "a@ext", "b@us"),
            "retry after delay passes"
        );
        assert!(
            g.allow("192.0.2.1", "a@ext", "b@us"),
            "passed keeps passing"
        );
    }

    #[test]
    fn triplets_independent() {
        let (_off, f) = clock();
        let g = Greylist::new(Duration::from_secs(60), Duration::from_secs(3600)).with_clock(f);
        g.allow("192.0.2.1", "a@ext", "b@us");
        assert!(
            !g.allow("192.0.2.1", "a@ext", "c@us"),
            "different rcpt is its own triplet"
        );
        assert_eq!(g.len(), 2);
    }

    #[test]
    fn sweep_expires() {
        let (off, f) = clock();
        let g = Greylist::new(Duration::from_secs(60), Duration::from_secs(3600)).with_clock(f);
        g.allow("192.0.2.1", "a@ext", "b@us");
        off.store(2 * 3600 * 1_000_000_000, Ordering::SeqCst); // +2h
        g.sweep();
        assert_eq!(g.len(), 0);
    }

    #[test]
    fn bounded_entries_evict_never_fail_open() {
        let (_off, f) = clock();
        let g = Greylist::new(Duration::from_secs(60), Duration::from_secs(3600))
            .with_clock(f)
            .with_max_entries(2);
        assert!(!g.allow("192.0.2.1", "a@ext", "b@us"));
        assert!(!g.allow("192.0.2.2", "a@ext", "c@us"));
        assert!(
            !g.allow("192.0.2.3", "a@ext", "d@us"),
            "full: still deferred"
        );
        assert_eq!(g.len(), 2, "evicted one to make room");
    }

    #[test]
    fn per_ip_pending_quota() {
        let (_off, f) = clock();
        let g = Greylist::new(Duration::from_secs(60), Duration::from_secs(3600))
            .with_clock(f)
            .with_max_pending_per_ip(3);
        for i in 0..10 {
            assert!(!g.allow("192.0.2.9", "a@ext", &format!("r{i}@us")));
        }
        assert_eq!(g.len(), 3, "one client cannot fill the table");
        assert!(!g.allow("198.51.100.1", "x@ext", "y@us"));
        assert_eq!(g.len(), 4, "other clients unaffected");
    }

    /// Many addresses of a few networks (one IPv6 /64, twenty IPv4 /24s)
    /// flood the table: each network is capped, and a full table evicts
    /// from the network with the most pending entries, so legitimate
    /// senders' pending triplets survive and pass on retry.
    #[test]
    fn network_flood_does_not_evict_legitimate_pending() {
        let (off, f) = clock();
        let g = Greylist::new(Duration::from_secs(60), Duration::from_secs(3600))
            .with_clock(f)
            .with_max_entries(3_000)
            .with_max_pending_per_ip(2_000)
            .with_max_pending_per_net(1_000);
        let legit: Vec<String> = (0..100)
            .map(|i| format!("198.{}.{}.7", 18 + i % 2, i))
            .collect();
        for ip in &legit {
            assert!(!g.allow(ip, "news@partner.example", "u@us"));
        }
        // 5000 addresses in one /64.
        for i in 0..5_000u32 {
            let ip = format!("2001:db8:1:2:{:x}:{:x}::1", i >> 8, i & 0xff);
            assert!(!g.allow(&ip, "spam@x", &format!("r{i}@us")));
        }
        // 20 /24s, every address sending many triplets.
        for n in 0..20u32 {
            for h in 0..256u32 {
                for r in 0..4u32 {
                    let ip = format!("203.{n}.0.{h}");
                    assert!(!g.allow(&ip, "spam@x", &format!("r{r}@us")));
                }
            }
        }
        assert!(g.len() <= 3_000);
        {
            let st = g.seen.lock().unwrap();
            assert!(st.nets.values().all(|n| n.count <= 1_000));
            assert!(
                st.net_count("2001:db8:1:2::/64") > 0,
                "the /64 was recorded"
            );
        }
        off.store(61_000_000_000, Ordering::SeqCst);
        let passed = legit
            .iter()
            .filter(|ip| g.allow(ip, "news@partner.example", "u@us"))
            .count();
        assert_eq!(passed, 100, "legitimate senders pass on retry");
    }

    /// One legitimate IP sending to more recipients than its quotas drains
    /// over successive retries: deferred-but-unrecorded triplets are
    /// recorded once earlier ones have passed.
    #[test]
    fn large_send_from_one_ip_drains_over_retries() {
        let (off, f) = clock();
        let g = Greylist::new(Duration::from_secs(60), Duration::from_secs(3600))
            .with_clock(f)
            .with_max_pending_per_ip(50)
            .with_max_pending_per_net(80);
        let rcpts: Vec<String> = (0..200).map(|i| format!("r{i}@us")).collect();
        let mut passed = vec![false; rcpts.len()];
        let mut rounds = 0;
        while passed.iter().any(|p| !p) {
            rounds += 1;
            assert!(rounds <= 6, "did not drain");
            for (i, r) in rcpts.iter().enumerate() {
                if !passed[i] {
                    passed[i] = g.allow("192.0.2.50", "big@partner", r);
                }
            }
            off.fetch_add(61_000_000_000, Ordering::SeqCst);
        }
        assert_eq!(rounds, 5, "50 recorded per round, passing on the next");
        let st = g.seen.lock().unwrap();
        assert!(st.pending.is_empty() && st.nets.is_empty() && st.by_count.is_empty());
    }

    #[test]
    fn sweep_and_pass_keep_network_accounting() {
        let (off, f) = clock();
        let g = Greylist::new(Duration::from_secs(60), Duration::from_secs(3600))
            .with_clock(f)
            .with_max_pending_per_net(2);
        assert!(!g.allow("192.0.2.1", "a@x", "b@us"));
        assert!(!g.allow("192.0.2.2", "a@x", "b@us"));
        assert!(!g.allow("192.0.2.3", "a@x", "b@us"), "network cap");
        assert_eq!(g.len(), 2, "over the cap: not recorded");
        assert!(!g.allow("198.51.100.1", "a@x", "b@us"), "other network");
        assert_eq!(g.len(), 3);
        off.store(2 * 3600 * 1_000_000_000, Ordering::SeqCst);
        g.sweep();
        let st = g.seen.lock().unwrap();
        assert!(st.entries.is_empty() && st.nets.is_empty() && st.by_count.is_empty());
        assert!(st.pending.is_empty());
    }

    #[test]
    fn long_keys_truncated() {
        let (_off, f) = clock();
        let g = Greylist::new(Duration::from_secs(60), Duration::from_secs(3600)).with_clock(f);
        let long = "é".repeat(10_000);
        g.allow("192.0.2.1", &long, &long);
        let seen = g.seen.lock().unwrap();
        assert!(seen.entries.keys().all(|k| k.len() <= 3 * MAX_PART_LEN + 2));
    }
}
