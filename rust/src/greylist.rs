//! SMTP greylisting: the first delivery attempt for an unseen
//! (client IP, sender, recipient) triplet is deferred, and the triplet is
//! accepted only when it is retried after a short delay. Legitimate MTAs retry
//! and succeed; much spamware does not retry at all.
//!
//! State is kept in memory (per-instance, reset on restart). Port of the Go
//! `internal/greylist` package.

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::net::IpAddr;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

struct Entry {
    first: Instant,
    last: Instant,
    passed: bool,
    /// Order stamp: insertion order while pending (oldest evicted first),
    /// last use once passed (LRU).
    seq: u64,
}

/// Tracks triplets. Construct with [`Greylist::new`].
///
/// Bounds (all fail closed — a new triplet is deferred, never passed):
/// 1. per client IP key (IPv6 keyed by /64): at `max_pending_per_ip`
///    pending entries a new triplet from it is deferred without being
///    recorded;
/// 2. per network (IPv4 /24, IPv6 /64): at `max_pending_per_net` the
///    oldest pending entry of the network's IP with the most pending
///    entries is evicted and the new triplet recorded, so a few flooding
///    addresses cannot lock a neighbour with few entries out;
/// 3. pending entries never retried expire after
///    `min(expiry, max(4h, 4 x delay))`; passed entries after `expiry`
///    from their last use;
/// 4. a full table evicts from the network with the most pending entries
///    (its largest IP, oldest entry first);
/// 5. passed entries are capped at 80% of `max_entries` (LRU by last use),
///    so pending capacity always exists for first-time senders.
pub struct Greylist {
    delay: Duration,
    expiry: Duration,
    pending_expiry: Duration,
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
    /// (pending count, IP key) of each IP of the network with pending
    /// entries: the last one is the IP holding the most.
    by_ip: BTreeSet<(usize, String)>,
}

#[derive(Default)]
struct State {
    entries: HashMap<Arc<str>, Entry>,
    /// Pending entries per client IP key, by `seq` (oldest first).
    ips: HashMap<String, BTreeMap<u64, Arc<str>>>,
    /// Pending entries per network (IPv4 /24, IPv6 /64).
    nets: HashMap<String, Net>,
    /// (pending count, network) for every network with pending entries.
    by_count: BTreeSet<(usize, String)>,
    /// Passed entries by last use (oldest first).
    passed: BTreeMap<u64, Arc<str>>,
    seq: u64,
}

impl State {
    fn next_seq(&mut self) -> u64 {
        self.seq += 1;
        self.seq
    }

    fn ip_count(&self, ip: &str) -> usize {
        self.ips.get(ip).map_or(0, |m| m.len())
    }

    fn net_count(&self, net: &str) -> usize {
        self.nets.get(net).map_or(0, |n| n.count)
    }

    /// Moves `ip`'s count (in `net`) from `old` to `new` (pending entries
    /// of that IP) and the network's count by the same step.
    fn reindex(&mut self, ip: &str, net: &str, old: usize, new: usize) {
        let n = self.nets.entry(net.to_string()).or_default();
        if old > 0 {
            n.by_ip.remove(&(old, ip.to_string()));
        }
        if new > 0 {
            n.by_ip.insert((new, ip.to_string()));
        }
        let net_old = n.count;
        let net_new = net_old + new - old;
        n.count = net_new;
        if net_new == 0 {
            self.nets.remove(net);
        }
        if net_old > 0 {
            self.by_count.remove(&(net_old, net.to_string()));
        }
        if net_new > 0 {
            self.by_count.insert((net_new, net.to_string()));
        }
    }

    fn add_pending(&mut self, ip: &str, net: &str, seq: u64, key: Arc<str>) {
        let m = self.ips.entry(ip.to_string()).or_default();
        m.insert(seq, key);
        let new = m.len();
        self.reindex(ip, net, new - 1, new);
    }

    fn remove_pending(&mut self, ip: &str, net: &str, seq: u64) {
        let Some(m) = self.ips.get_mut(ip) else {
            return;
        };
        if m.remove(&seq).is_none() {
            return;
        }
        let new = m.len();
        if new == 0 {
            self.ips.remove(ip);
        }
        self.reindex(ip, net, new + 1, new);
    }

    fn remove_entry(&mut self, k: &str) {
        let Some(old) = self.entries.remove(k) else {
            return;
        };
        if old.passed {
            self.passed.remove(&old.seq);
        } else {
            let ip = ip_of_key(k);
            self.remove_pending(ip, &net_of(ip), old.seq);
        }
    }

    /// Evicts the oldest pending entry of the IP with the most pending
    /// entries in `net`. Returns false when `net` has none.
    fn evict_in_net(&mut self, net: &str) -> bool {
        let victim = self
            .nets
            .get(net)
            .and_then(|n| n.by_ip.last())
            .and_then(|(_, ip)| self.ips.get(ip))
            .and_then(|m| m.values().next().cloned());
        match victim {
            Some(k) => {
                self.remove_entry(&k);
                true
            }
            None => false,
        }
    }

    /// Frees one slot of a full table: from the network with the most
    /// pending entries (a flood evicts itself, not other senders' pending
    /// triplets); with nothing pending, the least recently used passed one.
    fn evict_one(&mut self) -> bool {
        if let Some((_, net)) = self.by_count.last().cloned() {
            if self.evict_in_net(&net) {
                return true;
            }
        }
        match self.passed.values().next().cloned() {
            Some(k) => {
                self.remove_entry(&k);
                true
            }
            None => false,
        }
    }
}

/// Unpassed triplets one client IP (or /64) may have outstanding.
pub const DEFAULT_MAX_PENDING_PER_IP: usize = 200;

/// Unpassed triplets all clients of one network (IPv4 /24, IPv6 /64) may
/// have outstanding together; at the cap the network's largest IP gives
/// way.
pub const DEFAULT_MAX_PENDING_PER_NET: usize = 1_000;

/// Default cap on tracked triplets (bounds memory under a flood of unique
/// senders/recipients).
pub const DEFAULT_MAX_ENTRIES: usize = 200_000;
/// Longest sender/recipient stored in a key (RFC 5321 paths are <= 256).
const MAX_PART_LEN: usize = 320;
/// Floor of the never-retried pending expiry.
const MIN_PENDING_EXPIRY: Duration = Duration::from_secs(4 * 3600);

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
    /// `expiry` is how long passed state is retained after its last use
    /// (<=0 -> 36h). Never-retried pending entries expire sooner, after
    /// `min(expiry, max(4h, 4 x delay))`.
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
            pending_expiry: expiry.min(MIN_PENDING_EXPIRY.max(delay.saturating_mul(4))),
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

    /// Passed entries kept at most (80% of the table, at least one).
    fn max_passed(&self) -> usize {
        (self.max_entries.saturating_mul(4) / 5).max(1)
    }

    fn expired(&self, e: &Entry, now: Instant) -> bool {
        if e.passed {
            now.duration_since(e.last) > self.expiry
        } else {
            now.duration_since(e.first) > self.pending_expiry
        }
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
        if let Some((key, e)) = st.entries.get_key_value(k.as_str()) {
            let (key, passed, seq, first) = (key.clone(), e.passed, e.seq, e.first);
            if self.expired(e, now) {
                // Not swept yet: treat as unseen.
                st.remove_entry(&key);
            } else if passed {
                let new = st.next_seq();
                st.passed.remove(&seq);
                st.passed.insert(new, key.clone());
                if let Some(e) = st.entries.get_mut(&key) {
                    e.last = now;
                    e.seq = new;
                }
                return true;
            } else if now.duration_since(first) >= self.delay {
                st.remove_pending(&ipk, &net, seq);
                let new = st.next_seq();
                st.passed.insert(new, key.clone());
                if let Some(e) = st.entries.get_mut(&key) {
                    e.passed = true;
                    e.last = now;
                    e.seq = new;
                }
                // Keep pending capacity: the least recently used passed
                // entries give way (never the one that just passed).
                while st.passed.len() > self.max_passed() {
                    match st.passed.values().next().cloned() {
                        Some(v) => st.remove_entry(&v),
                        None => break,
                    }
                }
                return true;
            } else {
                return false;
            }
        }
        // New triplet. A client over its own pending quota is deferred
        // without being recorded (it cannot crowd others out); it is
        // recorded on a later retry, once earlier triplets have passed or
        // expired.
        if st.ip_count(&ipk) >= self.max_pending_per_ip {
            return false;
        }
        // A full network makes its largest IP give way, so a neighbour
        // with few pending entries is always recorded.
        if st.net_count(&net) >= self.max_pending_per_net {
            st.evict_in_net(&net);
        }
        while st.entries.len() >= self.max_entries {
            // Evict instead of failing open.
            if !st.evict_one() {
                break;
            }
        }
        let k: Arc<str> = Arc::from(k);
        let seq = st.next_seq();
        st.entries.insert(
            k.clone(),
            Entry {
                first: now,
                last: now,
                passed: false,
                seq,
            },
        );
        st.add_pending(&ipk, &net, seq, k);
        false
    }

    pub fn sweep(&self) {
        let now = (self.clock)();
        let mut st = self.seen.lock().unwrap_or_else(|e| e.into_inner());
        let dead: Vec<Arc<str>> = st
            .entries
            .iter()
            .filter(|(_, e)| self.expired(e, now))
            .map(|(k, _)| k.clone())
            .collect();
        for k in dead {
            st.remove_entry(&k);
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

    const SEC: u64 = 1_000_000_000;

    // A controllable clock built on a base Instant + an atomic nanosecond offset.
    fn clock() -> (Arc<AtomicU64>, Box<dyn Fn() -> Instant + Send + Sync>) {
        let base = Instant::now();
        let off = Arc::new(AtomicU64::new(0));
        let o = off.clone();
        let f = Box::new(move || base + Duration::from_nanos(o.load(Ordering::SeqCst)));
        (off, f)
    }

    /// Recomputes every index from `entries` and compares, and checks the
    /// caps.
    fn check(g: &Greylist) {
        let st = g.seen.lock().unwrap();
        let mut ips: HashMap<String, BTreeMap<u64, Arc<str>>> = HashMap::new();
        let mut passed: BTreeMap<u64, Arc<str>> = BTreeMap::new();
        for (k, e) in &st.entries {
            if e.passed {
                assert!(passed.insert(e.seq, k.clone()).is_none(), "dup seq");
            } else {
                let m = ips.entry(ip_of_key(k).to_string()).or_default();
                assert!(m.insert(e.seq, k.clone()).is_none(), "dup seq");
            }
        }
        assert_eq!(st.passed, passed, "passed LRU index");
        assert_eq!(st.ips, ips, "per-IP pending index");
        let mut nets: HashMap<String, (usize, BTreeSet<(usize, String)>)> = HashMap::new();
        for (ip, m) in &ips {
            let n = nets.entry(net_of(ip)).or_default();
            n.0 += m.len();
            n.1.insert((m.len(), ip.clone()));
            assert!(m.len() <= g.max_pending_per_ip, "per-IP cap");
        }
        assert_eq!(st.nets.len(), nets.len(), "networks");
        let mut by_count = BTreeSet::new();
        for (net, (count, by_ip)) in &nets {
            let n = &st.nets[net];
            assert_eq!(n.count, *count, "{net} count");
            assert_eq!(&n.by_ip, by_ip, "{net} by_ip");
            assert!(*count <= g.max_pending_per_net, "per-net cap");
            by_count.insert((*count, net.clone()));
        }
        assert_eq!(st.by_count, by_count, "by_count");
        assert!(st.entries.len() <= g.max_entries, "table cap");
        assert!(st.passed.len() <= g.max_passed(), "passed cap");
    }

    fn assert_empty(g: &Greylist) {
        let st = g.seen.lock().unwrap();
        assert!(st.entries.is_empty() && st.ips.is_empty() && st.nets.is_empty());
        assert!(st.by_count.is_empty() && st.passed.is_empty());
    }

    #[test]
    fn defer_then_allow_after_delay() {
        let (off, f) = clock();
        let g = Greylist::new(Duration::from_secs(60), Duration::from_secs(3600)).with_clock(f);
        assert!(!g.allow("192.0.2.1", "a@ext", "b@us"), "first deferred");
        off.store(30 * SEC, Ordering::SeqCst);
        assert!(
            !g.allow("192.0.2.1", "a@ext", "b@us"),
            "retry within delay deferred"
        );
        off.store(61 * SEC, Ordering::SeqCst);
        assert!(
            g.allow("192.0.2.1", "a@ext", "b@us"),
            "retry after delay passes"
        );
        assert!(
            g.allow("192.0.2.1", "a@ext", "b@us"),
            "passed keeps passing"
        );
        check(&g);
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
        check(&g);
    }

    #[test]
    fn sweep_expires() {
        let (off, f) = clock();
        let g = Greylist::new(Duration::from_secs(60), Duration::from_secs(3600)).with_clock(f);
        g.allow("192.0.2.1", "a@ext", "b@us");
        off.store(2 * 3600 * SEC, Ordering::SeqCst);
        g.sweep();
        assert_eq!(g.len(), 0);
        assert_empty(&g);
    }

    /// Never-retried pending entries expire after max(4h, 4 x delay), not
    /// the general (36h) expiry; passed entries keep it.
    #[test]
    fn never_retried_pending_expires_early() {
        let (off, f) = clock();
        let g = Greylist::new(Duration::from_secs(60), Duration::ZERO).with_clock(f);
        assert!(!g.allow("192.0.2.1", "a@ext", "pending@us"));
        assert!(!g.allow("192.0.2.1", "a@ext", "passed@us"));
        off.store(61 * SEC, Ordering::SeqCst);
        assert!(g.allow("192.0.2.1", "a@ext", "passed@us"));
        off.store(3 * 3600 * SEC, Ordering::SeqCst);
        g.sweep();
        assert_eq!(g.len(), 2, "pending kept for 4h");
        off.store((4 * 3600 + 120) * SEC, Ordering::SeqCst);
        g.sweep();
        assert_eq!(g.len(), 1, "never-retried pending gone after 4h");
        off.store(35 * 3600 * SEC, Ordering::SeqCst);
        g.sweep();
        assert!(g.allow("192.0.2.1", "a@ext", "passed@us"), "passed kept");
        check(&g);

        // A long delay stretches the pending expiry to 4 x delay.
        let (off, f) = clock();
        let g = Greylist::new(Duration::from_secs(2 * 3600), Duration::ZERO).with_clock(f);
        assert!(!g.allow("192.0.2.1", "a@ext", "b@us"));
        off.store(7 * 3600 * SEC, Ordering::SeqCst);
        g.sweep();
        assert_eq!(g.len(), 1, "kept until 8h");
        assert!(g.allow("192.0.2.1", "a@ext", "b@us"), "retry passes");

        // An expired but not yet swept pending entry is treated as unseen.
        let (off, f) = clock();
        let g = Greylist::new(Duration::from_secs(60), Duration::ZERO).with_clock(f);
        assert!(!g.allow("192.0.2.1", "a@ext", "b@us"));
        off.store(5 * 3600 * SEC, Ordering::SeqCst);
        assert!(!g.allow("192.0.2.1", "a@ext", "b@us"), "starts over");
        check(&g);
        off.store((5 * 3600 + 61) * SEC, Ordering::SeqCst);
        assert!(g.allow("192.0.2.1", "a@ext", "b@us"));
        check(&g);
    }

    #[test]
    fn bounded_entries_evict_never_fail_open() {
        let (_off, f) = clock();
        let g = Greylist::new(Duration::from_secs(60), Duration::from_secs(3600))
            .with_clock(f)
            .with_max_entries(2);
        assert!(!g.allow("192.0.2.1", "a@ext", "b@us"));
        assert!(!g.allow("198.51.100.2", "a@ext", "c@us"));
        assert!(
            !g.allow("203.0.113.3", "a@ext", "d@us"),
            "full: still deferred"
        );
        assert_eq!(g.len(), 2, "evicted one to make room");
        check(&g);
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
        check(&g);
    }

    /// Regression: two never-retrying IPs of a /24 (.7 and .8) fill the
    /// network cap; a legitimate neighbour (.20) retrying every 30 minutes
    /// used to be refused for the whole 36h expiry. Now the network's
    /// largest IP gives way, so .20 is recorded and passes on its retry.
    #[test]
    fn neighbour_passes_despite_flooding_ips_in_its_network() {
        let (off, f) = clock();
        // Default per-IP cap; a network cap two IPs can fill.
        let g = Greylist::new(Duration::from_secs(5 * 60), Duration::ZERO)
            .with_clock(f)
            .with_max_pending_per_net(2 * DEFAULT_MAX_PENDING_PER_IP);
        let mut n = 0u64;
        let mut flood = |g: &Greylist, count: u64| {
            for _ in 0..count {
                n += 1;
                for ip in ["192.0.2.7", "192.0.2.8"] {
                    assert!(!g.allow(ip, "spam@x", &format!("r{n}@us")));
                }
            }
        };
        flood(&g, 500);
        assert_eq!(
            g.seen.lock().unwrap().net_count("192.0.2.0/24"),
            2 * DEFAULT_MAX_PENDING_PER_IP
        );
        let mut passed = false;
        for attempt in 0..4u64 {
            off.store(attempt * 30 * 60 * SEC, Ordering::SeqCst);
            if g.allow("192.0.2.20", "news@partner.example", "u@us") {
                passed = true;
                assert_eq!(attempt, 1, "passes on its first retry");
                break;
            }
            flood(&g, 300);
            check(&g);
        }
        assert!(passed, "neighbour never passed");
        check(&g);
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
        check(&g);
        assert_eq!(g.len(), 3_000);
        assert!(
            g.seen.lock().unwrap().net_count("2001:db8:1:2::/64") > 0,
            "the /64 was recorded"
        );
        off.store(61 * SEC, Ordering::SeqCst);
        let passed = legit
            .iter()
            .filter(|ip| g.allow(ip, "news@partner.example", "u@us"))
            .count();
        assert_eq!(passed, 100, "legitimate senders pass on retry");
        check(&g);
    }

    /// Regression: a table full of passed entries (5 busy IPs) left no room
    /// for pending ones, so every first-time sender was greylisted
    /// forever. Passed entries are capped at 80% (LRU), so 20 new senders
    /// are recorded and pass on retry while the busy IPs keep sending.
    #[test]
    fn table_full_of_passed_entries_still_admits_new_senders() {
        let (off, f) = clock();
        let g = Greylist::new(Duration::from_secs(60), Duration::ZERO)
            .with_clock(f)
            .with_max_entries(1_000);
        let busy: Vec<String> = (1..=5).map(|i| format!("198.51.{i}.10")).collect();
        let mut t = 0;
        // Each round the busy IPs resend to every earlier recipient
        // (passed hits) plus 40 new ones each.
        for round in 1..=6 {
            for ip in &busy {
                for r in 0..round * 40 {
                    g.allow(ip, "list@busy", &format!("r{r}@us"));
                }
            }
            t += 61;
            off.store(t * SEC, Ordering::SeqCst);
            check(&g);
        }
        {
            let st = g.seen.lock().unwrap();
            assert_eq!(st.entries.len(), 1_000, "table full");
            assert_eq!(st.passed.len(), 800, "passed capped at 80%");
        }
        let legit: Vec<String> = (0..20).map(|i| format!("203.0.{i}.25")).collect();
        for ip in &legit {
            assert!(!g.allow(ip, "news@partner.example", "u@us"));
        }
        // The busy IPs keep sending (passed and new triplets) meanwhile.
        for ip in &busy {
            for r in 0..400 {
                g.allow(ip, "list@busy", &format!("r{}@us", 1_000 + r));
            }
        }
        check(&g);
        t += 61;
        off.store(t * SEC, Ordering::SeqCst);
        let passed = legit
            .iter()
            .filter(|ip| g.allow(ip, "news@partner.example", "u@us"))
            .count();
        assert_eq!(passed, 20, "new senders pass after retry");
        check(&g);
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
            check(&g);
            off.fetch_add(61 * SEC, Ordering::SeqCst);
        }
        assert_eq!(rounds, 5, "50 recorded per round, passing on the next");
        let st = g.seen.lock().unwrap();
        assert!(st.ips.is_empty() && st.nets.is_empty() && st.by_count.is_empty());
        assert_eq!(st.passed.len(), 200);
    }

    #[test]
    fn network_cap_evicts_largest_ip_and_sweep_keeps_accounting() {
        let (off, f) = clock();
        let g = Greylist::new(Duration::from_secs(60), Duration::from_secs(3600))
            .with_clock(f)
            .with_max_pending_per_net(3);
        assert!(!g.allow("192.0.2.1", "a@x", "b@us"));
        assert!(!g.allow("192.0.2.1", "a@x", "c@us"));
        assert!(!g.allow("192.0.2.2", "a@x", "b@us"));
        // At the cap: .1 (the largest) gives way, .3 is recorded.
        assert!(!g.allow("192.0.2.3", "a@x", "b@us"));
        assert_eq!(g.len(), 3);
        {
            let st = g.seen.lock().unwrap();
            assert_eq!(st.ip_count("192.0.2.1"), 1);
            assert!(
                st.entries.contains_key("192.0.2.1\0a@x\0c@us"),
                "oldest went"
            );
            assert_eq!(st.ip_count("192.0.2.3"), 1);
        }
        check(&g);
        assert!(!g.allow("198.51.100.1", "a@x", "b@us"), "other network");
        assert_eq!(g.len(), 4);
        off.store(61 * SEC, Ordering::SeqCst);
        assert!(g.allow("192.0.2.3", "a@x", "b@us"));
        check(&g);
        off.store(2 * 3600 * SEC, Ordering::SeqCst);
        g.sweep();
        assert_empty(&g);
    }

    /// Indexes stay consistent with the entries through a mixed workload
    /// of small caps, passes, evictions, expiry and sweeps.
    #[test]
    fn counters_stay_consistent() {
        let (off, f) = clock();
        let g = Greylist::new(Duration::from_secs(60), Duration::from_secs(3 * 3600))
            .with_clock(f)
            .with_max_entries(60)
            .with_max_pending_per_ip(7)
            .with_max_pending_per_net(12);
        let mut x: u64 = 0x2545_f491_4f6c_dd1d;
        let mut rnd = |n: u64| {
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            x % n
        };
        let mut t = 0;
        for i in 0..20_000 {
            let ip = match rnd(3) {
                0 => format!("192.0.{}.{}", rnd(3), rnd(6)),
                1 => format!("2001:db8:0:{}::{}", rnd(3), rnd(50)),
                _ => format!("198.51.100.{}", rnd(4)),
            };
            g.allow(&ip, &format!("s{}@x", rnd(3)), &format!("r{}@us", rnd(20)));
            t += rnd(20);
            off.store(t * SEC, Ordering::SeqCst);
            if i % 500 == 0 {
                g.sweep();
            }
            if i % 97 == 0 {
                check(&g);
            }
        }
        check(&g);
        off.store((t + 4 * 3600) * SEC, Ordering::SeqCst);
        g.sweep();
        assert_empty(&g);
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
