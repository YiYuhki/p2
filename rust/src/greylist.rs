//! SMTP greylisting: the first delivery attempt for an unseen
//! (client network, sender, recipient) triplet is deferred, and the triplet is
//! accepted only when it is retried after a short delay. Legitimate MTAs retry
//! and succeed; much spamware does not retry at all.
//!
//! State is kept in memory (per-instance, reset on restart). Port of the Go
//! `internal/greylist` package.

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::net::IpAddr;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Mutex;
use std::time::{Duration, Instant};

use sha2::{Digest, Sha256};

/// A triplet key: the first 16 bytes of a per-process salted SHA-256 of
/// (client network, sender, recipient), so per-entry memory does not depend on
/// address length.
type Key = [u8; 16];

/// A compact client IP key or network: IPv4 / IPv6 as integers (IPv4-mapped
/// IPv6 is canonicalised to IPv4); anything unparsable as a salted hash.
#[derive(Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Debug)]
enum Addr {
    V4(u32),
    V6(u128),
    Other(u64),
}

impl Addr {
    /// The address of an IP key as the gateway passes it: an address, or an
    /// IPv6 "/64" bucket written `prefix/64`.
    fn parse(ip: &str, salt: &[u8; 16]) -> Addr {
        let addr = ip.split('/').next().unwrap_or(ip);
        match addr.parse::<IpAddr>().map(|a| a.to_canonical()) {
            Ok(IpAddr::V4(v4)) => Addr::V4(u32::from(v4)),
            Ok(IpAddr::V6(v6)) => Addr::V6(u128::from(v6)),
            Err(_) => {
                let mut h = Sha256::new();
                h.update(salt);
                h.update(ip.to_lowercase().as_bytes());
                let d = h.finalize();
                let mut b = [0u8; 8];
                b.copy_from_slice(&d[..8]);
                Addr::Other(u64::from_le_bytes(b))
            }
        }
    }

    /// The network: IPv4 /24, IPv6 /64; anything unparsable is its own.
    fn net(self) -> Addr {
        match self {
            Addr::V4(v) => Addr::V4(v & 0xffff_ff00),
            Addr::V6(v) => Addr::V6(v & (u128::MAX << 64)),
            o => o,
        }
    }
}

struct Entry {
    first: Instant,
    last: Instant,
    /// Order stamp: insertion order while pending (oldest evicted first),
    /// last use once passed (LRU).
    seq: u64,
    /// The client that sent it first (for the per-IP / per-network
    /// indexes): a retry may come from another address of its network.
    ip: Addr,
    passed: bool,
}

/// Tracks triplets. Construct with [`Greylist::new`].
///
/// A triplet's client is its network (IPv4 /24, IPv6 /64), the way retries
/// arrive: legitimate senders often retry from another host of the same
/// pool, and one subscriber owns a whole IPv6 /64. The quotas below still
/// count the address that sent a triplet first, so they bound what one host
/// can fill the table with, not what a pool may retry.
///
/// Bounds:
/// 1. per client address: at `max_pending_per_ip` pending entries a new triplet from it is deferred without being
///    recorded (its own expired pending entries are dropped first);
/// 2. per network (IPv4 /24, IPv6 /64): at `max_pending_per_net` the
///    oldest pending entry of the network's IP with the most pending
///    entries is evicted and the new triplet recorded, so a few flooding
///    addresses cannot lock a neighbour with few entries out;
/// 3. pending entries never retried expire after
///    `min(expiry, max(4h, 4 x delay))`; passed entries after `expiry`
///    from their last use; expired entries count as unseen;
/// 4. a full table (after dropping expired entries) never evicts pending
///    entries — every such policy can be gamed into evicting legitimate
///    senders right before their retry. The new triplet is let through
///    unrecorded (fail open), counted and logged at most once a minute;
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
    salt: [u8; 16],
    max_entries: usize,
    max_pending_per_ip: usize,
    max_pending_per_net: usize,
    full: AtomicU64,
    full_metric: Option<prometheus::IntCounter>,
}

/// Pending (not yet passed) triplets of one network.
#[derive(Default)]
struct Net {
    count: usize,
    /// (pending count, IP key) of each IP of the network with pending
    /// entries: the last one is the IP holding the most.
    by_ip: BTreeSet<(usize, Addr)>,
}

#[derive(Default)]
struct State {
    entries: HashMap<Key, Entry>,
    /// Pending entries per client IP key, by `seq` (oldest first).
    ips: HashMap<Addr, BTreeMap<u64, Key>>,
    /// Pending entries per network (IPv4 /24, IPv6 /64).
    nets: HashMap<Addr, Net>,
    /// All pending entries by `seq` (insertion order, so oldest `first`
    /// first).
    pending: BTreeMap<u64, Key>,
    /// Passed entries by last use (oldest first).
    passed: BTreeMap<u64, Key>,
    seq: u64,
    /// When a full table was last logged.
    full_logged: Option<Instant>,
    /// [`Greylist::full`] then.
    full_at_log: u64,
}

impl State {
    fn next_seq(&mut self) -> u64 {
        self.seq += 1;
        self.seq
    }

    fn ip_count(&self, ip: Addr) -> usize {
        self.ips.get(&ip).map_or(0, |m| m.len())
    }

    fn net_count(&self, net: Addr) -> usize {
        self.nets.get(&net).map_or(0, |n| n.count)
    }

    /// Moves `ip`'s count from `old` to `new` (pending entries of that IP)
    /// and its network's count by the same step.
    fn reindex(&mut self, ip: Addr, old: usize, new: usize) {
        let net = ip.net();
        let n = self.nets.entry(net).or_default();
        if old > 0 {
            n.by_ip.remove(&(old, ip));
        }
        if new > 0 {
            n.by_ip.insert((new, ip));
        }
        n.count = n.count + new - old;
        if n.count == 0 {
            self.nets.remove(&net);
        }
    }

    fn add_pending(&mut self, ip: Addr, seq: u64, key: Key) {
        let m = self.ips.entry(ip).or_default();
        m.insert(seq, key);
        let new = m.len();
        self.pending.insert(seq, key);
        self.reindex(ip, new - 1, new);
    }

    fn remove_pending(&mut self, ip: Addr, seq: u64) {
        let Some(m) = self.ips.get_mut(&ip) else {
            return;
        };
        if m.remove(&seq).is_none() {
            return;
        }
        let new = m.len();
        if new == 0 {
            self.ips.remove(&ip);
        }
        self.pending.remove(&seq);
        self.reindex(ip, new + 1, new);
    }

    fn remove_entry(&mut self, k: &Key) {
        let Some(old) = self.entries.remove(k) else {
            return;
        };
        if old.passed {
            self.passed.remove(&old.seq);
        } else {
            self.remove_pending(old.ip, old.seq);
        }
    }

    /// Evicts the oldest pending entry of the IP with the most pending
    /// entries in `net`.
    fn evict_in_net(&mut self, net: Addr) {
        let victim = self
            .nets
            .get(&net)
            .and_then(|n| n.by_ip.last())
            .and_then(|(_, ip)| self.ips.get(ip))
            .and_then(|m| m.values().next().copied());
        if let Some(k) = victim {
            self.remove_entry(&k);
        }
    }
}

/// Unpassed triplets one client address may have outstanding.
pub const DEFAULT_MAX_PENDING_PER_IP: usize = 200;

/// Unpassed triplets all clients of one network (IPv4 /24, IPv6 /64) may
/// have outstanding together; at the cap the network's largest IP gives
/// way.
pub const DEFAULT_MAX_PENDING_PER_NET: usize = 1_000;

/// Default cap on tracked triplets (bounds memory under a flood of unique
/// senders/recipients).
pub const DEFAULT_MAX_ENTRIES: usize = 200_000;
/// Floor of the never-retried pending expiry.
const MIN_PENDING_EXPIRY: Duration = Duration::from_secs(4 * 3600);
/// Least time between two "table full" log lines.
const FULL_LOG_EVERY: Duration = Duration::from_secs(60);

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
            salt: rand::random(),
            max_entries: DEFAULT_MAX_ENTRIES,
            max_pending_per_ip: DEFAULT_MAX_PENDING_PER_IP,
            max_pending_per_net: DEFAULT_MAX_PENDING_PER_NET,
            full: AtomicU64::new(0),
            full_metric: None,
        }
    }

    /// Caps the number of tracked triplets (0 -> [`DEFAULT_MAX_ENTRIES`]).
    /// When full, new triplets are let through unrecorded (fail open);
    /// pending entries are never evicted to make room.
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

    /// Counts triplets let through because the table was full
    /// (`secmail_greylist_full_total`).
    pub fn with_full_counter(mut self, c: prometheus::IntCounter) -> Self {
        self.full_metric = Some(c);
        self
    }

    /// Replace the clock (tests only).
    pub fn with_clock(mut self, clock: Box<dyn Fn() -> Instant + Send + Sync>) -> Self {
        self.clock = clock;
        self
    }

    /// New triplets let through unrecorded because the table was full.
    pub fn full_total(&self) -> u64 {
        self.full.load(Ordering::Relaxed)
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

    fn addr(&self, ip: &str) -> Addr {
        Addr::parse(ip, &self.salt)
    }

    /// The fixed-size key of a triplet (sender and recipient compared
    /// case-insensitively, as before).
    fn key(&self, ip: Addr, from: &str, to: &str) -> Key {
        let mut h = Sha256::new();
        h.update(self.salt);
        match ip {
            Addr::V4(v) => {
                h.update([4u8]);
                h.update(v.to_be_bytes());
            }
            Addr::V6(v) => {
                h.update([6u8]);
                h.update(v.to_be_bytes());
            }
            Addr::Other(v) => {
                h.update([0u8]);
                h.update(v.to_be_bytes());
            }
        }
        for part in [from, to] {
            let p = part.to_lowercase();
            h.update((p.len() as u64).to_be_bytes());
            h.update(p.as_bytes());
        }
        let d = h.finalize();
        let mut k = [0u8; 16];
        k.copy_from_slice(&d[..16]);
        k
    }

    /// Drops expired entries from the oldest end of the pending and passed
    /// orders (both are ordered by the time their expiry runs from), so each
    /// expired entry costs one removal.
    fn drop_expired(&self, st: &mut State, now: Instant) {
        for passed in [false, true] {
            loop {
                let order = if passed { &st.passed } else { &st.pending };
                let Some(k) = order.values().next().copied() else {
                    break;
                };
                match st.entries.get(&k) {
                    Some(e) if self.expired(e, now) => st.remove_entry(&k),
                    _ => break,
                }
            }
        }
    }

    /// Drops `ip`'s expired pending entries (oldest first), so they do not
    /// count against its quota until the next sweep.
    fn drop_expired_ip(&self, st: &mut State, ip: Addr, now: Instant) {
        loop {
            let Some(k) = st.ips.get(&ip).and_then(|m| m.values().next().copied()) else {
                return;
            };
            match st.entries.get(&k) {
                Some(e) if self.expired(e, now) => st.remove_entry(&k),
                _ => return,
            }
        }
    }

    /// Records a delivery attempt and reports whether it may proceed now. The
    /// first attempt (and any retry sooner than `delay`) returns false — the
    /// caller should defer with a 4xx. Once the delay has elapsed the triplet
    /// passes and keeps passing until it expires. A new triplet arriving
    /// while the table is full passes unrecorded.
    pub fn allow(&self, ip: &str, from: &str, to: &str) -> bool {
        let now = (self.clock)();
        let ipa = self.addr(ip);
        let net = ipa.net();
        let k = self.key(net, from, to);
        let mut st = self.seen.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(e) = st.entries.get(&k) {
            let (passed, seq, first, sender) = (e.passed, e.seq, e.first, e.ip);
            if self.expired(e, now) {
                // Not swept yet: treat as unseen.
                st.remove_entry(&k);
            } else if passed {
                let new = st.next_seq();
                st.passed.remove(&seq);
                st.passed.insert(new, k);
                if let Some(e) = st.entries.get_mut(&k) {
                    e.last = now;
                    e.seq = new;
                }
                return true;
            } else if now.duration_since(first) >= self.delay {
                st.remove_pending(sender, seq);
                let new = st.next_seq();
                st.passed.insert(new, k);
                if let Some(e) = st.entries.get_mut(&k) {
                    e.passed = true;
                    e.last = now;
                    e.seq = new;
                }
                // Keep pending capacity: the least recently used passed
                // entries give way (never the one that just passed).
                while st.passed.len() > self.max_passed() {
                    match st.passed.values().next().copied() {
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
        self.drop_expired_ip(&mut st, ipa, now);
        if st.ip_count(ipa) >= self.max_pending_per_ip {
            return false;
        }
        // A full network makes its largest IP give way, so a neighbour
        // with few pending entries is always recorded.
        if st.net_count(net) >= self.max_pending_per_net {
            st.evict_in_net(net);
        }
        if st.entries.len() >= self.max_entries {
            self.drop_expired(&mut st, now);
        }
        if st.entries.len() >= self.max_entries {
            // Fail open: never evict another sender's pending triplet.
            self.full.fetch_add(1, Ordering::Relaxed);
            if let Some(c) = &self.full_metric {
                c.inc();
            }
            if st
                .full_logged
                .map_or(true, |t| now.duration_since(t) >= FULL_LOG_EVERY)
            {
                st.full_logged = Some(now);
                let total = self.full.load(Ordering::Relaxed);
                tracing::warn!(
                    entries = st.entries.len(),
                    allowed_since_last_log = total - st.full_at_log,
                    "greylist table full: new triplets allowed without greylisting"
                );
                st.full_at_log = total;
            }
            return true;
        }
        let seq = st.next_seq();
        st.entries.insert(
            k,
            Entry {
                first: now,
                last: now,
                seq,
                ip: ipa,
                passed: false,
            },
        );
        st.add_pending(ipa, seq, k);
        false
    }

    pub fn sweep(&self) {
        let now = (self.clock)();
        let mut st = self.seen.lock().unwrap_or_else(|e| e.into_inner());
        let dead: Vec<Key> = st
            .entries
            .iter()
            .filter(|(_, e)| self.expired(e, now))
            .map(|(k, _)| *k)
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
        let mut ips: HashMap<Addr, BTreeMap<u64, Key>> = HashMap::new();
        let mut pending: BTreeMap<u64, Key> = BTreeMap::new();
        let mut passed: BTreeMap<u64, Key> = BTreeMap::new();
        for (k, e) in &st.entries {
            if e.passed {
                assert!(passed.insert(e.seq, *k).is_none(), "dup seq");
            } else {
                assert!(pending.insert(e.seq, *k).is_none(), "dup seq");
                let m = ips.entry(e.ip).or_default();
                assert!(m.insert(e.seq, *k).is_none(), "dup seq");
            }
        }
        assert_eq!(st.passed, passed, "passed LRU index");
        assert_eq!(st.pending, pending, "pending index");
        assert_eq!(st.ips, ips, "per-IP pending index");
        let mut nets: HashMap<Addr, (usize, BTreeSet<(usize, Addr)>)> = HashMap::new();
        for (ip, m) in &ips {
            let n = nets.entry(ip.net()).or_default();
            n.0 += m.len();
            n.1.insert((m.len(), *ip));
            assert!(m.len() <= g.max_pending_per_ip, "per-IP cap");
        }
        assert_eq!(st.nets.len(), nets.len(), "networks");
        for (net, (count, by_ip)) in &nets {
            let n = &st.nets[net];
            assert_eq!(n.count, *count, "{net:?} count");
            assert_eq!(&n.by_ip, by_ip, "{net:?} by_ip");
            assert!(*count <= g.max_pending_per_net, "per-net cap");
        }
        assert!(st.entries.len() <= g.max_entries, "table cap");
        assert!(st.passed.len() <= g.max_passed(), "passed cap");
    }

    fn assert_empty(g: &Greylist) {
        let st = g.seen.lock().unwrap();
        assert!(st.entries.is_empty() && st.ips.is_empty() && st.nets.is_empty());
        assert!(st.pending.is_empty() && st.passed.is_empty());
    }

    fn net_count(g: &Greylist, ip: &str) -> usize {
        g.seen.lock().unwrap().net_count(g.addr(ip).net())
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
            g.allow("192.0.2.1", "A@Ext", "b@US"),
            "retry after delay passes (case-insensitive)"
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
        // Parts are length-delimited: moving a byte between sender and
        // recipient is another triplet.
        assert!(!g.allow("192.0.2.1", "a@extb", "@us"));
        assert!(!g.allow("192.0.3.1", "a@ext", "b@us"), "other network");
        assert_eq!(g.len(), 4);
        check(&g);
    }

    /// TestNetworkKeying: a retry may come from another host of the pool; it
    /// frees the quota of the one that was deferred.
    #[test]
    fn retries_from_the_same_network_pass() {
        let (off, f) = clock();
        let g = Greylist::new(Duration::from_secs(60), Duration::from_secs(3600)).with_clock(f);
        assert!(!g.allow("192.0.2.1", "a@ext", "b@us"));
        assert!(!g.allow("2001:db8:1:2::1", "a@ext", "b@us"));
        assert!(!g.allow("192.0.2.9", "a@ext", "b@us"), "too soon");
        assert_eq!(g.len(), 2);
        off.store(120 * SEC, Ordering::SeqCst);
        assert!(g.allow("192.0.2.200", "a@ext", "b@us"), "same /24");
        assert!(g.allow("2001:db8:1:2:ffff::9", "a@ext", "b@us"), "same /64");
        assert!(!g.allow("192.0.3.1", "a@ext", "b@us"), "another /24");
        check(&g);
        assert_eq!(g.seen.lock().unwrap().ip_count(g.addr("192.0.2.1")), 0);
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

    /// Regression: expired but unswept pending entries counted against the
    /// client's quota until the (hourly) sweep. They are dropped lazily
    /// when the quota is checked.
    #[test]
    fn expired_pending_does_not_count_against_ip_quota() {
        let (off, f) = clock();
        let g = Greylist::new(Duration::from_secs(60), Duration::ZERO)
            .with_clock(f)
            .with_max_pending_per_ip(3);
        for i in 0..3 {
            assert!(!g.allow("192.0.2.9", "a@ext", &format!("old{i}@us")));
        }
        assert!(!g.allow("192.0.2.9", "a@ext", "new@us"));
        assert_eq!(g.len(), 3, "at quota: not recorded");
        off.store((4 * 3600 + 1) * SEC, Ordering::SeqCst);
        assert!(!g.allow("192.0.2.9", "a@ext", "new@us"));
        assert_eq!(g.len(), 1, "expired ones dropped, new one recorded");
        check(&g);
        off.store((4 * 3600 + 62) * SEC, Ordering::SeqCst);
        assert!(g.allow("192.0.2.9", "a@ext", "new@us"), "passes on retry");
        check(&g);
    }

    /// A full table never evicts pending entries: a new triplet passes
    /// unrecorded and is counted; recorded senders still pass on retry.
    #[test]
    fn full_table_fails_open_without_evicting() {
        let (off, f) = clock();
        let reg = prometheus::Registry::new();
        let c = prometheus::IntCounter::new("secmail_greylist_full_total", "t").unwrap();
        reg.register(Box::new(c.clone())).unwrap();
        let g = Greylist::new(Duration::from_secs(60), Duration::from_secs(3600))
            .with_clock(f)
            .with_max_entries(2)
            .with_full_counter(c.clone());
        assert!(!g.allow("192.0.2.1", "a@ext", "b@us"));
        assert!(!g.allow("198.51.100.2", "a@ext", "c@us"));
        assert!(g.allow("203.0.113.3", "a@ext", "d@us"), "full: let through");
        assert!(g.allow("203.0.113.3", "a@ext", "e@us"));
        assert_eq!(g.len(), 2, "nothing evicted or recorded");
        assert_eq!(g.full_total(), 2);
        assert_eq!(c.get(), 2);
        off.store(61 * SEC, Ordering::SeqCst);
        assert!(g.allow("192.0.2.1", "a@ext", "b@us"));
        assert!(g.allow("198.51.100.2", "a@ext", "c@us"));
        check(&g);
        // Expired entries are dropped before failing open.
        off.store(5 * 3600 * SEC, Ordering::SeqCst);
        assert!(!g.allow("203.0.113.3", "a@ext", "d@us"), "room again");
        assert_eq!(g.full_total(), 2);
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
        assert_eq!(net_count(&g, "192.0.2.0"), 2 * DEFAULT_MAX_PENDING_PER_IP);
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

    /// Regression: under global exhaustion the network with the most
    /// pending entries used to give way, so an attacker spreading entries
    /// over thousands of IPv6 /64s (a few each) made a large legitimate
    /// network the largest and had its pending triplets evicted right
    /// before their retry — it never passed. Pending entries are no longer
    /// evicted for room: the legitimate /24's 30 triplets all pass on retry
    /// while the flood continues, and the flood's overflow is let through
    /// (and counted) instead.
    #[test]
    fn many_small_networks_flood_does_not_evict_legit_network() {
        let (off, f) = clock();
        let g = Greylist::new(Duration::from_secs(5 * 60), Duration::ZERO)
            .with_clock(f)
            .with_max_entries(2_000);
        // A big sender's /24: 10 IPs x 3 triplets.
        let legit: Vec<(String, String)> = (0..30)
            .map(|i| (format!("209.85.220.{}", 40 + i % 10), format!("u{i}@us")))
            .collect();
        let mut n = 0u32;
        let mut flood = |g: &Greylist, nets: u32| {
            for _ in 0..nets {
                n += 1;
                for r in 0..3 {
                    g.allow(
                        &format!("2001:db8:{:x}:{:x}::/64", n >> 16, n & 0xffff),
                        "spam@x",
                        &format!("r{r}@us"),
                    );
                }
            }
        };
        flood(&g, 300);
        for (ip, to) in &legit {
            assert!(!g.allow(ip, "news@gmail.example", to));
        }
        assert_eq!(net_count(&g, "209.85.220.1"), 30);
        // Thousands of /64s x 3 fill the table well past its cap.
        flood(&g, 3_000);
        check(&g);
        assert_eq!(g.len(), 2_000, "table full");
        let full = g.full_total();
        assert!(full > 0, "overflow counted");
        assert_eq!(net_count(&g, "209.85.220.1"), 30, "legit pending kept");
        off.store(6 * 60 * SEC, Ordering::SeqCst);
        let mut passed = 0;
        for (ip, to) in &legit {
            flood(&g, 20);
            if g.allow(ip, "news@gmail.example", to) {
                passed += 1;
            }
        }
        assert_eq!(passed, 30, "every legit triplet passes on retry");
        assert!(g.full_total() > full);
        check(&g);
    }

    /// Many addresses of a few networks (one IPv6 /64, twenty IPv4 /24s)
    /// flood the table: each network is capped, the overflow fails open,
    /// and legitimate senders' pending triplets survive and pass on retry.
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
                    g.allow(&ip, "spam@x", &format!("r{h}-{r}@us"));
                }
            }
        }
        check(&g);
        assert_eq!(g.len(), 3_000);
        assert!(g.full_total() > 0);
        assert_eq!(net_count(&g, "2001:db8:1:2::"), 1_000, "the /64 is capped");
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
    fn passed_entries_leave_room_for_new_senders() {
        let (off, f) = clock();
        let g = Greylist::new(Duration::from_secs(60), Duration::ZERO)
            .with_clock(f)
            .with_max_entries(1_000)
            .with_max_pending_per_ip(20);
        let busy: Vec<String> = (1..=5).map(|i| format!("198.51.{i}.10")).collect();
        let mut t = 0;
        // Each round the busy IPs resend to every earlier recipient
        // (passed hits) plus 40 new ones each.
        for round in 1..=12 {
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
            assert_eq!(st.passed.len(), 800, "passed capped at 80%");
            assert_eq!(st.pending.len(), 100);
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
        assert_eq!(g.full_total(), 0, "never full");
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
        assert!(st.ips.is_empty() && st.nets.is_empty() && st.pending.is_empty());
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
        assert!(!g.allow("192.0.2.2", "a@x", "d@us"));
        // At the cap: .1 (the largest) gives way, .3 is recorded.
        assert!(!g.allow("192.0.2.3", "a@x", "e@us"));
        assert_eq!(g.len(), 3);
        {
            let st = g.seen.lock().unwrap();
            assert_eq!(st.ip_count(g.addr("192.0.2.1")), 1);
            let kept = g.key(g.addr("192.0.2.1").net(), "a@x", "c@us");
            assert!(st.entries.contains_key(&kept), "oldest went");
            assert_eq!(st.ip_count(g.addr("192.0.2.3")), 1);
        }
        check(&g);
        assert!(!g.allow("198.51.100.1", "a@x", "b@us"), "other network");
        assert_eq!(g.len(), 4);
        off.store(61 * SEC, Ordering::SeqCst);
        assert!(g.allow("192.0.2.3", "a@x", "e@us"));
        check(&g);
        off.store(2 * 3600 * SEC, Ordering::SeqCst);
        g.sweep();
        assert_empty(&g);
    }

    /// Indexes stay consistent with the entries through a mixed workload
    /// of small caps, passes, evictions, a full table, expiry and sweeps.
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
            let ip = match rnd(4) {
                0 => format!("192.0.{}.{}", rnd(3), rnd(6)),
                1 => format!("2001:db8:0:{}::{}", rnd(3), rnd(50)),
                2 => format!("not-an-ip-{}", rnd(3)),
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
        assert!(g.full_total() > 0, "the workload filled the table");
        off.store((t + 4 * 3600) * SEC, Ordering::SeqCst);
        g.sweep();
        assert_empty(&g);
    }

    /// Per-entry memory does not grow with address length: keys are a
    /// fixed 16-byte hash and IP keys are integers, so a 1900-byte sender
    /// costs what a short one does.
    #[test]
    fn per_entry_memory_is_bounded() {
        assert_eq!(std::mem::size_of::<Key>(), 16);
        assert!(std::mem::size_of::<Entry>() <= 96, "entry stays small");
        assert!(std::mem::size_of::<Addr>() <= 32);
        let (_off, f) = clock();
        let g = Greylist::new(Duration::from_secs(60), Duration::from_secs(3600)).with_clock(f);
        let long = format!("{}@ext", "x".repeat(1_900));
        for i in 0..100 {
            assert!(!g.allow("192.0.2.1", &long, &format!("{i}{long}")));
        }
        assert!(!g.allow("192.0.2.2", "a@ext", "b@us"));
        assert_eq!(g.len(), 101);
        // Long parts are not truncated into one another.
        let long2 = format!("{}y@ext", "x".repeat(1_900));
        assert!(!g.allow("192.0.2.1", &long2, "0x@us"));
        assert_eq!(g.len(), 102);
        check(&g);
    }
}
