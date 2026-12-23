//! One-time login codes: one pending code per address, and the limits on
//! guessing. Port of the code stores of the Go `portal/auth.go`.
//!
//! Wrong guesses are limited at these levels:
//!
//! - Per pending code and client network: after `max_attempts` wrong guesses
//!   that network is cut off for this code; it stays valid for every other one,
//!   so nobody can burn the code of someone else.
//! - Per pending code in total: after [`MAX_CODE_GUESSES`] wrong guesses from
//!   all networks the code is destroyed.
//! - Per (address, client network) within [`Limits::window`], surviving
//!   resends: at [`Limits::per_client`] failures every guess from that network,
//!   even a correct one, is refused.
//! - Per address (all networks, all codes): at [`Limits::per_address`] failures
//!   the address is locked down. Guesses against a code issued before the
//!   lockdown are refused; new codes are issued at most once per
//!   [`LOCKED_RESEND_AFTER`] and each gets only `max_attempts` wrong guesses in
//!   total. While failures keep coming the window slides, so a distributed
//!   attack gets about `max_attempts` guesses per [`LOCKED_RESEND_AFTER`]. The
//!   real recipient can still log in with a freshly issued code, unless the
//!   attacker spends that code's guesses first.
//!
//! A guess when no code is pending is not counted.

use std::collections::HashMap;
use std::sync::{Arc, LazyLock, Mutex};
use std::time::{Duration, Instant};

use async_trait::async_trait;
use sha2::{Digest, Sha256};

use crate::redisq::Pool;

/// Wrong guesses against one pending code from all networks together.
pub const MAX_CODE_GUESSES: u32 = 50;
/// Least time between two codes while the address is locked down.
pub const LOCKED_RESEND_AFTER: Duration = Duration::from_secs(600);

/// The limits that hold across codes (see the module documentation).
#[derive(Clone, Copy, Debug)]
pub struct Limits {
    pub per_client: u32,
    pub per_address: u32,
    pub window: Duration,
}

impl Limits {
    /// `portal.auth.otp_lockout_failures` and `otp_lockout_window`; an address
    /// is locked down at five times the failures of one network.
    pub fn new(failures: u32, window: Duration) -> Self {
        let per_client = failures.max(1);
        Limits {
            per_client,
            per_address: per_client.saturating_mul(5),
            window: window.max(Duration::from_secs(1)),
        }
    }
}

impl Default for Limits {
    /// Those of the Go version.
    fn default() -> Self {
        Limits::new(10, Duration::from_secs(3600))
    }
}

#[async_trait]
pub trait CodeStore: Send + Sync {
    /// Stores `code` unless one was issued less than `resend_after` ago
    /// ([`LOCKED_RESEND_AFTER`] during a lockdown), in which case it returns
    /// false.
    async fn put(
        &self,
        email: &str,
        code: &str,
        ttl: Duration,
        resend_after: Duration,
    ) -> Result<bool, String>;

    /// Verifies a guess from `client` (its network: see
    /// [`super::bucket_key`]) and consumes the code on success.
    async fn check(
        &self,
        email: &str,
        client: &str,
        code: &str,
        max_attempts: u32,
    ) -> Result<bool, String>;
}

pub(crate) fn hash_key(parts: &[&str]) -> String {
    let h = Sha256::digest(parts.join("\0").as_bytes());
    h.iter().map(|b| format!("{b:02x}")).collect()
}

fn ct_eq(a: &[u8], b: &[u8]) -> bool {
    a.len() == b.len() && a.iter().zip(b).fold(0u8, |acc, (x, y)| acc | (x ^ y)) == 0
}

// ---- Redis ----

/// Codes and counters in Redis, shared by all instances. Keys, values and
/// scripts are those of the Go version.
pub struct RedisCodes {
    redis: Arc<Pool>,
    prefix: String,
    limits: Limits,
}

/// Issues a code atomically with the lockdown check. KEYS: pending code, resend
/// throttle, per-address failures. ARGV: code hash, resend interval ms, locked
/// resend interval ms, failures per address, code TTL ms. A locked-down address
/// gets a code marked "locked".
static PUT: LazyLock<redis::Script> = LazyLock::new(|| {
    redis::Script::new(
        r"
local locked = tonumber(redis.call('GET', KEYS[3]) or '0') >= tonumber(ARGV[4])
local ra = tonumber(ARGV[2])
if locked then ra = math.max(ra, tonumber(ARGV[3])) end
if ra > 0 and not redis.call('SET', KEYS[2], 1, 'PX', ra, 'NX') then return 0 end
redis.call('DEL', KEYS[1])
redis.call('HSET', KEYS[1], 'code', ARGV[1], 'total', 0, 'locked', locked and 1 or 0)
redis.call('PEXPIRE', KEYS[1], ARGV[5])
return 1
",
    )
});

/// Verifies a code atomically: check the lockouts, compare, count the miss, and
/// destroy the code on success or once its total guess budget is spent. Parallel
/// guesses cannot each read the same counts, and a miss never recreates a
/// deleted key. The values compared are SHA-256 hashes, so the compare leaks
/// nothing.
///
/// KEYS\[1\] is the pending code: a hash with the code, whether it was issued
/// during a lockdown ("locked"), the total wrong guesses ("total") and those per
/// client network ("n:"+ARGV\[6\]). KEYS\[2\] counts failures per (address,
/// client) in a fixed window (ARGV\[5\] seconds); KEYS\[3\] per address in a
/// window that every failure over the limit extends.
static CHECK: LazyLock<redis::Script> = LazyLock::new(|| {
    redis::Script::new(
        r"
if tonumber(redis.call('GET', KEYS[2]) or '0') >= tonumber(ARGV[3]) then return -1 end
local stored = redis.call('HGET', KEYS[1], 'code')
if not stored then return 0 end
local lockedCode = redis.call('HGET', KEYS[1], 'locked') == '1'
local lockdown = tonumber(redis.call('GET', KEYS[3]) or '0') >= tonumber(ARGV[4])
if lockdown and not lockedCode then return -1 end
local per = tonumber(ARGV[2])
local nf = 'n:' .. ARGV[6]
if tonumber(redis.call('HGET', KEYS[1], nf) or '0') >= per then return -1 end
if stored == ARGV[1] then
  redis.call('DEL', KEYS[1])
  return 1
end
local cap = tonumber(ARGV[7])
if lockedCode then cap = per end
redis.call('HINCRBY', KEYS[1], nf, 1)
if redis.call('HINCRBY', KEYS[1], 'total', 1) >= cap then redis.call('DEL', KEYS[1]) end
if redis.call('INCR', KEYS[2]) == 1 then redis.call('EXPIRE', KEYS[2], ARGV[5]) end
local fa = redis.call('INCR', KEYS[3])
if fa == 1 or fa > tonumber(ARGV[4]) then redis.call('EXPIRE', KEYS[3], ARGV[5]) end
return 0
",
    )
});

impl RedisCodes {
    pub fn new(redis: Arc<Pool>, prefix: &str, limits: Limits) -> Self {
        RedisCodes {
            redis,
            prefix: format!("{prefix}:otp:"),
            limits,
        }
    }
}

#[async_trait]
impl CodeStore for RedisCodes {
    async fn put(
        &self,
        email: &str,
        code: &str,
        ttl: Duration,
        resend_after: Duration,
    ) -> Result<bool, String> {
        let (p, k) = (&self.prefix, hash_key(&[email]));
        let mut call = PUT.key(format!("{p}{k}"));
        call.key(format!("{p}rl:{k}")).key(format!("{p}fa:{k}"));
        call.arg(hash_key(&[email, code]))
            .arg(resend_after.as_millis() as u64)
            .arg(LOCKED_RESEND_AFTER.as_millis() as u64)
            .arg(self.limits.per_address)
            .arg(ttl.as_millis().max(1) as u64);
        Ok(self.redis.script(&call).await? == 1)
    }

    async fn check(
        &self,
        email: &str,
        client: &str,
        code: &str,
        max_attempts: u32,
    ) -> Result<bool, String> {
        let (p, k) = (&self.prefix, hash_key(&[email]));
        let mut call = CHECK.key(format!("{p}{k}"));
        call.key(format!("{p}fc:{}", hash_key(&[email, client])))
            .key(format!("{p}fa:{k}"));
        call.arg(hash_key(&[email, code]))
            .arg(max_attempts.max(1))
            .arg(self.limits.per_client)
            .arg(self.limits.per_address)
            .arg(self.limits.window.as_secs())
            .arg(hash_key(&[client]))
            .arg(MAX_CODE_GUESSES);
        Ok(self.redis.script(&call).await? == 1)
    }
}

// ---- memory ----

struct Pending {
    hash: String,
    exp: Instant,
    /// Issued while the address was locked down.
    locked: bool,
    /// Wrong guesses from all networks, and per network.
    total: u32,
    by_net: HashMap<String, u32>,
}

#[derive(Default)]
struct State {
    pending: HashMap<String, Pending>,
    /// Until when no new code is sent.
    sent: HashMap<String, Instant>,
    /// Failures and until when they count, keyed "a:"+email and
    /// "c:"+email+client.
    fails: HashMap<String, (u32, Instant)>,
    swept: Option<Instant>,
}

impl State {
    fn sweep(&mut self, now: Instant) {
        if self
            .swept
            .is_some_and(|t| now - t < Duration::from_secs(60))
        {
            return;
        }
        self.swept = Some(now);
        self.pending.retain(|_, p| now <= p.exp);
        self.sent.retain(|_, until| now < *until);
        self.fails.retain(|_, (_, until)| now < *until);
    }

    fn count(&self, key: &str, now: Instant) -> u32 {
        match self.fails.get(key) {
            Some((n, until)) if now < *until => *n,
            _ => 0,
        }
    }

    /// Counts a failure. A window already at `slide` failures or more starts
    /// again now.
    fn fail(&mut self, key: String, now: Instant, window: Duration, slide: Option<u32>) {
        let f = self.fails.entry(key).or_insert((0, now + window));
        if now >= f.1 {
            *f = (0, now + window);
        }
        f.0 += 1;
        if slide.is_some_and(|s| f.0 > s) {
            f.1 = now + window;
        }
    }
}

/// The store of a single instance.
#[derive(Default)]
pub struct MemoryCodes {
    limits: Limits,
    state: Mutex<State>,
}

impl MemoryCodes {
    pub fn new(limits: Limits) -> Self {
        MemoryCodes {
            limits,
            state: Mutex::default(),
        }
    }

    fn check_now(&self, email: &str, client: &str, code: &str, max_attempts: u32) -> bool {
        let mut s = self.state.lock().unwrap_or_else(|e| e.into_inner());
        let now = Instant::now();
        let (ck, ak) = (format!("c:{email}\0{client}"), format!("a:{email}"));
        if s.count(&ck, now) >= self.limits.per_client {
            return false;
        }
        let lockdown = s.count(&ak, now) >= self.limits.per_address;
        let Some(p) = s.pending.get_mut(email).filter(|p| now <= p.exp) else {
            s.pending.remove(email);
            return false;
        };
        if lockdown && !p.locked {
            return false; // only codes issued since then are accepted
        }
        let per_net = max_attempts.max(1);
        if p.by_net.get(client).is_some_and(|n| *n >= per_net) {
            return false; // cut off for this code; other networks are not
        }
        if ct_eq(p.hash.as_bytes(), hash_key(&[email, code]).as_bytes()) {
            s.pending.remove(email);
            return true;
        }
        let limit = if p.locked { per_net } else { MAX_CODE_GUESSES };
        *p.by_net.entry(client.into()).or_default() += 1;
        p.total += 1;
        if p.total >= limit {
            s.pending.remove(email);
        }
        s.fail(ck, now, self.limits.window, None);
        s.fail(ak, now, self.limits.window, Some(self.limits.per_address));
        false
    }
}

#[async_trait]
impl CodeStore for MemoryCodes {
    async fn put(
        &self,
        email: &str,
        code: &str,
        ttl: Duration,
        resend_after: Duration,
    ) -> Result<bool, String> {
        let mut s = self.state.lock().unwrap_or_else(|e| e.into_inner());
        let now = Instant::now();
        s.sweep(now);
        if s.sent.get(email).is_some_and(|until| now < *until) {
            return Ok(false);
        }
        let locked = s.count(&format!("a:{email}"), now) >= self.limits.per_address;
        let wait = if locked {
            resend_after.max(LOCKED_RESEND_AFTER)
        } else {
            resend_after
        };
        s.sent.insert(email.into(), now + wait);
        let p = Pending {
            hash: hash_key(&[email, code]),
            exp: now + ttl,
            locked,
            total: 0,
            by_net: HashMap::new(),
        };
        s.pending.insert(email.into(), p);
        Ok(true)
    }

    async fn check(
        &self,
        email: &str,
        client: &str,
        code: &str,
        max_attempts: u32,
    ) -> Result<bool, String> {
        Ok(self.check_now(email, client, code, max_attempts))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const MIN: Duration = Duration::from_secs(60);

    type Fixture = (Arc<dyn CodeStore>, Option<(Arc<Pool>, String)>);

    /// Both stores (Redis when there is one to test against).
    async fn stores() -> Vec<Fixture> {
        let l = Limits::default();
        let mut v: Vec<Fixture> = vec![(Arc::new(MemoryCodes::new(l)), None)];
        if let Some((pool, prefix)) = crate::redisq::tests::pool().await {
            let s = RedisCodes::new(pool.clone(), &prefix, l);
            v.push((Arc::new(s), Some((pool, prefix))));
        }
        v
    }

    /// Go TestRedisTicketsAndCodes (the codes).
    #[tokio::test]
    async fn single_use_resend_and_expiry() {
        for (c, _) in stores().await {
            let e = "u@example.com";
            assert!(!c.check(e, "", "111111", 3).await.unwrap(), "none pending");
            assert!(c.put(e, "111111", MIN, MIN).await.unwrap());
            assert!(!c.put(e, "222222", MIN, MIN).await.unwrap(), "throttled");
            assert!(!c.check(e, "", "000000", 3).await.unwrap());
            assert!(c.check(e, "", "111111", 3).await.unwrap());
            assert!(!c.check(e, "", "111111", 3).await.unwrap(), "single use");

            let e = "v@example.com";
            c.put(e, "333333", MIN, MIN).await.unwrap();
            for _ in 0..3 {
                assert!(!c.check(e, "", "000000", 3).await.unwrap());
            }
            assert!(!c.check(e, "", "333333", 3).await.unwrap(), "cut off");

            let e = "x@example.com";
            let short = Duration::from_millis(30);
            c.put(e, "444444", short, Duration::ZERO).await.unwrap();
            tokio::time::sleep(Duration::from_millis(80)).await;
            assert!(!c.check(e, "", "444444", 3).await.unwrap(), "expired");
        }
    }

    /// Go TestOTPWrongGuessesDoNotBurnCodeForOthers.
    #[tokio::test]
    async fn wrong_guesses_do_not_burn_the_code_for_others() {
        for (c, _) in stores().await {
            let e = "victim@example.com";
            c.put(e, "123456", MIN, MIN).await.unwrap();
            for _ in 0..20 {
                assert!(!c.check(e, "198.51.100.1", "000000", 5).await.unwrap());
            }
            assert!(!c.check(e, "198.51.100.1", "123456", 5).await.unwrap());
            assert!(c.check(e, "192.0.2.1", "123456", 5).await.unwrap());
        }
    }

    /// The failures of one network count across resent codes.
    #[tokio::test]
    async fn network_lockout_survives_resends() {
        for (c, _) in stores().await {
            let e = "resend@example.com";
            for i in 0..4 {
                let code = format!("10000{i}");
                assert!(c.put(e, &code, MIN, Duration::ZERO).await.unwrap());
                for _ in 0..3 {
                    c.check(e, "198.51.100.1", "999999", 3).await.unwrap();
                }
            }
            // Ten failures: even the right code is refused from there.
            c.put(e, "555555", MIN, Duration::ZERO).await.unwrap();
            assert!(!c.check(e, "198.51.100.1", "555555", 3).await.unwrap());
            assert!(c.check(e, "192.0.2.1", "555555", 3).await.unwrap());
        }
    }

    /// Go TestOTPAddressLockdown.
    #[tokio::test]
    async fn address_lockdown() {
        for (c, redis) in stores().await {
            let e = "locked@example.com";
            // 50 failures from many networks, on several codes.
            for i in 0..5 {
                assert!(c.put(e, "123456", MIN, Duration::ZERO).await.unwrap());
                for j in 0..10 {
                    let net = format!("10.{i}.{j}.1");
                    assert!(!c.check(e, &net, "000000", 5).await.unwrap());
                }
            }
            // A code from before does not count any more...
            assert!(!c.check(e, "192.0.2.1", "123456", 5).await.unwrap());
            // ...but a new one does, with `max_attempts` guesses in total.
            assert!(c.put(e, "222222", MIN, Duration::ZERO).await.unwrap());
            let again = c.put(e, "333333", MIN, Duration::ZERO).await.unwrap();
            assert!(!again, "one code per LOCKED_RESEND_AFTER");
            assert!(!c.check(e, "10.9.9.1", "000000", 5).await.unwrap());
            assert!(c.check(e, "192.0.2.1", "222222", 5).await.unwrap());

            if let Some((pool, prefix)) = redis {
                let k = hash_key(&[e]);
                let mut ttl = redis::cmd("PTTL");
                ttl.arg(format!("{prefix}:otp:rl:{k}"));
                let ms: i64 = pool.run(&ttl).await.unwrap();
                assert!(ms > 500_000, "{ms}");
                pool.run::<()>(redis::cmd("DEL").arg(format!("{prefix}:otp:rl:{k}")))
                    .await
                    .unwrap();
                assert!(c.put(e, "444444", MIN, Duration::ZERO).await.unwrap());
                for j in 0..5 {
                    let net = format!("10.8.{j}.1");
                    c.check(e, &net, "000000", 5).await.unwrap();
                }
                let ok = c.check(e, "192.0.2.1", "444444", 5).await.unwrap();
                assert!(!ok, "five guesses from anywhere destroy it");
            }
        }
    }

    /// Go TestRedisCodesAtomic: parallel wrong guesses do not exceed the
    /// budgets, and a miss neither recreates a destroyed code nor drops its TTL.
    #[tokio::test]
    async fn redis_codes_are_atomic() {
        let Some((pool, prefix)) = crate::redisq::tests::pool().await else {
            return;
        };
        let c = Arc::new(RedisCodes::new(pool.clone(), &prefix, Limits::default()));
        let e = "w@example.com";
        let key = format!("{prefix}:otp:{}", hash_key(&[e]));
        c.put(e, "123456", MIN, Duration::from_millis(1))
            .await
            .unwrap();
        c.check(e, "192.0.2.1", "000000", 5).await.unwrap();
        let ttl: i64 = pool.run(redis::cmd("TTL").arg(&key)).await.unwrap();
        assert!(ttl > 0, "{ttl}");

        let flood = |nets: Vec<String>| {
            let c = c.clone();
            async move {
                let guesses = nets.into_iter().map(|net| {
                    let c = c.clone();
                    tokio::spawn(async move { c.check(e, &net, "999999", 5).await.unwrap() })
                });
                futures_util::future::join_all(guesses).await;
            }
        };
        flood(vec!["198.51.100.1".into(); 30]).await;
        let mut total = redis::cmd("HGET");
        total.arg(&key).arg("total");
        let n: u32 = pool.run(&total).await.unwrap();
        assert_eq!(n, 6, "1 and 5 from the flooding network");
        flood((0..100).map(|i| format!("10.0.{i}.1")).collect()).await;
        let left: i64 = pool.run(redis::cmd("EXISTS").arg(&key)).await.unwrap();
        assert_eq!(left, 0, "destroyed, and not recreated");
        assert!(!c.check(e, "192.0.2.1", "123456", 5).await.unwrap());
    }

    /// Go TestRedisCodesAddressLockdown, the parallel part: issuing and
    /// guessing stay atomic, and failures extend the lockdown.
    #[tokio::test]
    async fn redis_lockdown_is_atomic() {
        let Some((pool, prefix)) = crate::redisq::tests::pool().await else {
            return;
        };
        let c = Arc::new(RedisCodes::new(pool.clone(), &prefix, Limits::default()));
        let e = "par@example.com";
        let k = hash_key(&[e]);
        let fa = format!("{prefix}:otp:fa:{k}");
        let mut set = redis::cmd("SET");
        set.arg(&fa).arg(50).arg("PX").arg(2000);
        pool.run::<()>(&set).await.unwrap();
        let puts = (0..20).map(|_| c.put(e, "123456", MIN, Duration::from_millis(1)));
        let issued = futures_util::future::join_all(puts).await;
        assert_eq!(issued.iter().filter(|r| **r == Ok(true)).count(), 1);
        let nets: Vec<String> = (0..40).map(|i| format!("2001:db8:{i}::/64")).collect();
        futures_util::future::join_all(nets.iter().map(|n| c.check(e, n, "999999", 5))).await;
        let n: u32 = pool.run(redis::cmd("GET").arg(&fa)).await.unwrap();
        assert_eq!(n, 55);
        let left: i64 = pool
            .run(redis::cmd("EXISTS").arg(format!("{prefix}:otp:{k}")))
            .await
            .unwrap();
        assert_eq!(left, 0);
        let ttl: i64 = pool.run(redis::cmd("TTL").arg(&fa)).await.unwrap();
        assert!(ttl > 3500, "{ttl}");
    }
}
