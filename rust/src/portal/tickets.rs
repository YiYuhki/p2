//! One-time download tickets. Port of the Go `portal/tickets.go`.
//!
//! A ticket is issued only by POST, so that link scanners and mail preview bots
//! that follow GET links cannot start or use up a download.

use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use async_trait::async_trait;
use base64::Engine as _;

use crate::redisq::Pool;

#[async_trait]
pub trait Tickets: Send + Sync {
    /// A ticket for one download of the attachment within `ttl`.
    async fn issue(&self, attachment_id: &str, ttl: Duration) -> Result<String, String>;
    /// Consumes the ticket: the attachment it was issued for, or None when it
    /// is unknown, expired or used.
    async fn redeem(&self, ticket: &str) -> Result<Option<String>, String>;
}

/// 192 random bits, URL-safe.
pub(crate) fn random_ticket() -> String {
    let mut b = [0u8; 24];
    rand::RngCore::fill_bytes(&mut rand::rngs::OsRng, &mut b);
    base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(b)
}

/// Tickets in Redis (`<prefix>:ticket:<ticket>`), shared by all instances,
/// those of the Go version included.
pub struct RedisTickets {
    redis: Arc<Pool>,
    prefix: String,
}

impl RedisTickets {
    pub fn new(redis: Arc<Pool>, prefix: &str) -> Self {
        RedisTickets {
            redis,
            prefix: format!("{prefix}:ticket:"),
        }
    }
}

#[async_trait]
impl Tickets for RedisTickets {
    async fn issue(&self, id: &str, ttl: Duration) -> Result<String, String> {
        let ticket = random_ticket();
        let mut cmd = redis::cmd("SET");
        cmd.arg(format!("{}{ticket}", self.prefix)).arg(id);
        cmd.arg("PX").arg(ttl.as_millis().max(1) as u64);
        self.redis.run::<()>(&cmd).await?;
        Ok(ticket)
    }

    async fn redeem(&self, ticket: &str) -> Result<Option<String>, String> {
        let mut cmd = redis::cmd("GETDEL");
        cmd.arg(format!("{}{ticket}", self.prefix));
        // Not repeated after a lost connection: it may have been used up. The
        // user is sent back to the page for another one.
        self.redis.run_once(&cmd).await
    }
}

/// Tickets of a single instance.
#[derive(Default)]
pub struct MemoryTickets {
    m: Mutex<HashMap<String, (String, Instant)>>,
}

impl MemoryTickets {
    pub fn new() -> Self {
        Self::default()
    }
}

#[async_trait]
impl Tickets for MemoryTickets {
    async fn issue(&self, id: &str, ttl: Duration) -> Result<String, String> {
        let now = Instant::now();
        let mut m = self.m.lock().unwrap_or_else(|e| e.into_inner());
        m.retain(|_, (_, exp)| *exp >= now);
        let ticket = random_ticket();
        m.insert(ticket.clone(), (id.into(), now + ttl));
        Ok(ticket)
    }

    async fn redeem(&self, ticket: &str) -> Result<Option<String>, String> {
        let mut m = self.m.lock().unwrap_or_else(|e| e.into_inner());
        let found = m.remove(ticket).filter(|(_, exp)| Instant::now() <= *exp);
        Ok(found.map(|(id, _)| id))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Go TestRedisTicketsAndCodes (the tickets), for both stores.
    #[tokio::test]
    async fn tickets_are_used_once() {
        let mut stores: Vec<Box<dyn Tickets>> = vec![Box::new(MemoryTickets::new())];
        let redis = crate::redisq::tests::pool().await;
        if let Some((pool, prefix)) = &redis {
            stores.push(Box::new(RedisTickets::new(pool.clone(), prefix)));
        }
        for s in stores {
            let ttl = Duration::from_secs(60);
            let (a, b) = (
                s.issue("att-1", ttl).await.unwrap(),
                s.issue("att-1", ttl).await.unwrap(),
            );
            assert!(a != b && a.len() == 32, "{a}");
            assert_eq!(s.redeem(&a).await.unwrap().as_deref(), Some("att-1"));
            assert_eq!(s.redeem(&a).await.unwrap(), None);
            assert_eq!(s.redeem("").await.unwrap(), None);
            let t = s.issue("att-2", Duration::from_millis(20)).await.unwrap();
            tokio::time::sleep(Duration::from_millis(60)).await;
            assert_eq!(s.redeem(&t).await.unwrap(), None);
            s.redeem(&b).await.unwrap();
        }
    }
}
