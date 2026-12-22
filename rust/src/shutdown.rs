//! Graceful-shutdown bookkeeping: work that must not be cut off by process
//! exit (an SMTP transaction, a hold release) holds an [`InFlight`] guard,
//! and shutdown waits — bounded — until none is left.

use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

/// Default bound on how long shutdown waits for in-flight work.
pub const DRAIN_TIMEOUT: Duration = Duration::from_secs(30);

/// Default bound on how long shutdown then waits for notices and webhook
/// events.
pub const NOTICE_TIMEOUT: Duration = Duration::from_secs(5);

/// A counter of in-flight units of work.
#[derive(Default)]
pub struct InFlight {
    n: AtomicUsize,
}

/// Counts as in flight until dropped.
pub struct Guard<'a>(&'a InFlight);

impl Drop for Guard<'_> {
    fn drop(&mut self) {
        self.0.n.fetch_sub(1, Ordering::AcqRel);
    }
}

impl InFlight {
    pub const fn new() -> Self {
        InFlight {
            n: AtomicUsize::new(0),
        }
    }

    pub fn enter(&self) -> Guard<'_> {
        self.n.fetch_add(1, Ordering::AcqRel);
        Guard(self)
    }

    pub fn count(&self) -> usize {
        self.n.load(Ordering::Acquire)
    }

    /// Waits until nothing is in flight or `max` elapses; true when idle.
    pub async fn wait_idle(&self, max: Duration) -> bool {
        let deadline = tokio::time::Instant::now() + max;
        loop {
            if self.count() == 0 {
                return true;
            }
            if tokio::time::Instant::now() >= deadline {
                return false;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    }
}

static GLOBAL: InFlight = InFlight::new();

/// The process-wide tracker the SMTP listeners and hold releases use.
pub fn global() -> &'static InFlight {
    &GLOBAL
}

static NOTICES: InFlight = InFlight::new();

/// The process-wide tracker of notices sent in the background: hold review
/// links, decisions and verdict notices.
pub fn notices() -> &'static InFlight {
    &NOTICES
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn waits_for_guards_bounded() {
        static T: InFlight = InFlight::new();
        assert!(T.wait_idle(Duration::ZERO).await);
        let g = T.enter();
        let _g2 = T.enter();
        assert_eq!(T.count(), 2);
        assert!(!T.wait_idle(Duration::from_millis(100)).await, "bounded");
        drop(g);
        let h = tokio::spawn(async move {
            tokio::time::sleep(Duration::from_millis(150)).await;
            drop(_g2);
        });
        let t = std::time::Instant::now();
        assert!(T.wait_idle(Duration::from_secs(5)).await);
        assert!(t.elapsed() >= Duration::from_millis(100));
        h.await.unwrap();
    }
}
