//! For tests that hold work to a time.

use std::time::Duration;

/// The CPU time of this thread. Unlike the time on the clock it does not grow
/// when other programs keep the machine busy. (Not what other threads and
/// child processes use.)
pub struct Cpu(Duration);

impl Cpu {
    pub fn now() -> Cpu {
        let t = rustix::time::clock_gettime(rustix::time::ClockId::ThreadCPUTime);
        Cpu(Duration::new(t.tv_sec as u64, t.tv_nsec as u32))
    }

    pub fn elapsed(&self) -> Duration {
        Cpu::now().0.saturating_sub(self.0)
    }
}
