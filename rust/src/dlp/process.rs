//! Runs other programs for files that are not trusted: converters, 7-Zip,
//! Tesseract, and this program itself as a parser ([`super::child`]).
//!
//! Every program gets limits on its address space, its CPU time and the size of
//! the files it writes, a process group of its own, which is killed as a whole
//! when the time is over, and a minimal environment. To set the limits this
//! program is started first ([`TOOL_ARG`]); it applies them to itself and then
//! becomes the tool. (That needs no `prlimit` to be installed, and unlike
//! limits set from outside there is no moment without them.)

use std::collections::HashMap;
use std::ffi::OsStr;
use std::io::{ErrorKind, Read, Write};
use std::os::fd::{AsFd, BorrowedFd};
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::OnceLock;
use std::time::{Duration, Instant};

use rustix::event::{poll, PollFd, PollFlags, Timespec};
use rustix::process::{getrlimit, kill_process_group, setrlimit, Pid, Resource, Rlimit, Signal};

use super::extract::Deadline;

/// The first argument of this program when it becomes a tool.
const TOOL_ARG: &str = "dlp-tool-child";
/// Marks a process this program started as a child of itself.
pub(super) const CHILD_ENV: &str = "SECMAIL_DLP_CHILD";

static PROGRAM: OnceLock<PathBuf> = OnceLock::new();

/// Names the program that is started for the children, for tests that are not
/// it themselves. It must begin with [`run_child`].
pub fn set_program(path: impl Into<PathBuf>) {
    let _ = PROGRAM.set(path.into());
}

/// The running program, whatever became of its file since.
pub(super) fn program() -> PathBuf {
    if let Some(p) = PROGRAM.get() {
        return p.clone();
    }
    let own = Path::new("/proc/self/exe");
    if own.exists() {
        return own.into();
    }
    std::env::current_exe().unwrap_or_else(|_| own.into())
}

/// Does the work of a child and never returns, if this process was started as
/// one. The first thing `main` does.
pub fn run_child() {
    if std::env::var_os(CHILD_ENV).is_none() {
        return;
    }
    let mut args = std::env::args_os().skip(1);
    let kind = args.next();
    if kind.as_deref() == Some(OsStr::new(super::child::PARSER_ARG)) {
        super::child::main();
    }
    if kind.as_deref() == Some(OsStr::new(TOOL_ARG)) {
        become_tool(args);
    }
}

/// `exec`s the tool with the limits named first.
fn become_tool(mut args: impl Iterator<Item = std::ffi::OsString>) -> ! {
    let what = [Resource::As, Resource::Cpu, Resource::Fsize, Resource::Core];
    for r in what {
        let n = args.next().and_then(|a| a.to_str()?.parse().ok());
        if n.is_none_or(|n| limit(r, n, n).is_err()) {
            eprintln!("cannot limit {r:?}");
            std::process::exit(126);
        }
    }
    if let Some(tool) = args.next() {
        let e = Command::new(&tool).args(args).env_remove(CHILD_ENV).exec();
        eprintln!("{}: {e}", tool.to_string_lossy());
    }
    std::process::exit(127);
}

/// Limits a resource, never above what is allowed already.
pub(super) fn limit(r: Resource, soft: u64, hard: u64) -> rustix::io::Result<()> {
    let most = getrlimit(r).maximum.unwrap_or(u64::MAX);
    setrlimit(
        r,
        Rlimit {
            current: Some(soft.min(most)),
            maximum: Some(hard.min(most)),
        },
    )
}

/// What a tool may take.
#[derive(Clone, Copy, Debug)]
pub(super) struct ToolLimits {
    pub address_space_mb: u64,
    pub cpu_seconds: u64,
    pub output_file_mb: u64,
}

impl Default for ToolLimits {
    /// Enough for large scans, and little enough that a hostile file does not
    /// exhaust the machine: with less than 8 GiB, a tool may take a quarter
    /// of the memory, at least 1 GiB.
    fn default() -> Self {
        let mb = super::memory::system_memory() >> 22;
        ToolLimits {
            address_space_mb: mb.clamp(1024, 2048),
            cpu_seconds: 120,
            output_file_mb: 512,
        }
    }
}

/// A process in a group of its own, which ends with it.
pub(super) struct Group(pub Child);

impl Group {
    /// The process ended (it was waited for).
    pub fn ended(&mut self) -> bool {
        !matches!(self.0.try_wait(), Ok(None))
    }

    pub fn end(&mut self) {
        // (Until it was waited for, nobody else has its number.)
        if let (false, Some(pid)) = (self.ended(), Pid::from_raw(self.0.id() as i32)) {
            let _ = kill_process_group(pid, Signal::KILL);
            let _ = self.0.wait();
        }
    }
}

impl Drop for Group {
    fn drop(&mut self) {
        self.end();
    }
}

/// Starts `program` in a group of its own with pipes and nothing else of ours.
pub(super) fn start(
    program: &Path,
    args: &[&OsStr],
    env: &[(&str, &str)],
) -> std::io::Result<Group> {
    Command::new(program)
        .args(args)
        .env_clear()
        .envs([
            ("PATH", "/usr/local/bin:/usr/bin:/bin"),
            ("LC_ALL", "C.UTF-8"),
        ])
        .env(CHILD_ENV, "1")
        .envs(env.iter().copied())
        .current_dir("/")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .process_group(0)
        .spawn()
        .map(Group)
}

/// Reads and writes on `fd` return at once.
pub(super) fn unblock(fd: impl AsFd) -> std::io::Result<()> {
    let flags = rustix::fs::fcntl_getfl(&fd)?;
    rustix::fs::fcntl_setfl(&fd, flags | rustix::fs::OFlags::NONBLOCK)?;
    Ok(())
}

/// Waits until one of the pipes is ready, at most `time`.
pub(super) fn wait_ready(
    fds: &[(BorrowedFd<'_>, PollFlags)],
    time: Duration,
) -> std::io::Result<()> {
    let mut fds: Vec<_> = fds
        .iter()
        .map(|&(fd, f)| PollFd::from_borrowed_fd(fd, f))
        .collect();
    // (Rounded up: a wait of 0 would be repeated.)
    let time = Timespec {
        tv_sec: time.as_secs().min(3600) as i64,
        tv_nsec: i64::from(time.subsec_nanos()).max(1),
    };
    match poll(&mut fds, Some(&time)) {
        Err(rustix::io::Errno::INTR) => Ok(()),
        res => res.map(|_| ()).map_err(Into::into),
    }
}

/// Reads what there is, at most a buffer full; None at the end.
pub(super) fn read_some(r: &mut dyn Read, buf: &mut [u8]) -> std::io::Result<Option<usize>> {
    match r.read(buf) {
        Ok(0) => Ok(None),
        Ok(n) => Ok(Some(n)),
        Err(e) if matches!(e.kind(), ErrorKind::WouldBlock | ErrorKind::Interrupted) => Ok(Some(0)),
        Err(e) => Err(e),
    }
}

/// Why a tool gave nothing.
#[derive(Clone, Debug, PartialEq)]
pub(super) enum ToolError {
    /// The time was over.
    Timeout,
    Failed(String),
}

impl From<std::io::Error> for ToolError {
    fn from(e: std::io::Error) -> Self {
        ToolError::Failed(e.to_string())
    }
}

/// What a tool wrote.
#[derive(Debug, Default)]
pub(super) struct ToolOutput {
    pub success: bool,
    /// None: a signal ended it.
    pub code: Option<i32>,
    pub out: Vec<u8>,
    /// There was more than allowed.
    pub overflow: bool,
    pub err: Vec<u8>,
}

/// How long a process that a tool left behind may keep its pipes open.
const LINGER: Duration = Duration::from_secs(5);

/// Runs a tool with `input`, and returns the first `most` bytes it writes.
/// It never outlives this call.
pub(super) fn run_tool(
    tool: &Path,
    args: &[&OsStr],
    input: &[u8],
    most: usize,
    lim: ToolLimits,
    deadline: &Deadline,
) -> Result<ToolOutput, ToolError> {
    let limits = [
        lim.address_space_mb << 20,
        lim.cpu_seconds,
        lim.output_file_mb << 20,
        0,
    ]
    .map(|n| n.to_string());
    let mut all: Vec<&OsStr> = vec![OsStr::new(TOOL_ARG)];
    all.extend(limits.iter().map(OsStr::new));
    all.push(tool.as_os_str());
    all.extend(args);
    // One thread per tool: pictures are read side by side instead.
    let mut p = start(&program(), &all, &[("OMP_THREAD_LIMIT", "1")])?;
    let (mut stdin, mut stdout, mut stderr) =
        (p.0.stdin.take(), p.0.stdout.take(), p.0.stderr.take());
    if let Some(f) = &stdin {
        unblock(f)?;
    }
    if let Some(f) = &stdout {
        unblock(f)?;
    }
    if let Some(f) = &stderr {
        unblock(f)?;
    }
    let mut out = ToolOutput::default();
    let mut input = input;
    let mut buf = vec![0; 64 << 10];
    let mut gone: Option<Instant> = None;
    while stdout.is_some() || stderr.is_some() {
        let mut fds = Vec::new();
        if input.is_empty() {
            stdin = None;
        }
        if let Some(f) = &stdin {
            fds.push((f.as_fd(), PollFlags::OUT));
        }
        if let Some(f) = &stdout {
            fds.push((f.as_fd(), PollFlags::IN));
        }
        if let Some(f) = &stderr {
            fds.push((f.as_fd(), PollFlags::IN));
        }
        let left = deadline.left().unwrap_or(LINGER);
        if left.is_zero() {
            return Err(ToolError::Timeout);
        }
        if gone.is_some_and(|t| t.elapsed() > LINGER) {
            break;
        }
        // (Not longer: the tool may have ended and left somebody behind.)
        wait_ready(&fds, left.min(Duration::from_millis(500)))?;
        if gone.is_none() && p.ended() {
            gone = Some(Instant::now());
        }
        if let Some(f) = &mut stdin {
            match f.write(input) {
                Ok(n) => input = &input[n..],
                Err(e) if matches!(e.kind(), ErrorKind::WouldBlock | ErrorKind::Interrupted) => {}
                Err(_) => input = &[], // it wants no more
            }
        }
        if let Some(f) = &mut stdout {
            match read_some(f, &mut buf)? {
                None => stdout = None,
                Some(n) => {
                    let room = most - out.out.len();
                    out.overflow |= n > room;
                    out.out.extend(&buf[..n.min(room)]);
                }
            }
        }
        if let Some(f) = &mut stderr {
            match read_some(f, &mut buf)? {
                None => stderr = None,
                Some(n) => {
                    let room = (64usize << 10).saturating_sub(out.err.len());
                    out.err.extend(&buf[..n.min(room)]);
                }
            }
        }
    }
    drop((stdin, stdout, stderr));
    // It closed its output: it is about to end.
    let mut pause = Duration::from_micros(100);
    let status = loop {
        if let Some(s) = p.0.try_wait()? {
            break s;
        }
        if deadline.left().is_some_and(|l| l.is_zero()) {
            return Err(ToolError::Timeout);
        }
        std::thread::sleep(pause);
        pause = (2 * pause).min(Duration::from_millis(20));
    };
    out.success = status.success();
    out.code = status.code();
    Ok(out)
}

/// The path of a program: looked up on PATH unless it has a '/'.
pub(super) fn find_program(name: &str) -> Option<PathBuf> {
    use std::os::unix::fs::PermissionsExt;
    let runs = |p: &PathBuf| {
        std::fs::metadata(p).is_ok_and(|m| m.is_file() && m.permissions().mode() & 0o111 != 0)
    };
    if name.contains('/') {
        let p = std::fs::canonicalize(name).unwrap_or_else(|_| name.into());
        return Some(p).filter(runs);
    }
    let path = std::env::var_os("PATH")?;
    let dirs = std::env::split_paths(&path).filter(|d| d.is_absolute());
    dirs.map(|d| d.join(name)).find(runs)
}

/// The first of a tool's names that is installed. A configured one takes
/// precedence, "none" turns the tool off.
pub(super) fn find_tool(command: &str, names: &[&str], fall_back: bool) -> Option<PathBuf> {
    match command {
        "none" => None,
        "" => names.iter().find_map(|n| find_program(n)),
        c => {
            let own = find_program(c);
            own.or_else(|| {
                names
                    .iter()
                    .filter(|_| fall_back)
                    .find_map(|n| find_program(n))
            })
        }
    }
}

/// Slots for programs that run at the same time, shared fairly between the
/// senders of the messages they are for: a free one goes to the waiting sender
/// that holds the fewest (and has waited longest since its last), and one sender never holds all (of three or more).
#[derive(Debug)]
pub(super) struct Slots {
    size: usize,
    state: std::sync::Mutex<Holders>,
    freed: std::sync::Condvar,
}

#[derive(Debug, Default)]
struct Holders {
    used: usize,
    /// Slots by sender.
    held: HashMap<String, usize>,
    /// Requests in order.
    waiting: Vec<(u64, String)>,
    requests: u64,
    /// When the senders that hold or wait were last served.
    served: HashMap<String, u64>,
}

impl Holders {
    fn of(&self, sender: &str) -> usize {
        self.held.get(sender).copied().unwrap_or(0)
    }

    /// The request that is served next.
    fn next(&self, size: usize) -> Option<u64> {
        // (Two are not kept apart: that would halve what one sender gets.)
        let others = if size < 3 { 0 } else { size.div_ceil(4) };
        let may = |held: usize| self.used < size && held < size - others;
        let last = |s: &String| self.served.get(s).copied().unwrap_or(0);
        let waiting = self
            .waiting
            .iter()
            .map(|(id, s)| (self.of(s), last(s), *id));
        waiting.filter(|w| may(w.0)).min().map(|w| w.2)
    }

    /// Forgets a sender that neither holds nor waits.
    fn forget(&mut self, sender: &str) {
        if self.of(sender) == 0 && !self.waiting.iter().any(|w| w.1 == sender) {
            self.held.remove(sender);
            self.served.remove(sender);
        }
    }
}

/// A slot, given back when it is dropped. Nothing may wait for another slot,
/// or read what it unpacked, while it holds one: nested files would wait for
/// themselves.
pub(super) struct Slot<'a> {
    slots: &'a Slots,
    sender: String,
}

impl Slots {
    pub fn new(n: usize) -> Slots {
        Slots {
            size: n.max(1),
            state: Default::default(),
            freed: Default::default(),
        }
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, Holders> {
        self.state.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// Waits for a slot for a message of `sender`; None when the time is over.
    pub fn take(&self, sender: &str, deadline: &Deadline) -> Option<Slot<'_>> {
        let mut s = self.lock();
        s.requests += 1;
        let id = s.requests;
        s.waiting.push((id, sender.to_string()));
        loop {
            let ok = s.next(self.size) == Some(id);
            let left = deadline.left().unwrap_or(Duration::from_secs(3600));
            if ok || left.is_zero() {
                s.waiting.retain(|w| w.0 != id);
                if ok {
                    s.used += 1;
                    *s.held.entry(sender.to_string()).or_default() += 1;
                    s.requests += 1;
                    let now = s.requests;
                    s.served.insert(sender.to_string(), now);
                }
                s.forget(sender);
                // (It may be another's turn now.)
                self.freed.notify_all();
                return ok.then(|| Slot {
                    slots: self,
                    sender: sender.to_string(),
                });
            }
            let woken = self.freed.wait_timeout(s, left);
            s = woken.unwrap_or_else(|e| e.into_inner()).0;
        }
    }

    #[cfg(test)]
    pub fn free(&self) -> usize {
        self.size - self.lock().used
    }

    #[cfg(test)]
    pub fn waiting(&self) -> usize {
        self.lock().waiting.len()
    }
}

impl Drop for Slot<'_> {
    fn drop(&mut self) {
        let mut s = self.slots.lock();
        s.used -= 1;
        if let Some(n) = s.held.get_mut(&self.sender) {
            *n -= 1;
        }
        s.forget(&self.sender);
        self.slots.freed.notify_all();
    }
}

/// Unit tests start themselves as children: this runs before the test harness
/// does.
#[cfg(all(test, target_os = "linux"))]
#[used]
#[link_section = ".init_array"]
static BEFORE_MAIN: extern "C" fn() = {
    extern "C" fn before_main() {
        run_child();
    }
    before_main
};

#[cfg(test)]
mod tests {
    use super::*;

    fn sh(script: &str, input: &[u8], most: usize, ms: u64) -> Result<ToolOutput, ToolError> {
        let dl = Deadline::after(Duration::from_millis(ms));
        let args = ["-c", script].map(OsStr::new);
        let lim = ToolLimits {
            address_space_mb: 200,
            cpu_seconds: 1,
            output_file_mb: 1,
        };
        run_tool(Path::new("/bin/sh"), &args, input, most, lim, &dl)
    }

    #[test]
    fn tools_run_within_their_limits() {
        let o = sh("cat; echo no >&2; env | sort", b"hello\n", 1 << 20, 20_000).unwrap();
        let s = String::from_utf8(o.out).unwrap();
        assert!(
            o.success && s.starts_with("hello\n") && o.err == b"no\n",
            "{s}"
        );
        assert!(!s.contains("HOME") && !s.contains(CHILD_ENV), "{s}");
        let input = vec![b'x'; 3 << 20];
        let o = sh("cat", &input, 2 << 20, 20_000).unwrap();
        assert!(o.success && o.overflow && o.out.len() == 2 << 20);
        let o = sh(
            "ulimit -v; ulimit -t; ulimit -f; ulimit -c",
            b"",
            100,
            20_000,
        )
        .unwrap();
        let s = String::from_utf8(o.out).unwrap();
        assert!(s.starts_with("204800\n1\n") && s.ends_with("\n0\n"), "{s}");
        assert!(!sh("exit 3", &input, 100, 20_000).unwrap().success);
        assert!(
            !sh("while :; do :; done", b"", 100, 20_000).unwrap().success,
            "CPU time"
        );
    }

    #[test]
    fn nothing_of_a_tool_is_left() {
        let start = Instant::now();
        // (The number of the process left behind.)
        let dir = std::env::temp_dir().join(format!("secmail-test-{}", std::process::id()));
        let script = format!("sleep 60 & echo $! >{}; wait", dir.display());
        assert_eq!(sh(&script, b"", 100, 500).unwrap_err(), ToolError::Timeout);
        assert!(start.elapsed() < Duration::from_secs(5));
        let pid = std::fs::read_to_string(&dir).unwrap();
        std::fs::remove_file(&dir).unwrap();
        let stat = format!("/proc/{}/stat", pid.trim());
        for _ in 0..100 {
            match std::fs::read_to_string(&stat) {
                Ok(s) if !s.contains(") Z ") => std::thread::sleep(Duration::from_millis(20)),
                _ => return,
            }
        }
        panic!("{pid} lives");
    }

    #[test]
    fn slots_are_given_back() {
        let s = Slots::new(1);
        let a = s.take("a", &Deadline::default()).unwrap();
        let soon = Deadline::after(Duration::from_millis(20));
        assert!(s.take("b", &soon).is_none());
        std::thread::scope(|t| {
            t.spawn(|| {
                let long = Deadline::after(Duration::from_secs(20));
                assert!(s.take("a", &long).is_some());
            });
            std::thread::sleep(Duration::from_millis(20));
            drop(a);
        });
        assert_eq!(s.free(), 1);
        let left = s.lock();
        assert!(left.held.is_empty() && left.waiting.is_empty() && left.served.is_empty());
    }

    /// Much work of one sender: another gets a slot at once if there are
    /// several, and else the next one.
    #[test]
    fn senders_share_the_slots() {
        for (size, most) in [(1, 1), (2, 2), (3, 2), (4, 3), (8, 6)] {
            let s = Slots::new(size);
            let long = || Deadline::after(Duration::from_secs(20));
            let mut held: Vec<_> = (0..most)
                .map(|_| s.take("a", &long()).expect("not granted"))
                .collect();
            std::thread::scope(|t| {
                let (order, got) = std::sync::mpsc::channel();
                let work = |who: &'static str| {
                    let (order, s) = (order.clone(), &s);
                    t.spawn(move || {
                        let slot = s.take(who, &long()).expect("not granted");
                        order.send(who).unwrap();
                        std::thread::sleep(Duration::from_millis(5));
                        drop(slot);
                    });
                };
                let waiting = |n| {
                    while s.lock().waiting.len() < n {
                        std::thread::sleep(Duration::from_millis(1));
                    }
                };
                (0..8).for_each(|_| work("a"));
                waiting(8);
                work("b");
                if most == size {
                    waiting(9);
                    held.pop();
                }
                assert_eq!(got.recv().unwrap(), "b", "{size}");
                held.clear();
                assert_eq!(got.iter().take(8).count(), 8);
            });
            assert_eq!(s.free(), size);
        }
    }
}
