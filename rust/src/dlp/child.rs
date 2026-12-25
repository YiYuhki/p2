//! Parser children. Some files are read by code that trusts the numbers in
//! them: a PDF of 311 bytes can ask for 12 GB, and running out of memory ends
//! the process. Such files are read in a child process instead: this program,
//! started again as a parser, with limits on its address space and CPU time.
//! The parent bounds how long it waits and what it takes from the child. A
//! child that fails in any way leaves the file uninspected (incomplete: the
//! strictest action), never clean.
//!
//! A child serves one file at a time, and is kept for the next one for a
//! moment: an archive may hold thousands of PDFs. Both talk over pipes in
//! frames: a kind (one byte), the length (4 bytes, big endian) and the payload.
//! Nothing is written to disk.

use std::io::{BufReader, BufWriter, ErrorKind, Read, Write};
use std::os::fd::AsFd;
use std::os::unix::process::ExitStatusExt;
use std::sync::{Arc, Condvar, Mutex, MutexGuard};
use std::time::{Duration, Instant};

use rustix::event::PollFlags;
use rustix::process::Resource;
use serde::{Deserialize, Serialize};

use super::extract::Deadline;
use super::process::{self, Group, Slots};
use super::{ole, pdf, picture};

/// The first argument of a child.
pub(super) const PARSER_ARG: &str = "dlp-parser-child";

/// Bounds the parser children; 0 is the default.
#[derive(Clone, Copy, Debug, Default, PartialEq)]
pub struct ParserLimits {
    /// Children at a time.
    pub processes: usize,
    /// Address space of one child.
    pub memory_mb: u64,
    /// For one file: CPU time, and time waited for the child.
    pub timeout: Duration,
}

impl ParserLimits {
    /// The limits with the defaults for a machine with `system` bytes of
    /// memory filled in: all children together take at most half of it, from
    /// 2 GiB on.
    pub fn or_default(self, system: u64) -> ParserLimits {
        const PROCESSES: usize = 4;
        ParserLimits {
            processes: match self.processes {
                0 => PROCESSES,
                n => n,
            },
            memory_mb: match self.memory_mb {
                0 => ((system >> 20) / (2 * PROCESSES as u64)).clamp(256, 1024),
                n => n,
            },
            timeout: if self.timeout.is_zero() {
                Duration::from_secs(30)
            } else {
                self.timeout
            },
        }
    }
}

/// How long an idle child is kept.
const IDLE: Duration = Duration::from_secs(5);
/// A child that used this much CPU time or memory, or read this many files, is
/// not kept.
const MAX_CPU: Duration = Duration::from_secs(5);
const MAX_RESIDENT: u64 = 64 << 20;
const MAX_FILES: usize = 200;
/// The address space of any child: large pictures get more than
/// [`ParserLimits::memory_mb`].
const MAX_MEMORY_MB: u64 = 2048;
/// Allowed on top, for address space that is reserved but not used.
const SPARE_MB: u64 = 32;
/// The stack children parse on (objects nest up to 1000 deep).
const STACK: usize = 64 << 20;

/// Why a child did not finish.
#[derive(Debug, Clone, PartialEq)]
pub(super) enum ChildError {
    /// It died, or exceeded a limit.
    Failed(&'static str),
    /// The scan has no more time.
    Deadline,
    /// The receiver of the frames had enough.
    Stopped,
}

const DIED: &str = "분석 프로세스 비정상 종료";
const OUT_OF_MEMORY: &str = "분석 프로세스 메모리 한도 초과";
const OUT_OF_CPU: &str = "분석 프로세스 CPU 시간 한도 초과";
const OUT_OF_TIME: &str = "분석 프로세스 시간 한도 초과";
pub(super) const TOO_MUCH: &str = "분석 프로세스 출력 한도 초과";
pub(super) const BAD_ANSWER: ChildError = ChildError::Failed("분석 프로세스 응답 오류");

/// Asks a child to read one file; its data follows.
#[derive(Serialize, Deserialize, Default, Clone)]
pub(super) struct Request {
    pub kind: Kind,
    /// Address space (0: [`ParserLimits::memory_mb`]).
    pub memory_mb: u64,
    /// Seconds of CPU time.
    pub cpu: u64,
    /// See [`pdf::Meter`].
    pub budget: i64,
    pub start: i64,
    pub size: i64,
    pub ocr: bool,
    pub max_decoded: usize,
    pub min_pixels: usize,
    pub image_budget: i64,
    pub decoded: usize,
    pub images: usize,
    pub max_pixels: usize,
    /// The largest stream of a compound file that is read.
    pub max_stream: u64,
}

#[derive(Serialize, Deserialize, Default, Clone, Copy, PartialEq, Debug)]
pub(super) enum Kind {
    #[default]
    Pdf,
    Ole,
    Picture,
}

/// Ends the answer to a request.
#[derive(Serialize, Deserialize, Default, Debug)]
pub(super) struct Answer {
    /// The file could not be read.
    pub error: Option<String>,
    pub problems: Vec<String>,
    pub limits: Vec<String>,
    pub budget: i64,
    pub over: bool,
    pub image_budget: i64,
    pub decoded: usize,
    /// Do not use this child again.
    retire: bool,
}

/// What a child sends.
pub(super) mod frame {
    pub const REQUEST: u8 = b'R';
    pub const DATA: u8 = b'D';
    /// Text; that of the reading in which split values are joined.
    pub const TEXT: u8 = b'T';
    pub const JOINED: u8 = b'J';
    /// A picture: its number (4 bytes), and the file.
    pub const IMAGE: u8 = b'I';
    /// A file attached to a PDF: its name, NUL, data.
    pub const FILE: u8 = b'F';
    /// The PDF is to be rendered: 1 if its text is needed as well, and why.
    pub const RENDER: u8 = b'P';
    /// A stream of a compound file (its key, NUL, data), or a prepared
    /// picture.
    pub const STREAM: u8 = b'S';
    /// An [`super::Answer`].
    pub const END: u8 = b'E';
}

/// The children of a scanner.
#[derive(Debug)]
pub(super) struct Pool {
    pub lim: ParserLimits,
    slots: Slots,
    idle: Arc<Idle>,
}

#[derive(Debug, Default)]
struct Idle {
    state: Mutex<IdleState>,
    changed: Condvar,
}

#[derive(Debug, Default)]
struct IdleState {
    children: Vec<(Instant, Proc)>,
    /// A thread ends those that nobody needs.
    watched: bool,
    closed: bool,
}

impl Idle {
    fn lock(&self) -> MutexGuard<'_, IdleState> {
        self.state.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// Ends children that were idle for long, until there are none.
    fn watch(&self) {
        let mut s = self.lock();
        loop {
            let now = Instant::now();
            let old = |t: Instant| s.closed || now.saturating_duration_since(t) >= IDLE;
            let n = s.children.iter().take_while(|(t, _)| old(*t)).count();
            let ended: Vec<_> = s.children.drain(..n).collect();
            if !ended.is_empty() {
                drop(s);
                drop(ended);
                s = self.lock();
                continue;
            }
            let Some((t, _)) = s.children.first() else {
                s.watched = false;
                return;
            };
            let left = (*t + IDLE).saturating_duration_since(now);
            let left = left.max(Duration::from_millis(1));
            s = self
                .changed
                .wait_timeout(s, left)
                .unwrap_or_else(|e| e.into_inner())
                .0;
        }
    }
}

struct Proc {
    // (Dropped, and thereby killed, after its pipes were closed.)
    stdin: std::process::ChildStdin,
    stdout: std::process::ChildStdout,
    stderr: std::process::ChildStderr,
    group: Group,
    /// It read a file before.
    used: bool,
    /// Read from `stdout`, and how much of it was used.
    buf: Vec<u8>,
    at: usize,
}

impl std::fmt::Debug for Proc {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "Proc({})", self.group.0.id())
    }
}

impl Drop for Pool {
    fn drop(&mut self) {
        let mut s = self.idle.lock();
        s.closed = true;
        let ended = std::mem::take(&mut s.children);
        drop(s);
        self.idle.changed.notify_all();
        drop(ended);
    }
}

/// The time a child has left for a file, and that of the scan.
struct Clock<'a> {
    left: Duration,
    deadline: &'a Deadline,
}

impl Clock<'_> {
    /// Waits for a pipe on the time of the child.
    fn wait(&mut self, fd: impl AsFd, what: PollFlags) -> Result<(), ChildError> {
        let scan = self.deadline.left().unwrap_or(Duration::MAX);
        if scan.is_zero() {
            return Err(ChildError::Deadline);
        }
        if self.left.is_zero() {
            return Err(ChildError::Failed(OUT_OF_TIME));
        }
        let start = Instant::now();
        let res = process::wait_ready(&[(fd.as_fd(), what)], self.left.min(scan));
        self.left = self.left.saturating_sub(start.elapsed());
        res.map_err(|_| ChildError::Failed("분석 프로세스 오류"))
    }
}

type Frames<'a> = &'a mut dyn FnMut(u8, Vec<u8>) -> Result<(), ChildError>;

impl Pool {
    /// `lim` without defaults (see [`ParserLimits::or_default`]).
    pub fn new(lim: ParserLimits) -> Pool {
        Pool {
            slots: Slots::new(lim.processes),
            lim,
            idle: Arc::default(),
        }
    }

    fn get(&self) -> Result<Proc, ChildError> {
        while let Some((_, mut p)) = { self.idle.lock().children.pop() } {
            if !p.group.ended() {
                return Ok(p);
            }
        }
        Proc::start().map_err(|_| ChildError::Failed("분석 프로세스 시작 실패"))
    }

    fn keep(&self, p: Proc) {
        let mut s = self.idle.lock();
        s.children.push((Instant::now(), p));
        if !std::mem::replace(&mut s.watched, true) {
            let idle = self.idle.clone();
            let watch = std::thread::Builder::new().name("dlp-children".into());
            if watch.spawn(move || idle.watch()).is_err() {
                s.watched = false;
                s.children.pop(); // (nobody would end it)
            }
        }
    }

    /// Has a child read `data`, of a message from `sender`. Every frame but the last goes to `frame`,
    /// which may stop the child; the time it takes does not count against
    /// the child. `most` bounds what the child may send.
    pub fn call(
        &self,
        sender: &str,
        req: &Request,
        data: &[u8],
        most: u64,
        deadline: &Deadline,
        frame: Frames<'_>,
    ) -> Result<Answer, ChildError> {
        let Some(_slot) = self.slots.take(sender, deadline) else {
            return Err(ChildError::Deadline);
        };
        let mut answered = false;
        let mut count = |kind, b| {
            answered = true;
            frame(kind, b)
        };
        let (res, used) = self.call_once(req, data, most, deadline, &mut count);
        if used && !answered && matches!(res, Err(ChildError::Failed(DIED))) {
            // It may have died of something else since its last file.
            return self.call_once(req, data, most, deadline, frame).0;
        }
        res
    }

    /// [`Pool::call`] with one child, and whether it had read files before.
    fn call_once(
        &self,
        req: &Request,
        data: &[u8],
        most: u64,
        deadline: &Deadline,
        frame: Frames<'_>,
    ) -> (Result<Answer, ChildError>, bool) {
        let mut p = match self.get() {
            Ok(p) => p,
            Err(e) => return (Err(e), false),
        };
        let used = std::mem::replace(&mut p.used, true);
        let mut req = req.clone();
        if req.memory_mb == 0 {
            req.memory_mb = self.lim.memory_mb;
        }
        req.cpu = self.lim.timeout.as_secs_f64().ceil() as u64;
        let mut clock = Clock {
            left: self.lim.timeout,
            deadline,
        };
        // (However this ends, the child does too unless it is kept.)
        let mut res = p.exchange(&req, data, most, &mut clock, frame);
        match &res {
            Ok(a) if !a.retire => self.keep(p),
            Err(ChildError::Failed(DIED)) => res = Err(p.why_it_died()),
            _ => {}
        }
        (res, used)
    }

    #[cfg(test)]
    pub fn idle_pids(&self) -> Vec<u32> {
        let s = self.idle.lock();
        s.children.iter().map(|c| c.1.group.0.id()).collect()
    }

    #[cfg(test)]
    pub fn slots(&self) -> &Slots {
        &self.slots
    }
}

impl Proc {
    fn start() -> std::io::Result<Proc> {
        let args = [std::ffi::OsStr::new(PARSER_ARG)];
        let env = [("MALLOC_ARENA_MAX", "1")];
        let mut group = process::start(&process::program(), &args, &env)?;
        let c = &mut group.0;
        let (Some(stdin), Some(stdout), Some(stderr)) =
            (c.stdin.take(), c.stdout.take(), c.stderr.take())
        else {
            return Err(ErrorKind::BrokenPipe.into());
        };
        process::unblock(&stdin)?;
        process::unblock(&stdout)?;
        process::unblock(&stderr)?;
        Ok(Proc {
            stdin,
            stdout,
            stderr,
            group,
            used: false,
            buf: Vec::new(),
            at: 0,
        })
    }

    fn exchange(
        &mut self,
        req: &Request,
        data: &[u8],
        most: u64,
        clock: &mut Clock<'_>,
        frame: Frames<'_>,
    ) -> Result<Answer, ChildError> {
        let head = serde_json::to_vec(req).map_err(|_| BAD_ANSWER)?;
        for (kind, b) in [(frame::REQUEST, &head[..]), (frame::DATA, data)] {
            let len = u32::try_from(b.len()).map_err(|_| ChildError::Failed(TOO_MUCH))?;
            self.write(&[&[kind][..], &len.to_be_bytes()].concat(), clock)?;
            self.write(b, clock)?;
        }
        let mut left = most;
        loop {
            let h = self.read(5, clock)?;
            let len = u64::from(u32::from_be_bytes([h[1], h[2], h[3], h[4]]));
            if len > left {
                return Err(ChildError::Failed(TOO_MUCH));
            }
            left -= len;
            let b = self.read(len as usize, clock)?;
            if h[0] == frame::END {
                return serde_json::from_slice(&b).map_err(|_| BAD_ANSWER);
            }
            frame(h[0], b)?;
        }
    }

    fn write(&mut self, mut b: &[u8], clock: &mut Clock<'_>) -> Result<(), ChildError> {
        while !b.is_empty() {
            match self.stdin.write(b) {
                Ok(n) => b = &b[n..],
                Err(e) if e.kind() == ErrorKind::WouldBlock => {
                    clock.wait(&self.stdin, PollFlags::OUT)?;
                }
                Err(e) if e.kind() == ErrorKind::Interrupted => {}
                Err(_) => return Err(ChildError::Failed(DIED)),
            }
        }
        Ok(())
    }

    fn read(&mut self, n: usize, clock: &mut Clock<'_>) -> Result<Vec<u8>, ChildError> {
        // (Memory is taken as the data comes.)
        let mut out = Vec::with_capacity(n.min(1 << 20));
        loop {
            let have = &self.buf[self.at..];
            let k = have.len().min(n - out.len());
            out.extend(&have[..k]);
            self.at += k;
            if out.len() == n {
                return Ok(out);
            }
            self.at = 0;
            self.buf.resize(64 << 10, 0);
            let got = process::read_some(&mut self.stdout, &mut self.buf);
            let got = got.ok().flatten();
            self.buf.truncate(got.unwrap_or(0));
            match got {
                None => return Err(ChildError::Failed(DIED)),
                Some(0) => clock.wait(&self.stdout, PollFlags::IN)?,
                Some(_) => {}
            }
        }
    }

    /// Says what ended the child on its own.
    fn why_it_died(&mut self) -> ChildError {
        // Its output is closed: it has ended, or is about to.
        let start = Instant::now();
        while !self.group.ended() && start.elapsed() < Duration::from_secs(1) {
            std::thread::sleep(Duration::from_millis(1));
        }
        let mut said = [0; 4 << 10];
        let n = process::read_some(&mut self.stderr, &mut said);
        let said = String::from_utf8_lossy(&said[..n.ok().flatten().unwrap_or(0)]);
        self.group.end();
        let signal = self.group.0.wait().ok().and_then(|s| s.signal());
        const SIGXCPU: i32 = 24;
        ChildError::Failed(if said.contains("memory allocation") {
            OUT_OF_MEMORY
        } else if signal == Some(SIGXCPU) {
            OUT_OF_CPU
        } else {
            DIED
        })
    }
}

/// Prepares a picture for text recognition (see [`picture::prepare`]) in a
/// child whose memory fits it.
pub(super) fn prepare(
    pool: &Pool,
    b: &[u8],
    max_pixels: usize,
    mem: &super::memory::Lease,
    deadline: &Deadline,
) -> Result<Vec<u8>, PrepareError> {
    let bad = |e: &str| PrepareError::Picture(e.to_string());
    let (w, h) = picture::size(b).ok_or_else(|| bad("unknown format"))?;
    if picture::too_many_pixels(w, h, max_pixels) {
        return Err(bad(picture::TOO_LARGE));
    }
    // Decoded (up to 8 bytes a pixel), and scaled to at most 4000 across with
    // 32 bytes for each pixel in between.
    let long = w.max(h);
    let across = if long > 4000 { w * 4000 / long } else { w }.min(4000);
    let need = ((8 * w * h + 32 * across.max(1) * h) as u64 >> 20) + 64;
    let req = Request {
        kind: Kind::Picture,
        memory_mb: (need * 5 / 4).clamp(256, MAX_MEMORY_MB),
        max_pixels,
        ..Default::default()
    };
    // (Small ones are within what every child may take.)
    let take = if need >= 64 + 16 { need << 20 } else { 0 };
    let Some(_hold) = mem.hold(take, deadline) else {
        return Err(PrepareError::Child(ChildError::Deadline));
    };
    let mut out = Vec::new();
    let res = pool.call(&mem.sender(), &req, b, 64 << 20, deadline, &mut |_, b| {
        out = b;
        Ok(())
    });
    match res {
        Err(e) => Err(PrepareError::Child(e)),
        Ok(a) if out.is_empty() => Err(bad(&a.error.unwrap_or_default())),
        Ok(_) => Ok(out),
    }
}

/// Why a picture was not prepared.
#[derive(Debug, PartialEq)]
pub(super) enum PrepareError {
    /// It cannot be read.
    Picture(String),
    Child(ChildError),
}

// ---- the child ----

/// Answers requests on stdin until it ends.
pub(super) fn main() -> ! {
    let serve = std::thread::Builder::new().stack_size(STACK).spawn(serve);
    // (A panic was printed; the parent says that the child died.)
    let ok = serve.is_ok_and(|t| t.join().is_ok());
    std::process::exit(if ok { 0 } else { 3 });
}

/// The size of the address space, and of what is in memory.
fn memory_now() -> (u64, u64) {
    let pages = || {
        let s = std::fs::read_to_string("/proc/self/statm").ok()?;
        let mut f = s.split(' ').map(|n| n.parse::<u64>().ok());
        Some((f.next()??, f.next()??))
    };
    match pages() {
        Some((space, resident)) => {
            let page = rustix::param::page_size() as u64;
            (space * page, resident * page)
        }
        None => (1 << 30, 0),
    }
}

fn cpu_time() -> Duration {
    let t = rustix::time::clock_gettime(rustix::time::ClockId::ProcessCPUTime);
    Duration::new(t.tv_sec as u64, t.tv_nsec as u32)
}

fn read_frame(r: &mut dyn Read, want: u8) -> std::io::Result<Vec<u8>> {
    let mut h = [0; 5];
    r.read_exact(&mut h)?;
    if h[0] != want {
        return Err(ErrorKind::InvalidData.into());
    }
    let len = u32::from_be_bytes([h[1], h[2], h[3], h[4]]);
    let mut b = vec![0; len as usize];
    r.read_exact(&mut b)?;
    Ok(b)
}

/// Writes frames; the parent being gone ends the process.
struct Sender<W: Write>(BufWriter<W>);

impl<W: Write> Sender<W> {
    fn send(&mut self, kind: u8, parts: &[&[u8]]) {
        let len: usize = parts.iter().map(|p| p.len()).sum();
        let mut write = || {
            let len = u32::try_from(len).map_err(|_| ErrorKind::InvalidInput)?;
            self.0.write_all(&[kind])?;
            self.0.write_all(&len.to_be_bytes())?;
            for p in parts {
                self.0.write_all(p)?;
            }
            if kind == frame::END {
                self.0.flush()?;
            }
            Ok::<_, std::io::Error>(())
        };
        if write().is_err() {
            std::process::exit(3);
        }
    }
}

impl<W: Write> pdf::Output for Sender<W> {
    fn text(&mut self, joined: bool, text: &str) {
        let kind = if joined { frame::JOINED } else { frame::TEXT };
        self.send(kind, &[text.as_bytes()]);
    }

    fn image(&mut self, number: usize, data: &[u8]) {
        self.send(frame::IMAGE, &[&(number as u32).to_be_bytes(), data]);
    }

    fn file(&mut self, name: &str, data: &[u8]) {
        let name = name.replace('\0', "");
        self.send(frame::FILE, &[name.as_bytes(), b"\0", data]);
    }

    fn render(&mut self, why: &str, need_text: bool) {
        self.send(frame::RENDER, &[&[need_text.into()], why.as_bytes()]);
    }
}

fn serve() {
    let set = |r, soft, hard| {
        if let Err(e) = process::limit(r, soft, hard) {
            eprintln!("rlimit: {e}");
            std::process::exit(1);
        }
    };
    set(Resource::Core, 0, 0);
    set(Resource::Fsize, 0, 0); // no files; pipes are not limited
    let (base, _) = memory_now();
    let mut r = BufReader::with_capacity(64 << 10, std::io::stdin());
    let mut w = Sender(BufWriter::with_capacity(64 << 10, std::io::stdout()));
    for n in 1.. {
        let Ok(head) = read_frame(&mut r, frame::REQUEST) else {
            return; // the parent has no more
        };
        let Ok(req) = serde_json::from_slice::<Request>(&head) else {
            std::process::exit(2);
        };
        if n == 1 {
            // On top of what earlier files may take.
            let cpu = req.cpu + MAX_CPU.as_secs();
            set(Resource::Cpu, cpu, cpu + 1);
        }
        // What earlier files took is still mapped, and is used again.
        let now = memory_now().0;
        let most = (base + (req.memory_mb << 20)).max(now) + (SPARE_MB << 20);
        set(
            Resource::As,
            most,
            base + ((MAX_MEMORY_MB + 2 * SPARE_MB) << 20),
        );
        let Ok(data) = read_frame(&mut r, frame::DATA) else {
            std::process::exit(2);
        };
        let mut a = answer(&req, &data, &mut w);
        drop(data);
        a.retire = n >= MAX_FILES || cpu_time() > MAX_CPU / 2 || memory_now().1 > MAX_RESIDENT;
        w.send(frame::END, &[&serde_json::to_vec(&a).unwrap_or_default()]);
    }
}

/// Reads one file.
fn answer<W: Write>(req: &Request, data: &[u8], w: &mut Sender<W>) -> Answer {
    let mut m = pdf::Meter {
        budget: req.budget,
        start: req.start,
        size: req.size,
        image_budget: req.image_budget,
        decoded: req.decoded,
        max_decoded: req.max_decoded,
        images: req.images,
        ocr: req.ocr,
        min_pixels: req.min_pixels,
        ..Default::default()
    };
    let mut error = None;
    match req.kind {
        Kind::Pdf => pdf::read(data, &mut m, w),
        Kind::Ole => {
            if read_ole(req, data, &mut m, w).is_err() {
                error = Some("손상된 문서".to_string());
            }
        }
        Kind::Picture => match picture::prepare(data, req.max_pixels) {
            Ok(b) => w.send(frame::STREAM, &[&b]),
            Err(e) => error = Some(e),
        },
    }
    Answer {
        error,
        problems: m.problems,
        limits: m.limits,
        budget: m.budget,
        over: m.over,
        image_budget: m.image_budget,
        decoded: m.decoded,
        retire: false,
    }
}

/// Reads a PDF, a compound file or a picture as a child does, but in this
/// process: a fuzzer does not see into others.
#[doc(hidden)]
pub fn parse_here(data: &[u8]) {
    let kind = if pdf::start(data).is_some() {
        Kind::Pdf
    } else if data.starts_with(ole::MAGIC) {
        Kind::Ole
    } else {
        Kind::Picture
    };
    let req = Request {
        kind,
        budget: 16 << 20,
        start: 16 << 20,
        size: data.len() as i64,
        ocr: true,
        max_decoded: 20,
        image_budget: 16 << 20,
        max_pixels: 4 << 20,
        max_stream: 16 << 20,
        ..Default::default()
    };
    let mut w = Sender(BufWriter::new(std::io::sink()));
    answer(&req, data, &mut w);
}

/// Sends the streams of a compound file.
fn read_ole<W: Write>(
    req: &Request,
    data: &[u8],
    m: &mut pdf::Meter,
    w: &mut Sender<W>,
) -> Result<(), ole::Damaged> {
    let o = ole::Ole::open(data)?;
    for f in o.streams()? {
        if f.size > req.max_stream {
            m.limits.push("문서 스트림이 너무 큼 (일부 미검사)".into());
            continue;
        }
        // Charged to the budget: a chain can repeat sectors, so the streams
        // are not bounded by the size of the file.
        let mut b = Vec::new();
        let res = o.read(&f, &mut |part| {
            b.extend(part);
            m.charge(part.len() as i64)
        });
        if m.over {
            return Ok(());
        }
        if res.is_err() {
            m.problems.push("손상된 문서 스트림 (일부 미검사)".into());
        }
        if !b.is_empty() {
            w.send(frame::STREAM, &[f.key.as_bytes(), &[0], &b]);
        }
    }
    Ok(())
}
