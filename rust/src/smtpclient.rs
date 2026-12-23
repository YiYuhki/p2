//! Minimal async SMTP client used to relay to the upstream (internal) mail
//! server (plaintext + the EHLO/MAIL/RCPT/DATA dialog) with required STARTTLS
//! via tokio-rustls.

use std::time::Duration;

use tokio::io::{AsyncBufRead, AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::net::TcpStream;

use crate::tls::BoxIo;
use tokio::time::timeout;

/// Connection options.
#[derive(Clone, Debug)]
pub struct Options {
    pub addr: String,
    pub helo_name: String,
    pub timeout: Duration,
    /// Upgrade with STARTTLS; the connection fails when the server does not
    /// offer it (never a silent fallback to plain text).
    pub starttls: bool,
    /// Same as `starttls` (kept for configurations that set it).
    pub require_tls: bool,
    /// Skip certificate verification (private-CA internal upstreams).
    pub insecure_skip_verify: bool,
}

impl Default for Options {
    fn default() -> Self {
        Options {
            addr: String::new(),
            helo_name: "localhost".into(),
            timeout: Duration::from_secs(60),
            starttls: false,
            require_tls: false,
            insecure_skip_verify: false,
        }
    }
}

#[derive(Debug)]
pub enum Error {
    /// Transport failure (connect/read/write) — the caller maps this to a 4xx.
    Transport(String),
    /// The upstream replied with an SMTP error code; relayed verbatim (the
    /// lines of a multi-line reply are separated by "\n").
    Smtp { code: u16, message: String },
    /// Failed after the whole message, the terminating "." included, may
    /// have reached the server, without a definite reply: it may have been
    /// accepted (and be delivered), so it must not simply be sent again.
    Unknown(String),
}

impl Error {
    /// The connection is gone: a transport failure, or the 421 a server
    /// sends as it closes the session (e.g. Postfix's idle timeout).
    pub fn connection_lost(&self) -> bool {
        matches!(
            self,
            Error::Transport(_) | Error::Unknown(_) | Error::Smtp { code: 421, .. }
        )
    }
}

impl std::fmt::Display for Error {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Error::Transport(e) => write!(f, "smtpclient: {e}"),
            Error::Smtp { code, message } => {
                write!(f, "{code} {}", message.replace('\n', " "))
            }
            Error::Unknown(e) => write!(f, "smtpclient: delivery result unknown: {e}"),
        }
    }
}

type Result<T> = std::result::Result<T, Error>;

/// Least time a message body may take to reach the server.
const BODY_WRITE_MIN: Duration = Duration::from_secs(5 * 60);
/// Bytes per second a larger body is given time for.
const BODY_WRITE_RATE: u64 = 10 << 10;

/// How long writing a DATA body of `size` bytes may take in all: a server
/// that stops reading for a while is waited for, one that stops for good
/// does not hold the session forever.
pub fn body_deadline(size: usize) -> Duration {
    BODY_WRITE_MIN.max(Duration::from_secs(size as u64 / BODY_WRITE_RATE))
}

/// The final reply to DATA may take this many times [`Options::timeout`]: a
/// server that is still storing (or scanning) the message must not be given
/// up on, or it is delivered and then sent again.
pub const SUBMISSION_FACTOR: u32 = 5;

/// A live SMTP session with the upstream.
pub struct Client {
    conn: BufReader<BoxIo>,
    timeout: Duration,
    /// [`body_deadline`], shorter in tests.
    body_wait: fn(usize) -> Duration,
    helo: String,
    /// Everything on the connection must be done by then
    /// ([`Client::set_deadline`]).
    deadline: Option<tokio::time::Instant>,
    /// EHLO keywords (uppercase) advertised by the server.
    ext: Vec<String>,
    tls: bool,
}

impl Client {
    /// Connects, reads the greeting and sends EHLO (falling back to HELO).
    /// A refusal of the session says nothing about the mail: like any other
    /// failure here it is [`Error::Transport`] (a 4xx for the client).
    pub async fn dial(opts: &Options) -> Result<Client> {
        Self::dial_session(opts).await.map_err(|e| match e {
            Error::Smtp { .. } => Error::Transport(format!("session refused: {e}")),
            e => e,
        })
    }

    async fn dial_session(opts: &Options) -> Result<Client> {
        let to = if opts.timeout.is_zero() {
            Duration::from_secs(60)
        } else {
            opts.timeout
        };
        let helo = if opts.helo_name.is_empty() {
            "localhost".to_string()
        } else {
            opts.helo_name.clone()
        };
        // ":25" means this host, as in Go.
        let addr = match opts.addr.strip_prefix(':') {
            Some(port) => format!("localhost:{port}"),
            None => opts.addr.clone(),
        };
        let stream = timeout(to, TcpStream::connect(&addr))
            .await
            .map_err(|_| Error::Transport("connect timed out".into()))?
            .map_err(|e| Error::Transport(e.to_string()))?;
        // (Every command would wait for a delayed ACK otherwise.)
        let _ = stream.set_nodelay(true);
        let mut c = Client {
            conn: BufReader::new(Box::new(stream) as BoxIo),
            timeout: to,
            body_wait: body_deadline,
            deadline: None,
            helo,
            ext: Vec::new(),
            tls: false,
        };
        let (code, _) = c.read_reply().await?;
        if code != 220 {
            return Err(Error::Transport(format!("unexpected greeting {code}")));
        }
        c.ehlo().await?;
        if opts.starttls || opts.require_tls {
            if !c.has_ext("STARTTLS") {
                let _ = c.quit().await;
                return Err(Error::Transport("upstream does not offer STARTTLS".into()));
            }
            c.starttls(host_of(&addr), opts.insecure_skip_verify)
                .await?;
        }
        Ok(c)
    }

    /// Whether the session is TLS-protected.
    pub fn is_tls(&self) -> bool {
        self.tls
    }

    /// Whether the server offers SMTPUTF8 (RFC 6531).
    pub fn offers_smtputf8(&self) -> bool {
        self.has_ext("SMTPUTF8")
    }

    fn has_ext(&self, kw: &str) -> bool {
        self.ext.iter().any(|e| e == kw)
    }

    async fn starttls(&mut self, host: &str, insecure: bool) -> Result<()> {
        self.cmd("STARTTLS", 220).await?;
        let conn = std::mem::replace(
            &mut self.conn,
            BufReader::new(
                Box::new(tokio::io::join(tokio::io::empty(), tokio::io::sink())) as BoxIo,
            ),
        );
        let io = conn.into_inner();
        let tls = timeout(self.timeout, crate::tls::connect(io, host, insecure))
            .await
            .map_err(|_| Error::Transport("tls handshake timed out".into()))?
            .map_err(Error::Transport)?;
        self.conn = BufReader::new(tls);
        self.tls = true;
        self.ext.clear();
        self.ehlo().await
    }

    async fn ehlo(&mut self) -> Result<()> {
        let helo = self.helo.clone();
        self.write_line(&format!("EHLO {helo}")).await?;
        let (code, lines) = self.read_reply_lines(self.timeout).await?;
        if code == 250 {
            self.ext = lines
                .iter()
                .skip(1)
                .filter_map(|l| l.split_whitespace().next())
                .map(|k| k.to_ascii_uppercase())
                .collect();
            return Ok(());
        }
        // Fall back to HELO.
        self.write_line(&format!("HELO {helo}")).await?;
        let (code, msg) = self.read_reply().await?;
        if code == 250 {
            Ok(())
        } else {
            Err(Error::Smtp { code, message: msg })
        }
    }

    /// Starts a transaction. Messages are passed on as they came, so an
    /// 8-bit body is announced whenever the server knows about them. With
    /// `utf8` the transaction is an SMTPUTF8 one: refused here (nothing is
    /// sent) when the server does not offer it.
    pub async fn mail(&mut self, from: &str, utf8: bool) -> Result<()> {
        check_address(from)?;
        let mut line = format!("MAIL FROM:<{from}>");
        if self.has_ext("8BITMIME") {
            line.push_str(" BODY=8BITMIME");
        }
        if utf8 {
            if !self.offers_smtputf8() {
                return Err(no_smtputf8());
            }
            line.push_str(" SMTPUTF8");
        }
        self.cmd(&line, 250).await
    }

    pub async fn rcpt(&mut self, to: &str) -> Result<()> {
        check_address(to)?;
        self.cmd(&format!("RCPT TO:<{to}>"), 250).await
    }

    /// Checks that the server still answers.
    pub async fn noop(&mut self) -> Result<()> {
        self.cmd("NOOP", 250).await
    }

    /// Sends DATA, the dot-stuffed message, and the terminating "." line.
    pub async fn data(&mut self, msg: &[u8]) -> Result<()> {
        self.data_start().await?;
        self.data_body(msg).await
    }

    /// Sends the DATA command and waits for 354. Nothing of the message has
    /// been sent when this fails, so the transaction can safely be replayed
    /// on a new connection.
    pub async fn data_start(&mut self) -> Result<()> {
        self.write_line("DATA").await?;
        let (code, m) = self.read_reply().await?;
        if code != 354 {
            return Err(Error::Smtp { code, message: m });
        }
        Ok(())
    }

    /// After [`Client::data_start`]: sends the dot-stuffed message and the
    /// terminating "." line and waits for the final reply. A failure before
    /// the terminating line was sent is a definite one
    /// ([`Error::Transport`]); after that the result is
    /// [`Error::Unknown`] unless the server answered.
    pub async fn data_body(&mut self, msg: &[u8]) -> Result<()> {
        // Dot-stuff in bounded chunks instead of copying the whole message.
        let until = tokio::time::Instant::now() + (self.body_wait)(msg.len());
        const CHUNK: usize = 64 * 1024;
        let mut st = StuffState::default();
        let mut buf = Vec::with_capacity(CHUNK + 1024);
        for piece in msg.chunks(CHUNK) {
            buf.clear();
            st.stuff_into(piece, &mut buf);
            self.write_until(&buf, until).await?;
        }
        buf.clear();
        st.finish(&mut buf);
        if !buf.is_empty() {
            self.write_until(&buf, until).await?;
        }
        let end: &[u8] = if msg.is_empty() || st.ends_crlf() {
            b".\r\n"
        } else {
            b"\r\n.\r\n"
        };
        let sent = match self.write_until(end, until).await {
            Ok(()) => {
                self.read_reply_within(self.timeout * SUBMISSION_FACTOR)
                    .await
            }
            Err(e) => Err(e),
        };
        let (code, m) = sent.map_err(|e| match e {
            Error::Transport(e) => Error::Unknown(e),
            e => e,
        })?;
        if (200..300).contains(&code) {
            Ok(())
        } else {
            Err(Error::Smtp { code, message: m })
        }
    }

    pub async fn reset(&mut self) -> Result<()> {
        self.cmd("RSET", 250).await
    }

    pub async fn quit(&mut self) -> Result<()> {
        self.write_line("QUIT").await?;
        let _ = self.read_reply().await;
        Ok(())
    }

    async fn cmd(&mut self, line: &str, want: u16) -> Result<()> {
        self.write_line(line).await?;
        let (code, msg) = self.read_reply().await?;
        if code == want || (want == 250 && matches!(code, 251 | 252)) {
            Ok(())
        } else {
            Err(Error::Smtp { code, message: msg })
        }
    }

    async fn write_line(&mut self, line: &str) -> Result<()> {
        self.write_all(format!("{line}\r\n").as_bytes()).await
    }

    async fn write_all(&mut self, data: &[u8]) -> Result<()> {
        let until = tokio::time::Instant::now() + self.timeout;
        self.write_until(data, until).await
    }

    /// Bounds everything that follows: past `at` it fails, as a definite
    /// failure or [`Error::Unknown`] depending on how far the message got.
    pub fn set_deadline(&mut self, at: tokio::time::Instant) {
        self.deadline = Some(at);
    }

    fn limit(&self, until: tokio::time::Instant) -> tokio::time::Instant {
        self.deadline.map_or(until, |d| d.min(until))
    }

    async fn write_until(&mut self, data: &[u8], until: tokio::time::Instant) -> Result<()> {
        let until = self.limit(until);
        tokio::time::timeout_at(until, async {
            self.conn.write_all(data).await?;
            self.conn.flush().await
        })
        .await
        .map_err(|_| Error::Transport("write timed out".into()))?
        .map_err(|e| Error::Transport(e.to_string()))
    }

    /// Reads a (possibly multi-line) SMTP reply and returns its code and
    /// text (lines separated by "\n").
    async fn read_reply(&mut self) -> Result<(u16, String)> {
        self.read_reply_within(self.timeout).await
    }

    async fn read_reply_within(&mut self, wait: Duration) -> Result<(u16, String)> {
        let (code, lines) = self.read_reply_lines(wait).await?;
        Ok((code, lines.join("\n")))
    }

    /// Reads a multi-line reply, returning the code and each line's text.
    /// Lines are read as bytes with a length cap and the code is parsed from
    /// the first three bytes, so arbitrary (non-UTF-8, multibyte) input cannot
    /// panic the parser.
    async fn read_reply_lines(&mut self, wait: Duration) -> Result<(u16, Vec<String>)> {
        let mut out = Vec::new();
        let mut line = Vec::new();
        loop {
            if out.len() >= MAX_REPLY_LINES {
                return Err(Error::Transport("reply has too many lines".into()));
            }
            let until = self.limit(tokio::time::Instant::now() + wait);
            let r = tokio::time::timeout_at(
                until,
                read_line_limited(&mut self.conn, &mut line, MAX_REPLY_LINE),
            )
            .await
            .map_err(|_| Error::Transport("read timed out".into()))?
            .map_err(|e| Error::Transport(e.to_string()))?;
            match r {
                LineRead::Eof => return Err(Error::Transport("connection closed".into())),
                LineRead::TooLong => return Err(Error::Transport("reply line too long".into())),
                LineRead::Line => {}
            }
            let (code, more, text) = parse_reply_line(&line)?;
            out.push(text);
            if !more {
                return Ok((code, out));
            }
        }
    }
}

/// Refuses an address that would break the command line it is put in.
fn check_address(addr: &str) -> Result<()> {
    if addr.bytes().any(|b| b < b' ' || b == 0x7f) {
        return Err(Error::Smtp {
            code: 553,
            message: "5.1.3 Address contains control characters".into(),
        });
    }
    Ok(())
}

/// The refusal of mail that needs SMTPUTF8 when the next hop lacks it
/// (RFC 6531 section 3.2 and RFC 6530 section 9: X.6.7).
pub fn no_smtputf8() -> Error {
    Error::Smtp {
        code: 553,
        message: "5.6.7 Internationalized mail (SMTPUTF8) is not supported by the next mail server"
            .into(),
    }
}

/// Maximum length of one upstream reply line (RFC 5321 says 512; be lenient).
const MAX_REPLY_LINE: usize = 64 * 1024;
/// Maximum number of lines in one upstream reply.
const MAX_REPLY_LINES: usize = 1000;

/// Parses one reply line into (code, continuation?, text), working on bytes.
fn parse_reply_line(line: &[u8]) -> Result<(u16, bool, String)> {
    let mut end = line.len();
    while end > 0 && (line[end - 1] == b'\n' || line[end - 1] == b'\r') {
        end -= 1;
    }
    let line = &line[..end];
    if line.len() < 3 || !line[..3].iter().all(u8::is_ascii_digit) {
        return Err(Error::Transport(format!(
            "bad reply line {:?}",
            String::from_utf8_lossy(line)
        )));
    }
    let code = line[..3]
        .iter()
        .fold(0u16, |acc, d| acc * 10 + u16::from(d - b'0'));
    // A hyphen after the code means more lines follow.
    let more = line.get(3) == Some(&b'-');
    let text = String::from_utf8_lossy(line.get(4..).unwrap_or(&[]))
        .trim()
        .to_string();
    Ok((code, more, text))
}

/// Result of [`read_line_limited`].
#[derive(Debug, PartialEq, Eq)]
pub enum LineRead {
    /// A complete line (including its terminating LF) was read into the buffer.
    Line,
    /// The line exceeded the cap. The rest of the line (through its LF) was
    /// consumed and discarded; the buffer holds only a prefix.
    TooLong,
    /// The peer closed the connection before a complete line arrived.
    Eof,
}

/// Reads one LF-terminated line into `buf` (cleared first), storing at most
/// `max` bytes. An overlong line is consumed through its end and reported as
/// [`LineRead::TooLong`], so the stream stays in sync without unbounded
/// buffering.
pub async fn read_line_limited<R: AsyncBufRead + Unpin>(
    r: &mut R,
    buf: &mut Vec<u8>,
    max: usize,
) -> std::io::Result<LineRead> {
    buf.clear();
    let mut too_long = false;
    loop {
        let avail = r.fill_buf().await?;
        if avail.is_empty() {
            return Ok(LineRead::Eof);
        }
        let (n, done) = match avail.iter().position(|&b| b == b'\n') {
            Some(i) => (i + 1, true),
            None => (avail.len(), false),
        };
        if !too_long {
            let room = max.saturating_sub(buf.len());
            if n > room {
                buf.extend_from_slice(&avail[..room]);
                too_long = true;
            } else {
                buf.extend_from_slice(&avail[..n]);
            }
        }
        r.consume(n);
        if done {
            return Ok(if too_long {
                LineRead::TooLong
            } else {
                LineRead::Line
            });
        }
    }
}

/// Dot-stuffs a message per RFC 5321 §4.5.2 (a line starting with "." gets an
/// extra "."), normalizing bare LF to CRLF. Byte-exact for 8-bit content.
#[cfg(test)]
fn dot_stuff(msg: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(msg.len() + 64);
    let mut st = StuffState::default();
    st.stuff_into(msg, &mut out);
    st.finish(&mut out);
    out
}

/// Incremental dot-stuffing across chunk boundaries. Bare LF and bare CR
/// are both normalized to CRLF on the wire, so no "<CR>.<CR><LF>"-style
/// sequence can reach the upstream unstuffed (SMTP smuggling).
struct StuffState {
    bol: bool,
    /// A CR was seen and not yet emitted (waiting to see if LF follows).
    pending_cr: bool,
    last2: [u8; 2],
}

impl Default for StuffState {
    fn default() -> Self {
        StuffState {
            bol: true,
            pending_cr: false,
            last2: [0, 0],
        }
    }
}

impl StuffState {
    fn push(&mut self, out: &mut Vec<u8>, b: u8) {
        out.push(b);
        self.last2 = [self.last2[1], b];
    }

    fn eol(&mut self, out: &mut Vec<u8>) {
        self.push(out, b'\r');
        self.push(out, b'\n');
        self.bol = true;
    }

    fn stuff_into(&mut self, msg: &[u8], out: &mut Vec<u8>) {
        for &b in msg {
            if self.pending_cr {
                self.pending_cr = false;
                self.eol(out);
                if b == b'\n' {
                    continue; // CRLF
                }
                // bare CR: already emitted as CRLF; process b on a new line
            }
            match b {
                b'\r' => self.pending_cr = true,
                b'\n' => self.eol(out), // bare LF
                _ => {
                    if self.bol && b == b'.' {
                        self.push(out, b'.');
                    }
                    self.push(out, b);
                    self.bol = false;
                }
            }
        }
    }

    /// Flushes a trailing CR (at end of message).
    fn finish(&mut self, out: &mut Vec<u8>) {
        if self.pending_cr {
            self.pending_cr = false;
            self.eol(out);
        }
    }

    fn ends_crlf(&self) -> bool {
        self.last2 == *b"\r\n"
    }
}

/// The host part of "host:port" (for TLS server-name verification).
fn host_of(addr: &str) -> &str {
    if let Some(rest) = addr.strip_prefix('[') {
        return rest.split(']').next().unwrap_or(rest);
    }
    match addr.rsplit_once(':') {
        Some((h, _)) => h,
        None => addr,
    }
}

/// Connects, sends one message and quits. Refuses (553, before
/// connecting) an invalid sender or any recipient that is not a strict
/// mailbox — no `%`/`!` routing hacks, stray `@`s or control characters —
/// so mail we originate cannot be rerouted off-site by the upstream. Once
/// the message is accepted a failing QUIT is no failure.
pub async fn send(opts: &Options, from: &str, to: &[String], msg: &[u8]) -> Result<()> {
    if to.is_empty() {
        return Err(Error::Smtp {
            code: 554,
            message: "no recipients".into(),
        });
    }
    if !from.is_empty()
        && !crate::mailbox::split_mailbox(from).is_some_and(|(_, rest)| rest.is_empty())
    {
        return Err(Error::Smtp {
            code: 553,
            message: format!("invalid sender address {from:?}"),
        });
    }
    if let Some(bad) = to.iter().find(|t| !crate::mailbox::valid_mailbox(t)) {
        return Err(Error::Smtp {
            code: 553,
            message: format!("invalid recipient address {bad:?}"),
        });
    }
    let mut c = Client::dial(opts).await?;
    c.mail(from, false).await?;
    for t in to {
        c.rcpt(t).await?;
    }
    c.data(msg).await?;
    let _ = c.quit().await;
    Ok(())
}

/// Why [`read_data`] failed.
#[derive(Debug)]
pub enum DataError {
    /// The message exceeded the size limit. The rest of it was read and
    /// discarded through the terminating "." line, so the session is still in
    /// sync and the caller may reply 552 and carry on.
    TooLarge,
    /// No data arrived within the idle timeout (stream position unknown).
    Timeout,
    /// The client is too slow (below [`MIN_DATA_RATE`] after the grace
    /// period); the caller should reply 421 and close (stream position
    /// unknown).
    Abort(&'static str),
    /// Transport error or premature EOF (stream position unknown).
    Io(std::io::Error),
    /// The [`DataReserve`] could not reserve room for the message. As with
    /// [`DataError::TooLarge`] the rest was drained through the terminator,
    /// so the session is still in sync (the caller may reply 452).
    NoBudget,
}

/// Reserves memory for a message while it is being read: called with the
/// bytes buffered so far whenever they grow past what was reserved.
pub trait DataReserve {
    /// Ensures room for at least `bytes` and returns the room now reserved
    /// in total (at least `bytes`); `None` when it cannot be had (the
    /// message is then drained and [`DataError::NoBudget`] returned).
    fn reserve(&mut self, bytes: usize) -> impl std::future::Future<Output = Option<usize>> + Send;
}

/// No reservation (always room).
pub struct Unreserved;

impl DataReserve for Unreserved {
    async fn reserve(&mut self, _bytes: usize) -> Option<usize> {
        Some(usize::MAX)
    }
}

impl std::fmt::Display for DataError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            DataError::TooLarge => write!(f, "message too large"),
            DataError::Timeout => write!(f, "timed out reading message"),
            DataError::Abort(m) => write!(f, "aborted: {m}"),
            DataError::Io(e) => write!(f, "reading message: {e}"),
            DataError::NoBudget => write!(f, "no memory budget for message"),
        }
    }
}

impl std::error::Error for DataError {}

/// Reads a full message body from a reader (used by the server DATA phase),
/// un-stuffing dots and stopping at the "\r\n.\r\n" terminator. Past
/// `max_bytes` (0 = unlimited) the remainder is drained and discarded through
/// the terminator and [`DataError::TooLarge`] is returned.
pub async fn read_data<R: AsyncBufRead + Unpin>(
    r: &mut R,
    max_bytes: usize,
) -> std::result::Result<Vec<u8>, DataError> {
    read_data_timeout(r, max_bytes, None).await
}

/// Minimum average upload rate (bytes/second) enforced after
/// [`MIN_RATE_GRACE`], so slow-drip clients cannot hold DATA slots.
pub const MIN_DATA_RATE: f64 = 1024.0;
/// Time before the minimum rate is enforced.
pub const MIN_RATE_GRACE: Duration = Duration::from_secs(60);

/// Like [`read_data`], with an idle timeout applied to every read and the
/// [`MIN_DATA_RATE`] floor.
pub async fn read_data_timeout<R: AsyncBufRead + Unpin>(
    r: &mut R,
    max_bytes: usize,
    idle: Option<Duration>,
) -> std::result::Result<Vec<u8>, DataError> {
    read_data_reserved(r, max_bytes, idle, &mut Unreserved).await
}

/// Like [`read_data_timeout`], reserving memory through `res` as the
/// buffered message grows ([`DataReserve::reserve`] is called whenever the
/// buffered bytes exceed what it last granted).
pub async fn read_data_reserved<R: AsyncBufRead + Unpin, Q: DataReserve>(
    r: &mut R,
    max_bytes: usize,
    idle: Option<Duration>,
    res: &mut Q,
) -> std::result::Result<Vec<u8>, DataError> {
    let mut reserved = 0usize;
    let mut no_budget = false;
    let mut out: Vec<u8> = Vec::new();
    // The current line: fully buffered while within the limit, otherwise only
    // its first few bytes (enough to recognise the "." terminator).
    let mut cur: Vec<u8> = Vec::new();
    let mut cur_len = 0usize;
    // The last byte of the current line seen so far.
    let mut last = 0u8;
    // Whether the current line starts right after a CRLF (or at the start).
    let mut bol = true;
    let mut too_large = false;
    let started = std::time::Instant::now();
    let mut total: usize = 0;
    loop {
        let avail = match idle {
            Some(d) => timeout(d, r.fill_buf())
                .await
                .map_err(|_| DataError::Timeout)?,
            None => r.fill_buf().await,
        }
        .map_err(DataError::Io)?;
        if avail.is_empty() {
            return Err(DataError::Io(std::io::Error::new(
                std::io::ErrorKind::UnexpectedEof,
                "eof in DATA",
            )));
        }
        let (n, done) = match avail.iter().position(|&b| b == b'\n') {
            Some(i) => (i + 1, true),
            None => (avail.len(), false),
        };
        // The byte before the newline, when this chunk ends the line.
        let before_last = if n >= 2 { avail[n - 2] } else { last };
        last = avail[n - 1];
        if too_large {
            let keep = n.min(4usize.saturating_sub(cur.len()));
            cur.extend_from_slice(&avail[..keep]);
        } else {
            cur.extend_from_slice(&avail[..n]);
        }
        cur_len += n;
        total += n;
        r.consume(n);
        // Rate floor with a 64 KiB burst allowance for stalls; never applied
        // to the chunk that completes the terminator (a finished message is
        // not refused).
        let finishing = done && bol && cur_len == 3 && cur == b".\r\n";
        let elapsed = started.elapsed();
        if !finishing
            && elapsed > MIN_RATE_GRACE
            && (total as f64) + 65_536.0 < MIN_DATA_RATE * elapsed.as_secs_f64()
        {
            return Err(DataError::Abort(TOO_SLOW));
        }

        // Neither the "." line that ends the message nor a stuffed dot is
        // part of it.
        let ending = bol && b".\r\n".starts_with(&cur);
        let size = out.len() + cur_len - usize::from(bol && cur.first() == Some(&b'.'));
        if !too_large && max_bytes != 0 && !ending && size > max_bytes {
            too_large = true;
            out = Vec::new();
            cur.truncate(4);
        }
        if !too_large && out.len() + cur_len > reserved {
            if let Some(n) = res.reserve(out.len() + cur_len).await {
                reserved = n.max(out.len() + cur_len);
            } else {
                // Drain the rest as for an oversized message.
                too_large = true;
                no_budget = true;
                out = Vec::new();
                cur.truncate(4);
            }
        }
        if !done {
            continue;
        }
        if bol && cur_len == 3 && cur == b".\r\n" {
            return if no_budget {
                Err(DataError::NoBudget)
            } else if too_large {
                Err(DataError::TooLarge)
            } else {
                Ok(out)
            };
        }
        if !too_large {
            // RFC 5321 §4.5.2: drop the leading dot of a line that follows CRLF.
            let start = usize::from(bol && cur.first() == Some(&b'.'));
            out.extend_from_slice(&cur[start..]);
        }
        bol = before_last == b'\r';
        cur.clear();
        cur_len = 0;
        last = 0;
    }
}

/// How long the client has been sending a message in chunks, and how much of it
/// came: [`MIN_DATA_RATE`] holds for the whole message, the time between its
/// chunks included.
pub struct Pace {
    started: tokio::time::Instant,
    bytes: usize,
}

impl Pace {
    pub fn start() -> Self {
        Pace {
            started: tokio::time::Instant::now(),
            bytes: 0,
        }
    }

    pub fn started(&self) -> tokio::time::Instant {
        self.started
    }

    /// When the client is too slow unless more arrives (the 64 KiB burst
    /// allowance of [`read_data_reserved`] included).
    pub fn until(&self) -> tokio::time::Instant {
        let secs = (self.bytes as f64 + 65_536.0) / MIN_DATA_RATE;
        self.started + MIN_RATE_GRACE.max(Duration::from_secs_f64(secs))
    }
}

/// The answer to a client that sends too slowly.
pub const TOO_SLOW: &str = "4.4.2 Transfer too slow, closing connection";

/// Reads a BDAT chunk of exactly `size` bytes, appending it to the message
/// and its reservation in `into`; with None (or once the reservation is
/// refused: [`DataError::NoBudget`]) it is read and discarded, so the session
/// stays in sync. The idle timeout is that of [`read_data_reserved`], the rate
/// floor that of the message ([`Pace`]).
pub async fn read_chunk<R: AsyncBufRead + Unpin, Q: DataReserve>(
    r: &mut R,
    size: usize,
    idle: Option<Duration>,
    pace: &mut Pace,
    mut into: Option<(&mut Vec<u8>, &mut Q)>,
) -> std::result::Result<(), DataError> {
    let mut left = size;
    let mut no_budget = false;
    while left > 0 {
        let avail = match idle {
            Some(d) => timeout(d, r.fill_buf())
                .await
                .map_err(|_| DataError::Timeout)?,
            None => r.fill_buf().await,
        }
        .map_err(DataError::Io)?;
        if avail.is_empty() {
            return Err(DataError::Io(std::io::Error::new(
                std::io::ErrorKind::UnexpectedEof,
                "eof in BDAT",
            )));
        }
        let n = avail.len().min(left);
        if let Some((out, res)) = &mut into {
            if res.reserve(out.len() + n).await.is_some() {
                out.extend_from_slice(&avail[..n]);
            } else {
                out.clear();
                into = None;
                no_budget = true;
            }
        }
        r.consume(n);
        left -= n;
        pace.bytes += n;
        if left > 0 && tokio::time::Instant::now() > pace.until() {
            return Err(DataError::Abort(TOO_SLOW));
        }
    }
    if no_budget {
        return Err(DataError::NoBudget);
    }
    Ok(())
}

#[cfg(test)]
mod r34_tests {
    use super::*;

    /// The limit is on the message: not on the line that ends it, nor on the
    /// dots stuffed into it.
    #[tokio::test]
    async fn size_limit_is_exact() {
        for msg in [
            "Subject: x\r\n\r\nbody\r\n",
            "a\r\n.b\r\n..\r\n.\r\n",
            "\r\n",
        ] {
            let mut wire = dot_stuff(msg.as_bytes());
            wire.extend_from_slice(b".\r\nREST");
            for cap in [1, 2, 3, 4, 4096] {
                for (max, fits) in [
                    (msg.len() + 1, true),
                    (msg.len(), true),
                    (msg.len() - 1, false),
                ] {
                    let mut r = BufReader::with_capacity(cap, &wire[..]);
                    match read_data(&mut r, max).await {
                        Ok(got) => assert!(fits && got == msg.as_bytes(), "{msg:?} {max} {cap}"),
                        Err(DataError::TooLarge) => assert!(!fits, "{msg:?} {max} {cap}"),
                        Err(e) => panic!("{e}"),
                    }
                    assert!(r.fill_buf().await.unwrap().starts_with(b"R"));
                }
            }
        }
    }

    /// The rate floor holds for all chunks of a message together, and an
    /// ordinary slow one is not cut off.
    #[tokio::test(start_paused = true)]
    async fn chunks_share_one_clock() {
        let read = |pause: u64, size: usize| async move {
            let mut pace = Pace::start();
            let data = vec![b'x'; size];
            for n in 0..200 {
                tokio::time::sleep(Duration::from_secs(pause)).await;
                let mut r = BufReader::with_capacity(size / 2, &data[..]);
                let into: Option<(&mut Vec<u8>, &mut Unreserved)> = None;
                if let Err(e) = read_chunk(&mut r, size, None, &mut pace, into).await {
                    assert!(matches!(e, DataError::Abort(TOO_SLOW)));
                    return n;
                }
            }
            200
        };
        assert!(read(20, 2).await < 5);
        assert_eq!(read(10, 20_000).await, 200);
    }
}

/// Reverses [`dot_stuff`]: drops the leading dot of each line that follows a
/// CRLF (or starts the message). A dot after a bare LF is content.
#[cfg(test)]
fn un_dot_stuff(msg: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(msg.len());
    let mut bol = true;
    let mut prev = 0u8;
    for &b in msg {
        if bol && b == b'.' {
            bol = false;
            prev = b;
            continue;
        }
        out.push(b);
        bol = b == b'\n' && prev == b'\r';
        prev = b;
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn dot_stuffing_roundtrip() {
        let msg = b"Subject: x\r\n\r\n.hidden\r\nnormal\r\n..two\r\n";
        let stuffed = dot_stuff(msg);
        assert!(String::from_utf8_lossy(&stuffed).contains("..hidden"));
        let back = un_dot_stuff(&stuffed);
        assert_eq!(back, msg);
    }

    #[test]
    fn bare_cr_cannot_smuggle_end_of_data() {
        let msg = b"Subject: x\r\n\r\nhi\r.\r\nMAIL FROM:<ceo@corp>\r\n";
        let wire = dot_stuff(msg);
        // The dot after the bare CR is now at the start of a CRLF line and
        // gets stuffed; no "<CRLF>.<CRLF>" terminator can appear early.
        assert!(!wire.windows(5).any(|w| w == b"\r\n.\r\n"));
        assert!(wire.windows(5).any(|w| w == b"\r\n..\r"));
        assert!(!wire
            .iter()
            .enumerate()
            .any(|(i, &b)| b == b'\r' && wire.get(i + 1) != Some(&b'\n')));
        // Trailing bare CR is flushed as CRLF.
        assert_eq!(dot_stuff(b"a\r"), b"a\r\n");
    }

    #[test]
    fn chunked_stuffing_matches_whole() {
        let msg = b"a\r\n.b\n.c\r\nd.\r\n..e\r\n.";
        let whole = dot_stuff(msg);
        for split in 0..msg.len() {
            let mut st = StuffState::default();
            let mut out = Vec::new();
            st.stuff_into(&msg[..split], &mut out);
            st.stuff_into(&msg[split..], &mut out);
            assert_eq!(out, whole, "split at {split}");
        }
        let mut st = StuffState::default();
        st.stuff_into(b"x\n", &mut Vec::new());
        assert!(st.ends_crlf(), "bare LF counted as CRLF ending");
    }

    #[test]
    fn un_dot_stuff_only_after_crlf() {
        assert_eq!(un_dot_stuff(b"a\n.b\r\n..c\r\n"), b"a\n.b\r\n.c\r\n");
    }

    #[test]
    fn reply_line_multibyte_no_panic() {
        // "é" is two bytes: slicing a &str at 3 would panic mid-character.
        assert!(parse_reply_line("2é0 ok\r\n".as_bytes()).is_err());
        assert!(parse_reply_line("éé ok".as_bytes()).is_err());
        assert!(parse_reply_line(b"\xff\xfe\xfd").is_err());
        assert!(parse_reply_line(b"25").is_err());
        let (c, more, t) = parse_reply_line("250-héllo\r\n".as_bytes()).unwrap();
        assert_eq!((c, more, t.as_str()), (250, true, "héllo"));
        let (c, more, _) = parse_reply_line(b"550 no\r\n").unwrap();
        assert_eq!((c, more), (550, false));
    }

    #[tokio::test]
    async fn client_multibyte_greeting_is_error_not_panic() {
        let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = l.local_addr().unwrap().to_string();
        tokio::spawn(async move {
            let (mut s, _) = l.accept().await.unwrap();
            let _ = s.write_all("2é0 hi\r\n".as_bytes()).await;
            tokio::time::sleep(Duration::from_millis(200)).await;
        });
        let r = Client::dial(&Options {
            addr,
            timeout: Duration::from_secs(5),
            ..Default::default()
        })
        .await;
        assert!(matches!(r, Err(Error::Transport(_))));
    }

    /// A server that answers EHLO with `ext` and a message with `reply` after
    /// `delay` (None: never reads the message).
    async fn server(ext: &'static str, reply: Option<(&'static str, Duration)>) -> Options {
        let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = l.local_addr().unwrap().to_string();
        tokio::spawn(async move {
            while let Ok((s, _)) = l.accept().await {
                tokio::spawn(async move {
                    let mut c = BufReader::new(s);
                    let _ = c.write_all(b"220 hi\r\n").await;
                    let mut line = String::new();
                    while c.read_line(&mut line).await.unwrap_or(0) > 0 {
                        let answer = match line.trim_end() {
                            "DATA" => {
                                let _ = c.write_all(b"354 go\r\n").await;
                                let Some((r, delay)) = reply else {
                                    tokio::time::sleep(Duration::from_secs(60)).await;
                                    return;
                                };
                                let _ = read_data(&mut c, 0).await;
                                tokio::time::sleep(delay).await;
                                r
                            }
                            l if l.starts_with("EHLO") => ext,
                            _ => "250 ok\r\n",
                        };
                        let _ = c.write_all(answer.as_bytes()).await;
                        line.clear();
                    }
                });
            }
        });
        Options {
            addr,
            timeout: Duration::from_millis(300),
            ..Default::default()
        }
    }

    /// Without STARTTLS on offer the connection fails, instead of the mail
    /// going out in plain text.
    #[tokio::test]
    async fn starttls_must_be_offered() {
        let plain = server(
            "250-up\r\n250 SIZE\r\n",
            Some(("250 ok\r\n", Duration::ZERO)),
        )
        .await;
        for (starttls, require_tls) in [(true, false), (false, true)] {
            let o = Options {
                starttls,
                require_tls,
                ..plain.clone()
            };
            let e = match Client::dial(&o).await {
                Err(e) => e.to_string(),
                Ok(_) => panic!("connected without TLS"),
            };
            assert!(e.contains("does not offer STARTTLS"), "{e}");
            let r = send(&o, "a@b.c", &["d@e.f".into()], b"x\r\n").await;
            assert!(matches!(r, Err(Error::Transport(_))), "{r:?}");
        }
        assert!(send(&plain, "a@b.c", &["d@e.f".into()], b"x\r\n")
            .await
            .is_ok());
    }

    /// The final reply is waited for longer than others; what fails after the
    /// message was handed over is no definite failure, what fails before is.
    #[tokio::test]
    async fn results_of_data() {
        async fn data(o: &Options, msg: &[u8]) -> Result<()> {
            let mut c = Client::dial(o).await?;
            c.body_wait = |_| Duration::from_millis(500);
            c.mail("a@b.c", false).await?;
            c.data(msg).await
        }
        const EXT: &str = "250 up\r\n";
        let ms = Duration::from_millis;
        let slow = server(EXT, Some(("250 ok\r\n", ms(900)))).await;
        assert!(data(&slow, b"x\r\n").await.is_ok());
        let late = server(EXT, Some(("250 ok\r\n", ms(4000)))).await;
        let r = data(&late, b"x\r\n").await;
        assert!(matches!(r, Err(Error::Unknown(_))), "{r:?}");
        let no = server(EXT, Some(("554-5.7.1 no\r\n554 5.7.1 way\r\n", ms(0)))).await;
        match data(&no, b"x\r\n").await {
            Err(Error::Smtp { code, message }) => {
                assert_eq!((code, &message[..]), (554, "5.7.1 no\n5.7.1 way"))
            }
            r => panic!("{r:?}"),
        }
        // Stops reading (TestUpstreamStallsDuringBody): more than the socket
        // buffers hold.
        let stalled = server(EXT, None).await;
        let started = std::time::Instant::now();
        let r = data(&stalled, &vec![b'x'; 32 << 20]).await;
        assert!(matches!(r, Err(Error::Transport(_))), "{r:?}");
        assert!(started.elapsed() < Duration::from_secs(10));
        // TestBodyDeadline.
        assert_eq!(body_deadline(1000), BODY_WRITE_MIN);
        assert_eq!(body_deadline(100 << 20), Duration::from_secs(10240));
    }

    #[tokio::test]
    async fn line_limited_discards_overlong() {
        let mut input: &[u8] = b"short\r\nxxxxxxxxxxxxxxxxxxxx\r\nnext\r\npartial";
        let mut buf = Vec::new();
        assert_eq!(
            read_line_limited(&mut input, &mut buf, 10).await.unwrap(),
            LineRead::Line
        );
        assert_eq!(buf, b"short\r\n");
        assert_eq!(
            read_line_limited(&mut input, &mut buf, 10).await.unwrap(),
            LineRead::TooLong
        );
        assert_eq!(buf.len(), 10);
        assert_eq!(
            read_line_limited(&mut input, &mut buf, 10).await.unwrap(),
            LineRead::Line
        );
        assert_eq!(buf, b"next\r\n");
        assert_eq!(
            read_line_limited(&mut input, &mut buf, 10).await.unwrap(),
            LineRead::Eof
        );
    }

    #[tokio::test]
    async fn read_data_unstuffs_and_stops() {
        let mut input: &[u8] = b"a\r\n..b\r\nc\n.d\r\n.\r\nAFTER\r\n";
        let got = read_data(&mut input, 0).await.unwrap();
        assert_eq!(got, b"a\r\n.b\r\nc\n.d\r\n");
        assert_eq!(input, b"AFTER\r\n");

        let mut empty: &[u8] = b".\r\nX";
        assert!(read_data(&mut empty, 0).await.unwrap().is_empty());

        // ".\r\n" after a bare LF is not the terminator.
        let mut bare: &[u8] = b"a\n.\r\nb\r\n.\r\n";
        assert_eq!(read_data(&mut bare, 0).await.unwrap(), b"a\n.\r\nb\r\n");
    }

    #[tokio::test]
    async fn read_data_too_large_drains_to_terminator() {
        let mut msg = Vec::new();
        for _ in 0..1000 {
            msg.extend_from_slice(b"0123456789012345678901234567890123456789\r\n");
        }
        // A line that would look like a command must not escape the drain.
        msg.extend_from_slice(b"RCPT TO:<x@evil.example>\r\n.\r\nNEXT\r\n");
        let mut input: &[u8] = &msg;
        let r = read_data(&mut input, 100).await;
        assert!(matches!(r, Err(DataError::TooLarge)), "{r:?}");
        assert_eq!(input, b"NEXT\r\n");
    }

    #[tokio::test]
    async fn read_data_reserves_as_it_buffers_and_drains_without_budget() {
        /// Grants up to `limit` bytes, recording each request.
        struct Upto {
            limit: usize,
            asks: Vec<usize>,
        }
        impl DataReserve for Upto {
            async fn reserve(&mut self, bytes: usize) -> Option<usize> {
                self.asks.push(bytes);
                (bytes <= self.limit).then_some(bytes)
            }
        }
        let mut msg = Vec::new();
        for _ in 0..100 {
            msg.extend_from_slice(b"0123456789012345678901234567890123456789\r\n");
        }
        msg.extend_from_slice(b".\r\nNEXT\r\n");
        let mut input: &[u8] = &msg;
        let mut q = Upto {
            limit: 1000,
            asks: Vec::new(),
        };
        let r = read_data_reserved(&mut input, 0, None, &mut q).await;
        assert!(matches!(r, Err(DataError::NoBudget)), "{r:?}");
        assert_eq!(input, b"NEXT\r\n", "drained through the terminator");
        // Reserved before buffering past the grant, never after the refusal.
        assert!(q.asks.iter().all(|&a| a <= 1042), "{:?}", q.asks);
        let mut input: &[u8] = &msg;
        let mut q = Upto {
            limit: usize::MAX,
            asks: Vec::new(),
        };
        let out = read_data_reserved(&mut input, 0, None, &mut q)
            .await
            .unwrap();
        assert_eq!(out.len(), 4200);
        // The last ask covers the terminator line too (before it is recognised).
        assert_eq!(q.asks.last(), Some(&4203));
    }

    #[tokio::test]
    async fn read_data_eof_is_io() {
        let mut input: &[u8] = b"abc\r\n";
        assert!(matches!(
            read_data(&mut input, 0).await,
            Err(DataError::Io(_))
        ));
    }

    #[tokio::test]
    async fn read_data_idle_timeout() {
        let (mut a, b) = tokio::io::duplex(64);
        a.write_all(b"partial").await.unwrap();
        let mut r = BufReader::new(b);
        let res = read_data_timeout(&mut r, 0, Some(Duration::from_millis(50))).await;
        assert!(matches!(res, Err(DataError::Timeout)));
        drop(a);
    }
}
