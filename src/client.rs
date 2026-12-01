//! Client operations for koh: exec, and `koh connect`, which runs a program on a pty of the
//! server's: it writes what that draws to its terminal and sends what is typed there.

use std::collections::VecDeque;
use std::fs::File;
use std::io::{IsTerminal as _, Read as _, Write};
use std::net::SocketAddr;
use std::os::fd::AsFd as _;
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use iroh::endpoint::{Connection, QuicTransportConfig, RecvStream, SendStream};
use iroh::{Endpoint, EndpointAddr, RelayUrl, SecretKey};
use tokio::signal::unix::{SignalKind, signal};
use tokio::sync::mpsc;
use tokio::time::Instant as Timer;

use crate::keys::{Role, load_or_create_key, resolve_server};
use crate::net::{
    close_error, connect_server, dial, map_conn_err, open_authed_stream, transport_config,
    view_transport_config,
};
use crate::proto::{
    Connect, ExecServerMsg, MAX_CHUNK, MAX_CTRL, Reply, Request, VIEW_FRAME, ViewInput, ViewOutput,
    ViewSize, encode, recv_msg, recv_msg_opt, send_frame, send_msg,
};
use crate::{Exit, KohError, Result};

#[derive(Clone, Debug, Default)]
pub struct DialOptions {
    pub key_file: Option<PathBuf>,
    pub direct: Option<SocketAddr>,
    pub relay: Option<RelayUrl>,
}

/// What turns off what a program, or koh's drawing of a session, may have left on: no link open,
/// no paste, focus or mouse reports, no application keys, the cursor's shape the terminal's default
/// (koh cannot ask what it was before), the default pen, a shown cursor. (The keyboard's flags are
/// popped by what is still pushed, not here; and autowrap, which koh's drawing never turns off, is
/// turned on only when a program with no session may have.) What koh never sets, a redraw included,
/// is not reset: the title, the colours, the cursor's colour are left as the program left them, as
/// ssh leaves them.
const MODES: &str = "\x1b]8;;\x1b\\\x1b[?2004l\x1b[?1004l\x1b[?9l\x1b[?1000l\x1b[?1002l\x1b[?1003l\x1b[?1006l\x1b[?1l\x1b>\x1b[0 q\x1b[m\x1b[?25h";

/// What ends what was cut (a sequence, a string), and what a frame begins (synchronized output).
const CUT: &str = "\x18\x1b\\\x1b[?2026l";

/// What `koh connect` runs on the server: the program (none is the server's shell), and where;
/// in the session of that name, if one is named.
#[derive(Clone, Debug, Default)]
pub struct ConnectOptions {
    pub argv: Vec<String>,
    pub cwd: Option<String>,
    pub session: Option<String>,
}

pub struct Client {
    secret: SecretKey,
    endpoint: Endpoint,
    /// Where the server is, for a connection made anew on the same endpoint.
    addr: EndpointAddr,
    conn: Connection,
}

/// Retries `op` on `Interrupted`/`WouldBlock`, waiting on `event` when the fd is non-blocking.
fn io_wait<W: std::os::fd::AsFd, T>(
    w: &mut W,
    event: i16,
    mut op: impl FnMut(&mut W) -> std::io::Result<T>,
) -> std::io::Result<T> {
    loop {
        match op(w) {
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => {}
            Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                fuxix::wait([(Some(w.as_fd()), event)], -1)?;
            }
            other => return other,
        }
    }
}

/// Writes all of `bytes` to `w` and flushes, waiting on `POLLOUT` if non-blocking.
fn write_wait(
    mut w: impl std::io::Write + std::os::fd::AsFd,
    mut bytes: &[u8],
) -> std::io::Result<()> {
    while !bytes.is_empty() {
        match io_wait(&mut w, fuxix::POLLOUT, |w| w.write(bytes))? {
            0 => return Err(std::io::ErrorKind::WriteZero.into()),
            n => bytes = bytes.get(n..).unwrap_or_default(),
        }
    }
    io_wait(&mut w, fuxix::POLLOUT, std::io::Write::flush)
}

impl Client {
    pub async fn connect(target: &str, opts: &DialOptions) -> Result<Self> {
        Self::connect_with(target, opts, transport_config(false)).await
    }

    pub async fn connect_view(target: &str, opts: &DialOptions) -> Result<Self> {
        Self::connect_with(target, opts, view_transport_config()).await
    }

    async fn connect_with(
        target: &str,
        opts: &DialOptions,
        config: QuicTransportConfig,
    ) -> Result<Self> {
        let secret = load_or_create_key(Role::Client, opts.key_file.as_deref())?;
        let (server_id, route) = resolve_server(
            target,
            opts.key_file.as_deref(),
            opts.direct,
            opts.relay.clone(),
        )?;
        Self::connect_route(secret, server_id, route, config).await
    }

    pub async fn connect_direct(
        secret: SecretKey,
        server_id: iroh::EndpointId,
        route: Option<crate::keys::Route>,
        interactive: bool,
    ) -> Result<Self> {
        Self::connect_route(secret, server_id, route, transport_config(interactive)).await
    }

    async fn connect_route(
        secret: SecretKey,
        server_id: iroh::EndpointId,
        route: Option<crate::keys::Route>,
        config: QuicTransportConfig,
    ) -> Result<Self> {
        let (endpoint, addr, conn) = connect_server(server_id, route, config).await?;
        Ok(Self {
            secret,
            endpoint,
            addr,
            conn,
        })
    }

    /// A client on an endpoint that is there, with the server dialled at `addr`: a test's, on
    /// a link of its own. No command of koh's makes one so.
    pub async fn connect_on(
        secret: SecretKey,
        endpoint: Endpoint,
        addr: EndpointAddr,
    ) -> Result<Self> {
        let conn = dial(&endpoint, addr.clone()).await?;
        Ok(Self {
            secret,
            endpoint,
            addr,
            conn,
        })
    }

    /// A new connection on the endpoint there is, after the one before was lost.
    pub async fn redial(&mut self) -> Result<()> {
        self.conn.close(0u32.into(), b"redial");
        self.conn = dial(&self.endpoint, self.addr.clone()).await?;
        Ok(())
    }

    /// Returns a handle to the active QUIC connection.
    pub fn connection(&self) -> Connection {
        self.conn.clone()
    }

    pub async fn request(&self, req: &Request) -> Result<(SendStream, RecvStream)> {
        let bytes = encode(req, MAX_CTRL).map_err(|e| KohError::usage(e.message))?;
        let (send, mut recv) = open_authed_stream(&self.conn, &self.secret).await?;
        // (A request let go of before its answer is reset: an exec's command takes no end of input.)
        let mut sending = Unfinished(Some(send));
        let send = sending
            .0
            .as_mut()
            .ok_or_else(|| KohError::failed("no stream"))?;
        send_frame(send, &bytes)
            .await
            .map_err(|e| close_error(&self.conn).unwrap_or(e))?;
        let reply: Reply = recv_msg(&mut recv, MAX_CTRL)
            .await
            .map_err(|e| map_conn_err(&self.conn, e.message))?;
        reply.into_result()?;
        let send = sending
            .0
            .take()
            .ok_or_else(|| KohError::failed("no stream"))?;
        Ok((send, recv))
    }

    pub async fn close(self) {
        self.conn.close(0u32.into(), b"");
        self.endpoint.close().await;
    }

    /// Raw non-PTY exec: stdin is sent as raw bytes and finished at its end; stdout and stderr
    /// are written as they come, and the command's status is the answer. Once connected, a lost
    /// link or a stream with no status is 255; EPIPE on stdout or stderr is 141, another write
    /// error is 1; INT, TERM, HUP or USR1 here is 128 + N (the caller closes the link, hanging
    /// the remote command up; rsync signals its `-e` transport with USR1).
    pub async fn exec(&self, argv: Vec<String>, cwd: Option<String>) -> Result<i32> {
        let lost = |why: String| KohError::internal(format!("the link was lost: {why}"));
        let sig = |k| signal(k).map_err(|e| lost(e.to_string()));
        let (mut s_int, mut s_term, mut s_hup, mut s_usr1) = (
            sig(SignalKind::interrupt())?,
            sig(SignalKind::terminate())?,
            sig(SignalKind::hangup())?,
            sig(SignalKind::user_defined1())?,
        );
        let signalled = async move {
            tokio::select! {
                _ = s_int.recv() => 128 + SignalKind::interrupt().as_raw_value(),
                _ = s_term.recv() => 128 + SignalKind::terminate().as_raw_value(),
                _ = s_hup.recv() => 128 + SignalKind::hangup().as_raw_value(),
                _ = s_usr1.recv() => 128 + SignalKind::user_defined1().as_raw_value(),
            }
        };
        let run = async {
            let (send, mut recv) =
                self.request(&Request::Exec { argv, cwd })
                    .await
                    .map_err(|e| match e.code {
                        Exit::UNREACHABLE => lost(e.message),
                        _ => e,
                    })?;
            // (A stream let go of unfinished ends as a reset, not as the end of the input: a
            // command whose client was stopped mid-way, even before this task first ran, does
            // not take a part for the whole.)
            let mut input = Unfinished(Some(send));
            let mut stdin_task = tokio::task::JoinSet::new();
            stdin_task.spawn(async move {
                let Some(send) = input.0.as_mut() else { return };
                if !std::io::stdin().is_terminal() {
                    let mut buf = vec![0u8; 32 << 10];
                    loop {
                        let read = tokio::task::spawn_blocking(move || {
                            let n = io_wait(&mut std::io::stdin().lock(), fuxix::POLLIN, |s| {
                                s.read(&mut buf)
                            });
                            (n, buf)
                        })
                        .await;
                        match read {
                            Ok((Ok(0), _)) => break,
                            Ok((Ok(n), b)) => {
                                buf = b;
                                let slice = buf.get(..n).unwrap_or_default();
                                if send.write_all(slice).await.is_err() {
                                    return;
                                }
                            }
                            _ => return,
                        }
                    }
                }
                let _ = send.finish();
                drop(input.0.take());
            });
            loop {
                let (is_out, b) = match recv_msg_opt::<ExecServerMsg>(&mut recv, MAX_CHUNK).await {
                    Err(e) => break Err(lost(e.message)),
                    Ok(None) => break Err(lost("no exit status came".into())),
                    Ok(Some(ExecServerMsg::Exit(code))) => break Ok(code),
                    Ok(Some(ExecServerMsg::Stdout(b))) => (true, b),
                    Ok(Some(ExecServerMsg::Stderr(b))) => (false, b),
                };
                let written = tokio::task::spawn_blocking(move || {
                    if is_out {
                        write_wait(std::io::stdout().lock(), &b)
                    } else {
                        write_wait(std::io::stderr().lock(), &b)
                    }
                })
                .await
                .map_err(|e| lost(e.to_string()))?;
                if let Err(e) = written {
                    break if e.kind() == std::io::ErrorKind::BrokenPipe {
                        Ok(141)
                    } else {
                        Err(KohError::failed(format!("write: {e}")))
                    };
                }
            }
        };
        tokio::select! {
            code = signalled => Ok(code),
            done = run => done,
        }
    }

    /// One run: the request and the server's answer to it. What goes wrong is said with
    /// whether it is the last word (the server's refusal, or its refusal of this key) or a
    /// link that is not there, to be tried again.
    async fn attach(&self, asks: &Connect) -> Attaching {
        let asked = async {
            let (mut send, mut recv) = open_authed_stream(&self.conn, &self.secret).await?;
            send_msg(&mut send, &Request::Connect(asks.clone()), MAX_CTRL).await?;
            let reply: Reply = recv_msg(&mut recv, MAX_CTRL).await?;
            Ok((send, recv, reply))
        };
        let (send, recv, reply) = asked.await.map_err(|e: KohError| {
            let closed = close_error(&self.conn);
            let last = closed.as_ref().is_some_and(|e| e.code == Exit::REFUSED);
            (last, closed.unwrap_or(e))
        })?;
        reply.into_result().map_err(|e| (true, e))?;
        Ok((send, recv))
    }

    /// A run after a link went: a new stream on the connection if it lives (iroh may have
    /// moved it), and on a new connection of the same endpoint if it does not, or brings no
    /// answer in five seconds. On the new connection it has five seconds to be answered too.
    async fn attach_again(&mut self, asks: &Connect) -> Attaching {
        let answer = Duration::from_secs(5);
        if self.conn.close_reason().is_none() {
            match tokio::time::timeout(answer, self.attach(asks)).await {
                Ok(Err((false, _))) | Err(_) => {}
                Ok(answered) => return answered,
            }
        }
        // (A dial is given five seconds: one begun while there was no path sends again ever
        // more seldom, and would be found waiting long after the path is back.)
        let dialled = tokio::time::timeout(Duration::from_secs(5), self.redial()).await;
        let timed_out = |_| (false, KohError::unreachable("timed out dialing server"));
        dialled.map_err(timed_out)?.map_err(|e| (false, e))?;
        let answered = tokio::time::timeout(answer, self.attach(asks)).await;
        let unanswered = |_| (false, KohError::unreachable("the server did not answer"));
        answered.map_err(unanswered)?
    }

    /// `koh connect`: a program of the server's in this terminal. What it draws is written here
    /// as it comes, and what is typed here is sent to it. Ends with the program, with its
    /// status; or with 0 when its user leaves it (`Ctrl-] .`) or the terminal is closed.
    pub async fn connect_interactive(self, opts: ConnectOptions) -> Result<i32> {
        let (input, output) = (std::io::stdin(), std::io::stdout());
        if !input.is_terminal() || !output.is_terminal() {
            self.close().await;
            return Err(KohError::usage(
                "`koh connect` requires a terminal (for scripts/agents use `exec`)",
            ));
        }
        let end = |end: std::os::fd::BorrowedFd| end.try_clone_to_owned().map(File::from);
        let ends = end(input.as_fd()).and_then(|input| Ok((input, end(output.as_fd())?)));
        let (input, output) = ends.map_err(terminal_error)?;
        self.connect_terminal(opts, input, output).await
    }

    /// `koh connect` on any terminal: `input` is read and `output` written, as they are (a
    /// test gives a pty's end, or a pipe's). Whatever ends it, the terminal is put back first.
    pub async fn connect_terminal(
        mut self,
        opts: ConnectOptions,
        input: File,
        output: File,
    ) -> Result<i32> {
        let told = |kind| signal(kind).map_err(terminal_error);
        let (mut interrupt, mut hangup, mut terminate) = (
            told(SignalKind::interrupt())?,
            told(SignalKind::hangup())?,
            told(SignalKind::terminate())?,
        );
        let mut told = async || {
            tokio::select! {
                _ = interrupt.recv() => 130,
                _ = hangup.recv() => 0,
                _ = terminate.recv() => 0,
            }
        };
        let mut console = Console::open(input, output, opts.session.is_some())?;
        // Told to end (its terminal closed, as a rule), koh leaves as if its user had.
        let (mut ended, now) = tokio::select! {
            ended = self.session(opts, &mut console) => (ended, false),
            code = told() => (Ok(code), true),
        };
        console
            .close(async {
                if !now {
                    ended = Ok(told().await);
                }
            })
            .await;
        // (A server that is not there to hear of the end is not waited for.)
        let _ = tokio::time::timeout(Duration::from_millis(500), self.close()).await;
        ended
    }

    /// The program from its first run to its end: shown while the link holds, and run anew
    /// when it does not (in a session, attached to again and redrawn). While there is no link
    /// the terminal is its own again and says so; what is typed then is held for the session,
    /// and dropped when the program is run anew; but the key that leaves, which leaves at once.
    async fn session(&mut self, opts: ConnectOptions, console: &mut Console) -> Result<i32> {
        let mut keys = Keys::default();
        let term = std::env::var("TERM").unwrap_or_default();
        let named = term.len() <= 64 && term.bytes().all(|b| b.is_ascii_graphic());
        let mut asks = Connect {
            size: console.size(),
            term: if named { term } else { String::new() },
            argv: opts.argv,
            cwd: opts.cwd,
            session: opts.session,
            create: true,
        };
        // (What the writer is to be handed before the next attempt: that the link is lost, and
        // that there is none.)
        let (mut attempt, mut told) = (0, Vec::new());
        loop {
            asks.size = console.size();
            let attaching = async {
                match attempt {
                    0 => self.attach(&asks).await,
                    _ => {
                        tokio::time::sleep(reconnect_delay(attempt)).await;
                        self.attach_again(&asks).await
                    }
                }
            };
            let first = asks.create;
            let answer = match console
                .attaching(&mut told, &mut keys, first, attaching)
                .await
            {
                Ok(answer) => answer,
                Err(code) => return Ok(code),
            };
            let (mut send, mut recv) = match answer {
                // (A session is started once: one that ended while there was no link is gone.
                // A program of none is run anew, and what was typed for the last is not its.)
                Ok(streams) => {
                    // (Reads that wait are taken first: koh's key in them still leaves.)
                    if !asks.create && asks.session.is_none() {
                        while let Ok(typed) = console.typed.try_recv() {
                            if let Some(code) = keys.take(&typed, false, false) {
                                return Ok(code);
                            }
                        }
                        keys = Keys::default();
                    }
                    asks.create = false;
                    streams
                }
                Err((false, _)) => {
                    attempt += 1;
                    told.push(Put::NoLink(asks.size.cols.into()));
                    continue;
                }
                // (A session attached to before, and gone: it ended while this terminal was away,
                // or did not take its last screen in the 10 s it is given, which no one can tell
                // here from a lost link.)
                Err((_, e)) if e.code == Exit::NOT_FOUND && attempt > 0 => {
                    let lost = "it ended meanwhile; its last screen and code did not reach here";
                    return Err(KohError::new(e.code, format!("{}: {lost}", e.message)));
                }
                Err((_, e)) => return Err(e),
            };
            let shown = console.show(&mut send, &mut recv, &mut keys, asks.size);
            if let Some(code) = shown.await? {
                return Ok(code);
            }
            // The link is lost. Its streams are let go, the terminal is put back at once
            // (nothing of the program's stays on while away), and it says so.
            let _ = send.reset(0u32.into());
            let _ = recv.stop(0u32.into());
            told = vec![Put::Reset, Put::NoLink(console.size().cols.into())];
            attempt = 1;
        }
    }
}

/// What a run gives: its stream; or what went wrong, and whether that is the last word.
type Attaching = std::result::Result<(SendStream, RecvStream), (bool, KohError)>;

/// How long the terminal is waited for to take a program's last screen, once it has ended.
const LAST: Duration = Duration::from_secs(10);

/// Waits, `LAST` at most, until the writer has written all it was handed: why it did not, if
/// it did not (the writer gone, as a write failed, or the time up). With no writer there is
/// nothing to write.
async fn written(out: Option<&mpsc::Sender<Put>>) -> std::result::Result<(), &'static str> {
    let Some(out) = out else {
        return Ok(());
    };
    let (done, written) = tokio::sync::oneshot::channel();
    let drained = async {
        out.send(Put::Written(done)).await.ok()?;
        written.await.ok()
    };
    match tokio::time::timeout(LAST, drained).await {
        Ok(Some(())) => Ok(()),
        Ok(None) => Err("the terminal could not be written"),
        Err(_) => Err("the terminal did not take it in time"),
    }
}

/// The most typed bytes that wait for a link. More that is typed while there is none is lost.
const MAX_HELD: usize = 64 << 10;

/// What the terminal says while there is no link: on a line of its own (a new one the first time,
/// written over when it is said again, and wiped when koh ends); in a session, on the bottom row
/// of the session's screen, which stays shown meanwhile.
const NO_LINK: &str = "koh: no link; reconnecting (Ctrl-] . leaves)";

fn terminal_error(e: std::io::Error) -> KohError {
    KohError::failed(format!("the terminal: {e}"))
}

/// The client's terminal, raw from the start to the end: read by a thread and written by
/// another, as a terminal is read and written, which waits. (So it is any terminal: a pty
/// that is no controlling terminal, and one a kernel's event queue does not take.)
struct Console {
    /// The terminal itself: its size is asked of it, and its mode goes back when it is let go.
    raw: fuxix::Raw,
    tty: File,
    /// What is typed, a read at a time; closed when the terminal is. The thread that reads it
    /// ends, and lets the terminal go, when what wakes it (`wake`) is let go of.
    typed: mpsc::Receiver<Vec<u8>>,
    wake: Option<std::io::PipeWriter>,
    reader: Option<std::thread::JoinHandle<()>>,
    /// What is written, in order; the thread that writes it (`write_terminal`), until this is
    /// closed; and whether koh is leaving, which a session's drawing is given up for.
    out: Option<mpsc::Sender<Put>>,
    writer: Option<std::thread::JoinHandle<()>>,
    leaving: Arc<AtomicBool>,
}

/// What a session is drawn behind: the alternate screen (1049, which saves the cursor with its
/// character sets as DECSC does, for leaving it to bring back), on which the text is ASCII (G0, shifted
/// in), and an entry of koh's own on top of its keyboard's flags, which the session's flags are
/// assigned to. Leaving pops that entry, there, and leaves the alternate screen: what is the user's
/// (the main screen, the scrollback, the scroll region, the character sets, the flags beneath) is as it
/// was.
const ENTERING: &str = "\x1b[?1049h\x1b(B\x0f\x1b[>0u";

/// What puts the terminal back from whatever a program with no session left it in, the program not
/// being there to: what was cut is ended, the scroll region is the whole screen, and then all that
/// fux's viewer puts back when it leaves (its modes off, autowrap on, the main screen). The
/// keyboard's flags a program `pushed` are popped on the screen it pushed them on: the alternate
/// one's before the main screen is back, and the main one's after.
fn reset(pushed: &Pushed) -> String {
    let pops = |n: usize| match n {
        0 => String::new(),
        n => format!("\x1b[<{n}u"),
    };
    let [main, alt] = pushed.on;
    let alt = if pushed.alt { pops(alt) } else { String::new() };
    format!("{CUT}\x1b[r{alt}{MODES}\x1b[?7h\x1b[?1049l{}", pops(main))
}

/// What the terminal's writer is handed, in order.
enum Put {
    /// What the program drew, or koh's drawing of a session's screen.
    Drawn(Vec<u8>),
    /// The terminal put back: the link is lost.
    Reset,
    /// That there is no link, on a terminal so many columns wide.
    NoLink(usize),
    /// Said back once all that was handed before is written.
    Written(tokio::sync::oneshot::Sender<()>),
}

/// The most written at once.
const PIECE: usize = 4 << 10;

/// Writes `bytes` to the terminal, giving up the rest of them (false) as soon as `gone`: the
/// terminal is written without waiting (`own`), and waited for 50 ms at a time, so that what is
/// to be written next is not behind a write that waits. (Where it cannot be, a `PIECE` at a time.)
fn write_out(
    out: &mut (impl Write + std::os::fd::AsFd),
    mut bytes: &[u8],
    gone: impl Fn() -> bool,
) -> std::io::Result<bool> {
    while !bytes.is_empty() {
        if gone() {
            return Ok(false);
        }
        match out.write(bytes.get(..PIECE.min(bytes.len())).unwrap_or_default()) {
            Ok(0) => return Err(std::io::ErrorKind::WriteZero.into()),
            Ok(n) => bytes = bytes.get(n..).unwrap_or_default(),
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => {}
            Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                fuxix::wait([(Some(out.as_fd()), fuxix::POLLOUT)], 50)?;
            }
            Err(e) => return Err(e),
        }
    }
    Ok(true)
}

/// The terminal `output` is, opened anew to be written without waiting: O_NONBLOCK on a file
/// description of koh's own, not on the one it shares with its shell. Where that cannot be done
/// (on no Linux), `output` as it is.
fn own(output: File) -> File {
    #[cfg(target_os = "linux")]
    {
        use std::os::fd::AsRawFd as _;
        use std::os::unix::fs::{MetadataExt as _, OpenOptionsExt as _};
        // (O_NONBLOCK and O_NOCTTY, the same on Linux's x86-64 and arm64.)
        const FLAGS: i32 = 0o4000 | 0o400;
        let path = format!("/proc/self/fd/{}", output.as_raw_fd());
        let opened = std::fs::OpenOptions::new()
            .write(true)
            .custom_flags(FLAGS)
            .open(path);
        let is = |file: &File| file.metadata().map(|m| (m.dev(), m.ino(), m.rdev())).ok();
        if let Ok(opened) = opened
            && is(&opened).is_some()
            && is(&opened) == is(&output)
        {
            return opened;
        }
    }
    output
}

/// The terminal's writer: writes what it is handed, and as it ends (`puts` closed) puts back what
/// it wrote. What is on the terminal is known by what was written, not handed: a session's screen
/// is entered (`ENTERING`) as its first drawing is written, and a program's pushes are counted as
/// they are. In a session (`framed`), once koh is `leaving`, the rest of the drawing being written
/// and all that waits are dropped, and the terminal is put back next: on the alternate screen what
/// was cut does not matter. A program's output with no session is all written: it is the user's.
/// While there is no link, a session's screen stays entered, its modes off and the flags of koh's
/// entry none, and says so on its bottom row: nothing is written on the main screen.
/// Writes all of `bytes` to the terminal, however long it takes: whether it could.
fn write_all(out: &mut (impl Write + std::os::fd::AsFd), bytes: &[u8]) -> bool {
    write_out(out, bytes, || false).is_ok()
}

fn write_terminal(
    mut puts: mpsc::Receiver<Put>,
    mut out: impl Write + std::os::fd::AsFd,
    framed: bool,
    leaving: &AtomicBool,
) {
    // Whether anything was drawn since the terminal was put back last (a session's screen
    // entered), the keyboard's flags a program pushed meanwhile, and whether the cursor is on the
    // line of koh's that says there is no link.
    let (mut drawn, mut pushed, mut said) = (false, Pushed::default(), false);
    let gone = || framed && leaving.load(Ordering::Relaxed);
    while let Some(put) = puts.blocking_recv() {
        if gone() {
            break;
        }
        let written = match put {
            Put::Drawn(bytes) => {
                let enter = !std::mem::replace(&mut drawn, true) && framed;
                said &= framed;
                if enter && !write_all(&mut out, ENTERING.as_bytes()) {
                    return;
                }
                match write_out(&mut out, &bytes, gone) {
                    Ok(true) if !framed => {
                        pushed.saw(&bytes);
                        true
                    }
                    written => written.is_ok(),
                }
            }
            Put::Reset if framed => {
                !drawn || write_all(&mut out, format!("{CUT}{MODES}\x1b[=0;1u").as_bytes())
            }
            Put::Reset => {
                let reset = reset(&std::mem::take(&mut pushed));
                !std::mem::take(&mut drawn) || write_all(&mut out, reset.as_bytes())
            }
            Put::NoLink(cols) => {
                let text = NO_LINK.get(..cols).unwrap_or(NO_LINK);
                let start = match framed {
                    true if std::mem::replace(&mut drawn, true) => "",
                    true => ENTERING,
                    false if std::mem::replace(&mut said, true) => "\r",
                    false => "\r\n",
                };
                // (The screen is entered whole; what is said on it is given up for leaving.)
                let line = match framed {
                    true => format!("\x1b[m\x1b[999;1H\x1b[2K{text}"),
                    false => format!("{start}{text}\x1b[K"),
                };
                (!framed || write_all(&mut out, start.as_bytes()))
                    && write_out(&mut out, line.as_bytes(), gone).is_ok()
            }
            Put::Written(done) => {
                let _ = done.send(());
                true
            }
        };
        if !written {
            return;
        }
    }
    let left = match (drawn, framed) {
        (true, true) => format!("{CUT}\x1b[<1u{MODES}\x1b[?1049l"),
        (true, false) => reset(&pushed),
        (false, _) => String::new(),
    };
    let wipe = if said && !framed { "\r\x1b[K" } else { "" };
    write_all(&mut out, format!("{left}{wipe}").as_bytes());
}

/// The keyboard's flags a program pushed (kitty's protocol, `ESC [ > N u`) and has not popped
/// (`ESC [ < N u`), on the main screen and on the alternate one, as what it drew says: read a
/// piece at a time, with a sequence cut between two pieces read whole.
#[derive(Default)]
struct Pushed {
    /// The start of a sequence that the last piece ended with.
    cut: Vec<u8>,
    alt: bool,
    on: [usize; 2],
}

impl Pushed {
    fn saw(&mut self, piece: &[u8]) {
        let drawn = [std::mem::take(&mut self.cut).as_slice(), piece].concat();
        let mut rest = drawn.as_slice();
        while let Some(at) = rest.iter().position(|&b| b == 0x1b) {
            let sequence = rest.get(at..).unwrap_or_default();
            rest = sequence.get(1..).unwrap_or_default();
            if sequence == b"\x1b" {
                self.cut = sequence.to_vec();
            } else if sequence.starts_with(b"\x1bc") {
                // (A full reset, which empties both.)
                (self.alt, self.on) = (false, [0, 0]);
            }
            let Some(inside) = sequence.strip_prefix(b"\x1b[") else {
                continue;
            };
            let length = inside.iter().take_while(|b| (0x20..=0x3f).contains(*b));
            let length = length.count();
            let (Some(params), Some(last)) = (inside.get(..length), inside.get(length)) else {
                // (A sequence longer than any of these is none of them.)
                if sequence.len() <= 32 {
                    self.cut = sequence.to_vec();
                }
                break;
            };
            self.control(params, *last);
        }
    }

    fn control(&mut self, params: &[u8], last: u8) {
        let numbers = |text: &[u8]| {
            let text = String::from_utf8_lossy(text).into_owned();
            let numbers = text.split(';').map(|n| n.parse::<usize>().ok());
            numbers.collect::<Vec<_>>()
        };
        let [main, alt] = &mut self.on;
        let on = if self.alt { alt } else { main };
        match (params.split_first(), last) {
            (Some((b'>', _)), b'u') => *on = on.saturating_add(1),
            (Some((b'<', n)), b'u') => {
                let n = numbers(n).first().copied().flatten().unwrap_or(1);
                *on = on.saturating_sub(n.max(1));
            }
            (Some((b'?', modes)), b'h' | b'l') => {
                let alt = |n: &Option<usize>| matches!(n, Some(47 | 1047 | 1049));
                if numbers(modes).iter().any(alt) {
                    self.alt = last == b'h';
                }
            }
            _ => {}
        }
    }
}

impl Console {
    /// Makes the terminal raw, and starts its reader and its writer.
    fn open(input: File, output: File, framed: bool) -> Result<Console> {
        let tty = input.try_clone().map_err(terminal_error)?;
        let raw = tty.try_clone().and_then(|tty| fuxix::raw_mode(tty, b""));
        let raw = raw.map_err(terminal_error)?;
        let (keys, typed) = mpsc::channel(4);
        let (woken, wake) = std::io::pipe().map_err(terminal_error)?;
        // (A terminal that takes nothing holds the writer, and not koh, which ends when it is
        // told to.)
        let (out, written) = mpsc::channel(1);
        let reader = std::thread::spawn(move || {
            let (mut input, mut piece) = (input, [0; 4096]);
            loop {
                let ready = [
                    (input.as_fd(), fuxix::POLLIN),
                    (woken.as_fd(), fuxix::POLLIN),
                ];
                match fuxix::wait(ready.map(|(fd, events)| (Some(fd), events)), -1) {
                    Ok([0, 0]) => continue,
                    Ok([_, 0]) => {}
                    _ => break,
                }
                match input.read(&mut piece) {
                    Ok(n @ 1..) => {
                        let typed = piece.get(..n).unwrap_or_default().to_vec();
                        if keys.blocking_send(typed).is_err() {
                            break;
                        }
                    }
                    Err(e) if e.kind() == std::io::ErrorKind::Interrupted => {}
                    Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {}
                    _ => break,
                }
            }
        });
        let (leaving, output) = (Arc::new(AtomicBool::new(false)), own(output));
        let writer = std::thread::spawn({
            let leaving = leaving.clone();
            move || write_terminal(written, output, framed, &leaving)
        });
        Ok(Console {
            raw,
            tty,
            typed,
            wake: Some(wake),
            reader: Some(reader),
            out: Some(out),
            writer: Some(writer),
            leaving,
        })
    }

    fn size(&self) -> ViewSize {
        size(&self.tty)
    }

    /// Waits for `attempt`, the writer handed what it is `told` first; meanwhile what is typed is
    /// taken (`first`: before a program first runs, when Ctrl-C ends koh too), and koh's own key
    /// ends it at once with its code, whatever the terminal takes meanwhile. (0 if it is closed.)
    async fn attaching<T>(
        &mut self,
        told: &mut Vec<Put>,
        keys: &mut Keys,
        first: bool,
        attempt: impl Future<Output = T>,
    ) -> std::result::Result<T, i32> {
        let Console { typed, out, .. } = self;
        let attempt = async {
            for put in told.drain(..) {
                if let Some(out) = out.as_ref() {
                    let _ = out.send(put).await;
                }
            }
            attempt.await
        };
        tokio::pin!(attempt);
        loop {
            tokio::select! {
                answer = &mut attempt => return Ok(answer),
                typed = typed.recv() => match typed.map(|typed| keys.take(&typed, false, first)) {
                    Some(None) => {}
                    Some(Some(code)) => return Err(code),
                    None => return Err(0),
                }
            }
        }
    }

    /// Lets the terminal go: put back (a session's drawing given up for it), what it said of the
    /// link wiped, all of that written, and then its mode. That is waited for as long as the
    /// terminal takes, until koh is `told` to end: from then on it is given a second, whatever it
    /// does (a terminal stopped longer is not put back, nor is one whose koh is killed).
    async fn close(mut self, told: impl Future<Output = ()>) {
        self.leaving.store(true, Ordering::Relaxed);
        let written = async {
            self.out = None;
            if let Some(writer) = self.writer.take() {
                let _ = tokio::task::spawn_blocking(move || writer.join()).await;
            }
        };
        let bound = async {
            told.await;
            tokio::time::sleep(Duration::from_secs(1)).await
        };
        tokio::select! { () = written => {}, () = bound => {} }
        // (The reader is woken, and has the terminal no more: what is typed next is not koh's.)
        self.wake = None;
        self.typed.close();
        if let Some(reader) = self.reader.take() {
            let _ = tokio::task::spawn_blocking(move || reader.join()).await;
        }
        drop(self.raw);
    }

    /// One link's time: what the program draws is written to the terminal, a piece at a time
    /// (the next is read when this one is written: no more is read ahead than the stream's
    /// window), and what is typed is sent, with the terminal's size when it is another than
    /// the program's. Gives the exit code at the program's end, or none when the link is lost.
    async fn show(
        &mut self,
        send: &mut SendStream,
        recv: &mut RecvStream,
        keys: &mut Keys,
        size: ViewSize,
    ) -> Result<Option<i32>> {
        let Console {
            tty, typed, out, ..
        } = self;
        let draws = async {
            loop {
                match recv_msg::<ViewOutput>(recv, VIEW_FRAME).await {
                    Ok(ViewOutput::Bytes(bytes)) => {
                        let Some(out) = out.as_ref() else {
                            return Ok(Some(0));
                        };
                        if out.send(Put::Drawn(bytes)).await.is_err() {
                            return Ok(Some(0));
                        }
                    }
                    // (`Exit` says the last screen was handed to the writer, not written: it is
                    // written before koh leaves, which a detach or a signal does not wait for.)
                    Ok(ViewOutput::Exit(code)) => {
                        return match written(out.as_ref()).await {
                            Ok(()) => Ok(Some(code)),
                            Err(why) => Err(KohError::failed(format!(
                                "the program ended ({code}), and its last screen was not shown: \
                                 {why} ({} s at most)",
                                LAST.as_secs()
                            ))),
                        };
                    }
                    Err(e) if e.code == Exit::UNREACHABLE => return Ok(None),
                    Err(e) => return Err(e),
                }
            }
        };
        let types = async {
            let mut looks = tokio::time::interval(Duration::from_millis(100));
            let mut has = size;
            loop {
                let message = tokio::select! {
                    _ = looks.tick() => {
                        let now = self::size(tty);
                        if now == has {
                            continue;
                        }
                        has = now;
                        ViewInput::Resize(now)
                    }
                    next = keys.next(typed) => match next {
                        Ok(bytes) => ViewInput::Bytes(bytes),
                        Err(code) => return Ok(Some(code)),
                    }
                };
                // (A stream that takes no more has ended: how, is for what is read of it to say.
                // It may be the program's end, whose word is still to be read.)
                if send_msg(send, &message, VIEW_FRAME).await.is_err() {
                    return std::future::pending().await;
                }
            }
        };
        let (ended, left) = tokio::select! {
            ended = draws => (ended, false),
            ended = types => (ended, true),
        };
        // koh leaves on a link that lives (its key was typed, or the terminal is closed): what
        // was typed before that is sent first, and nothing the link says meanwhile undoes the
        // leaving.
        if let (Ok(Some(_)), true) = (&ended, left) {
            keys.last(send, recv).await;
        }
        ended
    }
}

fn size(tty: &File) -> ViewSize {
    let size = fuxix::winsize(tty).unwrap_or_default();
    ViewSize {
        cols: if size.cols == 0 { 80 } else { size.cols },
        rows: if size.rows == 0 { 24 } else { size.rows },
        xpixel: size.xpixel,
        ypixel: size.ypixel,
    }
}

/// What was typed and is not sent, read a key at a time as fux's viewer reads one, so that
/// koh's own key is known in whatever form the terminal sends it, and a message has whole keys:
/// an arrow key or a character that came in two reads is sent in one piece. A byte is in a
/// message once, and a message that was handed to a stream is never sent again: what is typed
/// may be lost with a link, and is never typed twice.
///
/// koh has one key, as ssh has: `Ctrl-] .` leaves, with a link or without one. `Ctrl-] Ctrl-]`
/// is one Ctrl-] typed, and any other key after Ctrl-] is typed after it. What a terminal marks
/// as pasted is text, and no key. Before a program first runs Ctrl-C ends koh too. Nothing else
/// is looked for in what is typed: every other byte is the program's, as it came.
#[derive(Default)]
struct Keys {
    /// What was read and is no whole key yet: the start of an escape sequence, of a character
    /// of several bytes, or of the mark that ends a paste.
    raw: Vec<u8>,
    /// What is to be sent, in messages: `held` bytes of it, `MAX_HELD` at most.
    ready: VecDeque<Vec<u8>>,
    held: usize,
    /// When the terminal was last read, and whether what it left unfinished was taken as it
    /// stands since: an Escape that nothing follows is a key.
    last: Option<Timer>,
    /// Ctrl-] was typed, as these bytes, and the next key says what it meant. Behind it, in
    /// their order, what came since that is no key going down (4 KiB at most).
    prefix: Option<Vec<u8>>,
    /// The 10 ms took an Escape by itself as the key, and typed it; and whether Ctrl-] waited
    /// before it. If the next read shows a slow path had cut koh's own key after its first
    /// byte, it is koh's key all the same.
    cut: Option<bool>,
    /// In a paste the terminal marks, up to the mark of its end.
    pasting: bool,
}

impl Keys {
    /// Takes what was read of the terminal, for the program; and says with what code koh ends,
    /// if a key of its own ends it: `Ctrl-] .` (0), or Ctrl-C while no program has run yet
    /// (`first`: 130). With `whole` no more is coming for now.
    fn take(&mut self, typed: &[u8], whole: bool, first: bool) -> Option<i32> {
        const END: &[u8] = b"\x1b[201~";
        let mut at = 0;
        if !typed.is_empty() {
            self.last = Some(Timer::now());
            if let Some(held) = self.cut.take().filter(|_| self.raw.is_empty()) {
                let whole = [b"\x1b", typed].concat();
                match (held, fux::key(&whole, false)) {
                    (true, Some((_, name, true))) if name == "dot" => return Some(0),
                    (false, Some((length, name, true))) if name == "C-]" => {
                        self.prefix = whole.get(1..length).map(<[u8]>::to_vec);
                        at = length - 1;
                    }
                    _ => {}
                }
            }
        }
        let raw = [std::mem::take(&mut self.raw).as_slice(), typed].concat();
        while let Some(rest) = raw.get(at..).filter(|rest| !rest.is_empty()) {
            if self.pasting {
                let end = rest.windows(END.len()).position(|mark| mark == END);
                // (The start of the mark at the very end waits for the rest of it.)
                let begun = |n: &usize| END.get(..*n).is_some_and(|start| rest.ends_with(start));
                let begun = (1..END.len()).rev().find(begun).unwrap_or(0);
                let text = end.map_or(rest.len() - begun, |end| end + END.len());
                self.send(rest.get(..text).unwrap_or_default());
                (self.pasting, at) = (end.is_none(), at + text);
                if end.is_none() {
                    break;
                }
                continue;
            }
            // (A sequence that a byte of no sequence breaks, a control among its numbers, is
            // none: what stood before that byte is typed as it is, and the byte is read as
            // the key it may be, koh's own too. Read on to an end, it would take that key in.)
            let broken = rest.strip_prefix(b"\x1b[").and_then(|inside| {
                let numbers = inside.iter().take_while(|b| (0x20..=0x3f).contains(*b));
                let numbers = numbers.count();
                let breaks = |b: &u8| !(0x40..=0x7e).contains(b);
                (inside.get(numbers).is_some_and(breaks))
                    .then(|| (numbers + 2, String::new(), true))
            });
            let Some((length, name, down)) = broken.or_else(|| fux::key(rest, whole)) else {
                break;
            };
            let key = rest.get(..length).unwrap_or_default();
            at += length;
            // (A key let go, Ctrl by itself, the mouse and the window's focus are the program's
            // to hear of, and no key that follows another: behind a Ctrl-] that waits they
            // wait too, for a key let go before it went down is none to a viewer.)
            if !down || name.starts_with("mouse:") || name.starts_with("focus:") {
                let room = |held: &&mut Vec<u8>| held.len() + key.len() <= 4096;
                match self.prefix.as_mut().filter(room) {
                    Some(held) => held.extend_from_slice(key),
                    None => {
                        let held = self.prefix.take().unwrap_or_default();
                        self.send(&[held.as_slice(), key].concat());
                    }
                }
                continue;
            }
            let held = self.prefix.take();
            self.cut = (whole && key == b"\x1b").then_some(held.is_some());
            match (held, name.as_str()) {
                (None, "C-]") => self.prefix = Some(key.to_vec()),
                (Some(_), "dot") => return Some(0),
                (Some(held), "C-]") => self.send(&held),
                (Some(held), _) => self.send(&[held.as_slice(), key].concat()),
                (None, "C-c") if first => return Some(130),
                (None, _) => self.send(key),
            }
            self.pasting = name == "paste-start";
        }
        self.raw = raw.get(at..).unwrap_or_default().to_vec();
        None
    }

    /// Adds to what is to be sent: to the last message while it has room, and nothing past
    /// `MAX_HELD` (what is typed beyond that while there is no link is lost).
    fn send(&mut self, bytes: &[u8]) {
        if self.held + bytes.len() > MAX_HELD {
            return;
        }
        self.held += bytes.len();
        for piece in bytes.chunks(VIEW_FRAME - 16) {
            match self.ready.back_mut() {
                Some(last) if last.len() + piece.len() <= VIEW_FRAME - 16 => last.extend(piece),
                _ => self.ready.push_back(piece.to_vec()),
            }
        }
    }

    /// Sends what was typed and is not sent, and ends the stream, as koh leaves: the program
    /// has what was typed before the key that leaves. The server ends its side when it has
    /// typed all of it; until then what it draws is read, and dropped. It is little (what
    /// one read gave, and what the stream's window held: some 20 KiB at most), and has a
    /// second: a link that takes nothing does not hold the leaving longer.
    async fn last(&mut self, send: &mut SendStream, recv: &mut RecvStream) {
        let sent = async {
            for bytes in std::mem::take(&mut self.ready) {
                send_msg(send, &ViewInput::Bytes(bytes), VIEW_FRAME).await?;
            }
            let _ = send.finish();
            let mut drawn = [0; 4096];
            while let Ok(Some(_)) = recv.read(&mut drawn).await {}
            Ok::<_, KohError>(())
        };
        let _ = tokio::time::timeout(Duration::from_secs(1), sent).await;
    }

    /// The next message of what was typed: read of the terminal when none waits. What is no
    /// whole key waits for its rest, 10 ms from the last read. Or the code koh ends with: its
    /// own key's, or 0 when the terminal is closed.
    async fn next(
        &mut self,
        typed: &mut mpsc::Receiver<Vec<u8>>,
    ) -> std::result::Result<Vec<u8>, i32> {
        loop {
            if let Some(message) = self.ready.pop_front() {
                self.held -= message.len();
                return Ok(message);
            }
            let due = self.last.map(|last| last + Duration::from_millis(10));
            let ends = tokio::select! {
                more = typed.recv() => self.take(&more.ok_or(0)?, false, false),
                () = async { tokio::time::sleep_until(due.unwrap_or_else(Timer::now)).await }, if due.is_some() => {
                    self.last = None;
                    self.take(&[], true, false)
                }
            };
            if let Some(code) = ends {
                return Err(code);
            }
        }
    }
}

fn reconnect_delay(attempt: u32) -> Duration {
    match attempt {
        0 | 1 => Duration::from_millis(200),
        2 => Duration::from_millis(500),
        3 => Duration::from_secs(1),
        4 => Duration::from_secs(2),
        _ => Duration::from_secs(5),
    }
}

/// A command's input stream that is reset when it is let go of before it was finished.
struct Unfinished(Option<SendStream>);

impl Drop for Unfinished {
    fn drop(&mut self) {
        if let Some(send) = &mut self.0 {
            let _ = send.reset(0u32.into());
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_keyboards_flags_that_are_popped_at_the_end_are_those_still_pushed() {
        let back = |pieces: &[&[u8]]| {
            let mut pushed = Pushed::default();
            pieces.iter().for_each(|piece| pushed.saw(piece));
            reset(&pushed)
        };
        let none = back(&[]);
        assert!(none.starts_with("\x18\x1b\\\x1b[?2026l\x1b[r") && !none.contains("\x1b[<"));
        // Pushed and popped again, in pieces cut anywhere: none is popped. Nor what is none of
        // the two (other sequences that end in `u`, or in another letter after `>` and `<`).
        let balanced: [&[u8]; 4] = [b"ab\x1b[>1", b"u\x1b", b"[<", b"u\x1b[>c\x1b[>4;1m\x1b[?u"];
        assert_eq!(back(&balanced), none);
        // Pushed once on the main screen, and on the alternate one three times and popped
        // twice: one is popped there before the main screen is back, and one on it after.
        let pushed: [&[u8]; 3] = [
            b"\x1b[>1u\x1b[?1049h\x1b[>1u",
            b"\x1b[>3u\x1b[<u",
            b"\x1b[>2u\x1b[<1u",
        ];
        let both = none.replace("\x1b[r", "\x1b[r\x1b[<1u") + "\x1b[<1u";
        assert_eq!(back(&pushed), both);
        // Popped more than were pushed, they are none; and a full reset empties them.
        assert_eq!(back(&[b"\x1b[>1u\x1b[<5u"]), none);
        assert_eq!(back(&[b"\x1b[>1u\x1bc"]), none);
    }

    #[test]
    fn a_sessions_drawing_is_given_up_for_putting_the_terminal_back_and_a_programs_is_not() {
        // A terminal that takes nothing for now (a pipe nobody reads) is handed two drawings, the
        // first more than it holds, and koh leaves meanwhile. Once it is read: a session's is
        // entered, given up between two pieces of the first, and put back, none of the second
        // written; a program's (no session) is all written, and then put back.
        for framed in [true, false] {
            let (mut read, write) = std::io::pipe().unwrap();
            let write = own(File::from(std::os::fd::OwnedFd::from(write)));
            let (puts, handed) = mpsc::channel(1);
            let leaving = Arc::new(AtomicBool::new(false));
            let writer = std::thread::spawn({
                let leaving = leaving.clone();
                move || write_terminal(handed, write, framed, &leaving)
            });
            puts.blocking_send(Put::Drawn(vec![b'x'; 1 << 20])).unwrap();
            puts.blocking_send(Put::Drawn(b"\x1b[>1uy".to_vec()))
                .unwrap();
            std::thread::sleep(Duration::from_millis(100));
            leaving.store(true, Ordering::Relaxed);
            drop(puts);
            let mut all = Vec::new();
            read.read_to_end(&mut all).unwrap();
            writer.join().unwrap();
            let all = String::from_utf8(all).unwrap();
            let xs = all.matches('x').count();
            if framed {
                let left = format!("{CUT}\x1b[<1u{MODES}\x1b[?1049l");
                assert!(
                    all.starts_with(ENTERING) && all.ends_with(&left),
                    "{framed}"
                );
                assert!(
                    xs.is_multiple_of(PIECE) && xs < 1 << 20 && !all.contains('y'),
                    "{xs}"
                );
            } else {
                let mut pushed = Pushed::default();
                pushed.saw(b"\x1b[>1u");
                assert!(
                    xs == 1 << 20 && all.ends_with(&format!("y{}", reset(&pushed))),
                    "{xs} {:?}",
                    &all[all.len() - 200..]
                );
            }
        }
    }

    /// A terminal that takes `room` bytes, and then cannot be written.
    struct Breaks(File, usize);

    impl Write for Breaks {
        fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
            let n = bytes.len().min(self.1);
            if n == 0 {
                return Err(std::io::ErrorKind::BrokenPipe.into());
            }
            self.1 -= n;
            self.0.write(&bytes[..n])
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    impl std::os::fd::AsFd for Breaks {
        fn as_fd(&self) -> std::os::fd::BorrowedFd<'_> {
            self.0.as_fd()
        }
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn a_last_screen_the_terminal_could_not_be_written_is_not_said_to_be_shown() {
        // The terminal takes the session's screen being entered, and then fails as the last
        // screen is written: that is told apart from its being written.
        let (mut read, write) = std::io::pipe().unwrap();
        let sink = Breaks(
            File::from(std::os::fd::OwnedFd::from(write)),
            ENTERING.len(),
        );
        let (puts, handed) = mpsc::channel(4);
        let leaving = AtomicBool::new(false);
        let writer = std::thread::spawn(move || write_terminal(handed, sink, true, &leaving));
        puts.send(Put::Drawn(b"LAST".to_vec())).await.unwrap();
        assert_eq!(
            written(Some(&puts)).await,
            Err("the terminal could not be written")
        );
        drop(puts);
        writer.join().unwrap();
        let mut all = Vec::new();
        read.read_to_end(&mut all).unwrap();
        assert_eq!(all, ENTERING.as_bytes());
    }

    #[test]
    fn what_is_said_of_no_link_is_given_up_for_leaving_once_it_is_being_written() {
        // The terminal takes nothing for now (a full pipe) as the writer is saying there is no
        // link, and koh leaves meanwhile: the screen is entered whole, nothing of what was to be
        // said on it is written, and the terminal is put back.
        let (mut read, write) = std::io::pipe().unwrap();
        let write = own(File::from(std::os::fd::OwnedFd::from(write)));
        let mut fill = own(write.try_clone().unwrap());
        let mut filled = 0;
        while let Ok(n @ 1..) = fill.write(&[b'f'; 4096]) {
            filled += n;
        }
        let (puts, handed) = mpsc::channel(1);
        let leaving = Arc::new(AtomicBool::new(false));
        let writer = std::thread::spawn({
            let leaving = leaving.clone();
            move || write_terminal(handed, write, true, &leaving)
        });
        puts.blocking_send(Put::NoLink(80)).unwrap();
        // (One waits behind it: handed once the writer has taken what is said of no link.)
        puts.blocking_send(Put::Reset).unwrap();
        leaving.store(true, Ordering::Relaxed);
        drop((puts, fill));
        let mut all = Vec::new();
        read.read_to_end(&mut all).unwrap();
        writer.join().unwrap();
        let all = String::from_utf8(all.split_off(filled)).unwrap();
        let left = format!("{CUT}\x1b[<1u{MODES}\x1b[?1049l");
        assert!(
            all.starts_with(ENTERING) && all.ends_with(&left) && !all.contains(NO_LINK),
            "{all:?}"
        );
    }

    /// A terminal (a pty's) that koh's console is open on, framed, and that takes nothing: its
    /// writer holds a drawing bigger than the terminal does, and another waits.
    async fn stalled() -> (File, Console) {
        let size = fuxix::Winsize {
            rows: 24,
            cols: 80,
            xpixel: 0,
            ypixel: 0,
        };
        let (master, slave) = fuxix::pty(size).unwrap();
        let console = Console::open(slave.try_clone().unwrap(), slave, true).unwrap();
        let out = console.out.as_ref().unwrap();
        out.send(Put::Drawn(vec![b'x'; 1 << 20])).await.unwrap();
        out.send(Put::Drawn(b"y".to_vec())).await.unwrap();
        (master, console)
    }

    /// What the terminal is written from `after` on, until `stop`.
    fn read_after(
        mut master: File,
        after: Duration,
        stop: Arc<AtomicBool>,
    ) -> std::thread::JoinHandle<String> {
        std::thread::spawn(move || {
            std::thread::sleep(after);
            let (mut all, mut piece) = (Vec::new(), [0; 4096]);
            loop {
                match master.read(&mut piece) {
                    Ok(n @ 1..) => all.extend_from_slice(&piece[..n]),
                    _ if stop.load(Ordering::Relaxed) => break,
                    _ => std::thread::sleep(Duration::from_millis(10)),
                }
            }
            String::from_utf8_lossy(&all).into_owned()
        })
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn a_programs_last_screen_is_written_before_koh_leaves_however_late_the_terminal_takes_it()
     {
        // The program ended (`Exit` read) as its last screen waits behind what the terminal does
        // not take yet: it is all written, before the alternate screen is left.
        let (master, console) = stalled().await;
        let stop = Arc::new(AtomicBool::new(false));
        let reader = read_after(master, Duration::from_millis(500), stop.clone());
        console
            .out
            .as_ref()
            .unwrap()
            .send(Put::Drawn(b"LAST".to_vec()))
            .await
            .unwrap();
        assert_eq!(written(console.out.as_ref()).await, Ok(()));
        console.close(std::future::pending()).await;
        stop.store(true, Ordering::Relaxed);
        let all = reader.join().unwrap();
        let (last, left) = (all.rfind("LAST"), all.rfind("\x1b[?1049l"));
        assert!(
            last.is_some() && last < left && all.ends_with("\x1b[?1049l"),
            "{last:?} {left:?}"
        );
        assert_eq!(all.matches('x').count(), 1 << 20);
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn kohs_key_leaves_at_once_while_the_link_is_lost_and_the_terminal_takes_nothing() {
        // The writer holds a drawing, another waits, the link is lost: that it is, and that there
        // is no link, are to be handed next. koh's key typed meanwhile leaves at once; once the
        // terminal takes again, the drawing is given up and it is put back, nothing said of the link.
        let (mut master, mut console) = stalled().await;
        master.write_all(b"\x1d.").unwrap();
        let mut told = vec![Put::Reset, Put::NoLink(80)];
        let mut keys = Keys::default();
        let attaching =
            console.attaching(&mut told, &mut keys, false, std::future::pending::<()>());
        let left = tokio::time::timeout(Duration::from_secs(2), attaching).await;
        assert_eq!(left, Ok(Err(0)));
        let stop = Arc::new(AtomicBool::new(false));
        let reader = read_after(master, Duration::from_millis(300), stop.clone());
        console.close(std::future::pending()).await;
        stop.store(true, Ordering::Relaxed);
        let all = reader.join().unwrap();
        let left = format!("{CUT}\x1b[<1u{MODES}\x1b[?1049l");
        assert!(all.ends_with(&left) && !all.contains(NO_LINK) && !all.contains('y'));
        assert!(all.matches('x').count() < 1 << 20);
    }

    /// What `keys` would send of what was typed in these reads, and the code it ends koh with.
    fn typed(keys: &mut Keys, reads: &[&[u8]], first: bool) -> (Vec<u8>, Option<i32>) {
        let ends = reads.iter().find_map(|read| keys.take(read, false, first));
        let sent: Vec<u8> = std::mem::take(&mut keys.ready)
            .into_iter()
            .flatten()
            .collect();
        keys.held = 0;
        (sent, ends)
    }

    #[test]
    fn kohs_key_leaves_in_whatever_form_a_terminal_sends_it_and_nothing_else_does() {
        // `Ctrl-] .` leaves: in one read or two, in the old form of keys and in the kitty
        // protocol's, with the key's release, Ctrl's own press and a mouse report between the two.
        let leaves: [&[&[u8]]; 6] = [
            &[b"ab\x1d."],
            &[b"ab\x1d", b"."],
            &[b"ab\x1b[93;5u\x1b[46u"],
            &[
                b"ab\x1b[57442;5u\x1b[93;5u",
                b"\x1b[93;5:3u\x1b[57442;1:3u",
                b"\x1b[<35;1;1M\x1b[46;1:1u",
            ],
            &[b"ab\x1b[93;", b"5u."],
            // (A sequence that never had its end, and then koh's key: the key is not read
            // into the sequence, which a byte of no sequence broke.)
            &[b"ab\x1b[?", b"\x1d", b"."],
        ];
        for reads in leaves {
            let (sent, ends) = typed(&mut Keys::default(), reads, false);
            assert_eq!(ends, Some(0), "{reads:?}");
            assert!(
                sent.starts_with(b"ab") && !sent.contains(&0x1d) && !sent.contains(&b'.'),
                "{reads:?}"
            );
        }
        // Ctrl-] twice is one, typed; any other key after it is typed after it; a dot by itself
        // is a dot. And what a terminal marks as pasted is text, whatever is in it.
        for (reads, sent) in [
            (&[b"\x1d\x1d.".as_slice()][..], b"\x1d.".as_slice()),
            (&[b"\x1d", b"x."], b"\x1dx."),
            (&[b"a.b"], b"a.b"),
            (
                &[b"\x1b[200~\x1d.\x1b[2", b"01~."],
                b"\x1b[200~\x1d.\x1b[201~.",
            ),
            (&[b"\x1b[93;5u\x1b[93;5u"], b"\x1b[93;5u"),
            (&[b"\x1b[?", b"\x1dx"], b"\x1b[?\x1dx"),
            (&[b"\x1d\x1b[12;\x1b[A."], b"\x1d\x1b[12;\x1b[A."),
            // (With the kitty keyboard a key is let go too: what comes while Ctrl-] waits is
            // behind it, in its order. Let go before it went down, a key is none to a viewer.)
            (
                &[b"\x1b[93;5:1u", b"\x1b[93;5:3u", b"X"],
                b"\x1b[93;5:1u\x1b[93;5:3uX",
            ),
            (
                &[b"\x1b[93;5u\x1b[<35;1;1M\x1b[I\x1b[57442;1:3ux"],
                b"\x1b[93;5u\x1b[<35;1;1M\x1b[I\x1b[57442;1:3ux",
            ),
            (
                &[b"\x1b[93;5:1u\x1b[93;5:3u\x1b[93;5:1u\x1b[93;5:3u"],
                b"\x1b[93;5:1u\x1b[93;5:3u\x1b[93;5:3u",
            ),
        ] {
            assert_eq!(
                typed(&mut Keys::default(), reads, false),
                (sent.to_vec(), None),
                "{reads:?}"
            );
        }
        // What waits behind Ctrl-] is 4 KiB at most: past that Ctrl-] waits no longer, all of
        // it is typed in its order, and a dot is a dot.
        let moved = b"\x1b[<35;10;10M".repeat(400);
        let all = [b"\x1b[93;5u", moved.as_slice(), b"."].concat();
        assert_eq!(
            typed(&mut Keys::default(), &[&all], false),
            (all.clone(), None)
        );
        // Ctrl-C ends koh while no program has run, and is a key after that.
        assert_eq!(
            typed(&mut Keys::default(), &[b"a\x03"], true),
            (b"a".to_vec(), Some(130))
        );
        assert_eq!(
            typed(&mut Keys::default(), &[b"a\x03"], false),
            (b"a\x03".to_vec(), None)
        );
    }

    #[tokio::test(start_paused = true)]
    async fn a_key_that_comes_in_two_reads_is_one_message_and_what_is_held_is_bounded() {
        let (terminal, mut reads) = mpsc::channel(8);
        let mut keys = Keys::default();
        // An arrow key in two reads, 5 ms apart: one message. An Escape that nothing follows
        // for 10 ms is a key, and is sent then; so is a character in two reads.
        terminal.send(b"x\x1b[".to_vec()).await.unwrap();
        assert_eq!(keys.next(&mut reads).await.unwrap(), b"x");
        let later = terminal.clone();
        tokio::spawn(async move {
            tokio::time::sleep(Duration::from_millis(5)).await;
            later.send(b"A\xc3".to_vec()).await.unwrap();
            later.send(b"\xa9".to_vec()).await.unwrap();
        });
        assert_eq!(keys.next(&mut reads).await.unwrap(), b"\x1b[A");
        assert_eq!(keys.next(&mut reads).await.unwrap(), "é".as_bytes());
        let began = Timer::now();
        terminal.send(b"\x1b".to_vec()).await.unwrap();
        assert_eq!(keys.next(&mut reads).await.unwrap(), b"\x1b");
        assert_eq!(began.elapsed(), Duration::from_millis(10));
        // And so is one that was read while there was no link, or none yet.
        assert_eq!(keys.take(b"\x1b", false, false), None);
        assert_eq!(keys.next(&mut reads).await.unwrap(), b"\x1b");
        // A key a slow path cut after its first byte, the rest 35 ms later: the Escape was
        // typed by then, and the rest is typed after it, as it came.
        let cut = |rest: &'static [u8]| {
            let later = terminal.clone();
            tokio::spawn(async move {
                later.send(b"\x1b".to_vec()).await.unwrap();
                tokio::time::sleep(Duration::from_millis(35)).await;
                later.send(rest.to_vec()).await.unwrap();
            });
        };
        cut(b"[A");
        assert_eq!(keys.next(&mut reads).await.unwrap(), b"\x1b");
        assert_eq!(keys.next(&mut reads).await.unwrap(), b"[A");
        // But koh's own key is koh's, cut so too: either of its two keys.
        cut(b"[93;5u\x1b[46u");
        assert_eq!(keys.next(&mut reads).await.unwrap(), b"\x1b");
        assert_eq!(keys.next(&mut reads).await, Err(0));
        let mut keys = Keys::default();
        terminal.send(b"\x1b[93;5u".to_vec()).await.unwrap();
        cut(b"[46u");
        assert_eq!(keys.next(&mut reads).await.unwrap(), b"\x1b[93;5u\x1b");
        assert_eq!(keys.next(&mut reads).await, Err(0));
        // (An Escape that was one, and then koh's key: it leaves, and a dot does not.)
        let mut keys = Keys::default();
        cut(b".");
        assert_eq!(keys.next(&mut reads).await.unwrap(), b"\x1b");
        assert_eq!(keys.next(&mut reads).await.unwrap(), b".");
        terminal.send(b"\x1d.".to_vec()).await.unwrap();
        assert_eq!(keys.next(&mut reads).await, Err(0));
        let mut keys = Keys::default();
        // With no link what is typed is held up to 64 KiB, and no more; it goes out in pieces
        // no message is too long for. The terminal closed ends it, with 0.
        for _ in 0..40 {
            assert_eq!(keys.take(&[b'a'; 4096], false, false), None);
        }
        assert_eq!(keys.held, MAX_HELD);
        let piece = keys.next(&mut reads).await.unwrap();
        assert!(piece.len() == VIEW_FRAME - 16 && send_fits(&piece));
        (keys.ready, keys.held) = (VecDeque::new(), 0);
        drop(terminal);
        assert_eq!(keys.next(&mut reads).await, Err(0));
    }

    fn send_fits(piece: &[u8]) -> bool {
        crate::proto::encode(&ViewInput::Bytes(piece.to_vec()), VIEW_FRAME).is_ok()
    }
}
