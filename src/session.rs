//! Named sessions, as mosh has them. A session is a process of its own, `koh hold NAME` (this
//! binary), which owns the pty, the program and an emulator of its screen (`fux-vt`). It is no
//! child that dies with `koh serve`: it leads a process session of its own, and lives on when
//! `koh serve` stops or restarts (under systemd, with `KillMode=process`). `koh serve` reaches it
//! through a Unix socket named by the session, in a folder only its user can enter; the socket
//! goes when the program ends, and the session with it.
//!
//! What a client is sent is drawn from the emulator, never the program's own bytes: each client
//! has what it was last sent (`Frame`), and when it can take more it is sent what differs now
//! (`Term::frame`), so a slow one skips what it had no time for. The emulator answers the
//! program's questions. Any number of clients may be attached at once.

use std::collections::BTreeMap;
use std::fs::{self, DirBuilder};
use std::io::ErrorKind;
use std::os::fd::{AsFd as _, OwnedFd};
use std::os::unix::fs::{DirBuilderExt as _, MetadataExt as _, PermissionsExt as _};
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::Duration;

use fux_vt::{Frame, Term};
use iroh::endpoint::{RecvStream, SendStream};
use serde::{Deserialize, Serialize};
use tokio::io::{AsyncRead, AsyncWrite, AsyncWriteExt as _};
use tokio::net::unix::pipe;
use tokio::net::{UnixListener, UnixStream};
use tokio::sync::Notify;
use tokio::task::JoinSet;
use tokio::time::Instant;

use crate::proto::{
    Connect, LAST_SCREEN, MAX_CTRL, Reply, SessionInfo, VIEW_CHUNK, VIEW_FRAME, ViewInput,
    ViewOutput, ViewSize, encode, recv_msg, send_framed, send_msg,
};
use crate::pty::{Pty, Start, code_of, spawn_pty};
use crate::{Exit, KohError, Result, is_safe_name};

/// What `koh serve` says first on a session's socket. A session answers each with a `Reply`;
/// after `Start` and `Frames`, the stream is a terminal's (`ViewOutput` against `ViewInput`).
#[derive(Serialize, Deserialize)]
enum Hello {
    /// The program to run: the first word on a new session's socket.
    Start(Start),
    /// A client attached, as koh 0.20 and before attached one: sent the program's own bytes. No
    /// longer answered: a `koh serve` of then would hand frames to a client that shows those bytes.
    Bytes(ViewSize),
    /// The screen's text, a `String`.
    Screen,
    /// How many clients are attached, a `u32`.
    Info,
    /// A client attached, its terminal of that size: sent koh's drawing of the screen. A session
    /// started by a koh before this one knows no such word, and ends the connection.
    Frames(ViewSize),
}

fn failed(path: &Path, e: std::io::Error) -> KohError {
    KohError::failed(format!("{}: {e}", path.display()))
}

/// `STATE/sessions`, made `0700` if it is not there: koh's state folder is `$XDG_RUNTIME_DIR/koh`,
/// else `koh-UID` in the temporary folder. A folder that is another user's, or that others can
/// enter (or, for `STATE`, write to), is refused.
fn dir() -> Result<PathBuf> {
    let state = match std::env::var("XDG_RUNTIME_DIR") {
        Ok(dir) if !dir.is_empty() => PathBuf::from(dir).join("koh"),
        _ => std::env::temp_dir().join(format!("koh-{}", fuxix::uid())),
    };
    let dir = state.join("sessions");
    let made = DirBuilder::new().mode(0o700).recursive(true).create(&dir);
    made.map_err(|e| failed(&dir, e))?;
    for (d, closed) in [(&state, 0o022), (&dir, 0o077)] {
        let meta = fs::metadata(d).map_err(|e| failed(d, e))?;
        if meta.uid() != fuxix::uid() || meta.permissions().mode() & closed != 0 {
            return Err(KohError::refused(format!(
                "{} must be a folder of this user's that others cannot enter",
                d.display()
            )));
        }
    }
    Ok(dir)
}

/// The most bytes a Unix socket's path may have, with the nul that ends it.
const SUN_PATH: usize = if cfg!(any(target_os = "linux", target_os = "android")) {
    108
} else {
    104
};

fn socket(name: &str) -> Result<PathBuf> {
    if !is_safe_name(name) {
        return Err(KohError::usage(
            "a session's name is one plain word: no `/`, space or control, at most 64 bytes",
        ));
    }
    short(dir()?.join(name))
}

/// `path`, if a socket can have it: and the name it is bound under first, `early`'s.
fn short(path: PathBuf) -> Result<PathBuf> {
    if path.as_os_str().len() + 3 > SUN_PATH {
        return Err(KohError::failed(format!(
            "{}: too long for a Unix socket (at most {} bytes): set XDG_RUNTIME_DIR to a \
             shorter folder of this user's, or name the session shorter",
            path.display(),
            SUN_PATH - 3
        )));
    }
    Ok(path)
}

/// The name a session's socket is bound under before it is `path`: one no session has.
fn early(path: &Path, name: &str) -> PathBuf {
    path.with_file_name(format!(". {name}"))
}

/// The session `name` asked `hello`, once it said yes. With `launch` (what a client asked to
/// run, and the server's shell) and no session of that name living, it is started first.
async fn open(name: &str, hello: Hello, launch: Option<(Connect, &str)>) -> Result<UnixStream> {
    let path = socket(name)?;
    let (mut sock, hello) = match (UnixStream::connect(&path).await, launch) {
        (Ok(sock), _) => (sock, hello),
        (Err(_), Some(launch)) => match begin(name, &path, launch).await? {
            (sock, Some(start)) => (sock, Hello::Start(start)),
            (sock, None) => (sock, hello),
        },
        (Err(_), None) => {
            let none = format!("no session {name:?}");
            return Err(KohError::new(Exit::NOT_FOUND, none));
        }
    };
    send_msg(&mut sock, &hello, MAX_CTRL).await?;
    recv_msg::<Reply>(&mut sock, MAX_CTRL)
        .await?
        .into_result()?;
    Ok(sock)
}

/// The session at `path`, connected to: one that another started meanwhile, or one started
/// here, with the program it is to run (checked only then). That is `koh hold NAME` on a socket
/// connected to before it is named `path` (see `reserve`), so that its first connection is this.
///
/// One at a time does this, of all of the user's sessions: what one finds at `path` is no
/// other's that is half begun. Nothing under the lock waits on a session: one that lives but
/// takes no connections is busy. A socket goes only here, replaced if nobody listens on it (a
/// session's that was killed), and in its own session as it ends.
async fn begin(
    name: &str,
    path: &Path,
    (asked, shell): (Connect, &str),
) -> Result<(UnixStream, Option<Start>)> {
    let dir = path.parent().unwrap_or(path).to_path_buf();
    // (Waited for off the runtime; its holder does nothing that waits.)
    let lock = tokio::task::spawn_blocking(move || {
        let lock = fuxix::open(&dir, false).and_then(|d| d.lock().map(|()| d));
        lock.map_err(|e| failed(&dir, e))
    });
    let _lock = lock
        .await
        .map_err(|e| KohError::internal(e.to_string()))??;
    let busy = || KohError::new(Exit::BUSY, format!("session {name:?} takes no connections"));
    let live = tokio::time::timeout(Duration::from_secs(1), UnixStream::connect(path)).await;
    match live.map_err(|_| busy())? {
        Ok(sock) => return Ok((sock, None)),
        Err(e) if matches!(e.kind(), ErrorKind::NotFound | ErrorKind::ConnectionRefused) => {}
        Err(e) if e.kind() == ErrorKind::WouldBlock => return Err(busy()),
        Err(e) => return Err(failed(path, e)),
    }
    let start = Start::of(asked, shell)?;
    let sock = spawn_hold(name, path)?;
    let sock = sock.set_nonblocking(true).map(|()| sock);
    let sock = sock.and_then(UnixStream::from_std);
    Ok((sock.map_err(|e| failed(path, e))?, Some(start)))
}

/// A listener at `path` with a connection to it already waiting: bound under `early`'s name,
/// connected to, and only then named `path` (in place of any socket nobody listens on). What
/// connects at `path` is behind this connection, and so it is the one that starts the session.
fn reserve(
    name: &str,
    path: &Path,
) -> Result<(
    std::os::unix::net::UnixListener,
    std::os::unix::net::UnixStream,
)> {
    let early = early(path, name);
    let _ = fs::remove_file(&early);
    let listener = std::os::unix::net::UnixListener::bind(&early).map_err(|e| failed(path, e))?;
    let sock = std::os::unix::net::UnixStream::connect(&early);
    let named = sock.and_then(|sock| fs::rename(&early, path).map(|()| sock));
    if named.is_err() {
        let _ = fs::remove_file(&early);
    }
    Ok((listener, named.map_err(|e| failed(path, e))?))
}

fn spawn_hold(name: &str, path: &Path) -> Result<std::os::unix::net::UnixStream> {
    let (listener, sock) = reserve(name, path)?;
    // (On Linux and Android the binary that runs, which may have been replaced by an upgrade since.)
    #[cfg(any(target_os = "linux", target_os = "android"))]
    let exe = PathBuf::from("/proc/self/exe");
    #[cfg(not(any(target_os = "linux", target_os = "android")))]
    let exe = std::env::current_exe().map_err(|e| KohError::failed(format!("no koh: {e}")))?;
    let mut hold = std::process::Command::new(exe);
    hold.arg("hold")
        .arg(name)
        .stdin(Stdio::from(OwnedFd::from(listener)))
        .stdout(Stdio::null())
        .stderr(Stdio::null());
    fuxix::new_session(&mut hold, false);
    // (Not waited for: tokio reaps it if it ends while this server lives, and init if later.)
    if let Err(e) = tokio::process::Command::from(hold).spawn() {
        let _ = fs::remove_file(path);
        return Err(KohError::new(Exit::CANNOT_START, format!("koh hold: {e}")));
    }
    Ok(sock)
}

/// `koh connect --session NAME` on the server: the session's stream, relayed both ways as it
/// is (its messages are the client's).
pub(crate) async fn connect(
    name: &str,
    asked: Connect,
    shell: &str,
    send: &mut SendStream,
    mut recv: RecvStream,
) -> Result<()> {
    let size = asked.size;
    let mut sock = open(
        name,
        Hello::Frames(size),
        asked.create.then_some((asked, shell)),
    )
    .await
    .map_err(|e| match e.code {
        Exit::UNREACHABLE => KohError::failed(format!(
            "session {name:?} does not answer (one started by an older koh, or one that failed, \
             cannot be attached): {}",
            e.message
        )),
        _ => e,
    })?;
    send_msg(send, &Reply::Ok, MAX_CTRL).await?;
    let (mut from, mut to) = sock.split();
    // (The client's end of what it typed is the session's: it ends this client there, and the
    // session then ends what it sends.)
    let typed = async {
        let _ = tokio::io::copy(&mut recv, &mut to).await;
        let _ = to.shutdown().await;
        std::future::pending::<()>().await
    };
    tokio::select! {
        _ = tokio::io::copy(&mut from, send) => {}
        () = typed => {}
    }
    Ok(())
}

/// The sessions that live, by name.
pub(crate) async fn list() -> Result<Vec<SessionInfo>> {
    let dir = dir()?;
    let read = fs::read_dir(&dir).map_err(|e| failed(&dir, e))?;
    let mut names: Vec<String> = read
        .filter_map(|entry| entry.ok()?.file_name().into_string().ok())
        .collect();
    names.sort();
    let mut list = Vec::new();
    // (One that does not answer in a second, as one that is not there, is not listed.)
    for name in names {
        let info = async { recv_msg(&mut open(&name, Hello::Info, None).await?, MAX_CTRL).await };
        if let Ok(Ok(attached)) = tokio::time::timeout(Duration::from_secs(1), info).await {
            list.push(SessionInfo { name, attached });
        }
    }
    Ok(list)
}

/// The text of a session's screen.
pub(crate) async fn screen(name: &str) -> Result<String> {
    recv_msg(&mut open(name, Hello::Screen, None).await?, MAX_CTRL).await
}

/// `koh hold NAME`: a session, on the socket that is its standard input (bound as `early`'s,
/// now NAME in that folder). It ends with its program, and takes its socket away first; or, if
/// it cannot start it, as it ends. (No other takes the socket away while this listens on it,
/// and so it is this session's.)
pub async fn hold(name: &str) -> Result<()> {
    let listener = std::io::stdin().as_fd().try_clone_to_owned();
    let listener = listener.map(std::os::unix::net::UnixListener::from);
    let listener = listener.and_then(|l| l.set_nonblocking(true).map(|()| l));
    let listener = listener.and_then(|l| Ok((l.local_addr()?, UnixListener::from_std(l)?)));
    let (addr, listener) =
        listener.map_err(|e| KohError::usage(format!("koh hold is koh serve's: {e}")))?;
    let path = addr.as_pathname().map(|early| early.with_file_name(name));
    let Some(path) = path.filter(|_| is_safe_name(name)) else {
        return Err(KohError::usage(
            "koh hold is koh serve's: no session's socket",
        ));
    };
    let held = run(listener, &path).await;
    if held.is_err() {
        let _ = fs::remove_file(&path);
    }
    held
}

async fn run(listener: UnixListener, path: &Path) -> Result<()> {
    let lost = |e: std::io::Error| KohError::failed(format!("a session's socket: {e}"));
    let (mut first, _) = listener.accept().await.map_err(lost)?;
    let Hello::Start(start) = recv_msg(&mut first, MAX_CTRL).await? else {
        return Err(KohError::usage("a session starts with its program"));
    };
    let Pty {
        mut child,
        master,
        mut output,
        writes,
    } = match spawn_pty(&start) {
        Ok(pty) => pty,
        Err(e) => {
            let _ = send_msg(&mut first, &Reply::from_err(&e), MAX_CTRL).await;
            return Err(e);
        }
    };
    let shared = Shared::new(start.size.cells(), master, writes);
    // (The emulator's answers are written apart from the reading, which a program that does not
    // read them would hold up; past 16 waiting they are dropped, as fux-vt drops past its bound.
    // So an answer may come after keys typed later than its question.)
    let (answers, mut answering) = tokio::sync::mpsc::channel::<Vec<u8>>(16);
    let answerer = tokio::spawn({
        let shared = shared.clone();
        async move {
            while let Some(answer) = answering.recv().await {
                if shared.writes.lock().await.write_all(&answer).await.is_err() {
                    break;
                }
            }
        }
    });
    // (Clients are taken and let go in a task of their own: however many come, the reading of
    // the program, its end and the bounds after it never wait on them. Those that ended are let
    // go before one more is taken; past `CLIENTS` at once, it is closed unheard. Stopped, it
    // gives back the clients attached, and lets the socket go.)
    let (stop, mut stopped) = tokio::sync::oneshot::channel::<()>();
    let taking = tokio::spawn({
        let shared = shared.clone();
        async move {
            let mut clients = JoinSet::new();
            clients.spawn({
                let shared = shared.clone();
                async move { attached(first.split(), start.size, shared).await }
            });
            loop {
                let accepted = tokio::select! {
                    biased;
                    _ = &mut stopped => return clients,
                    accepted = listener.accept() => accepted,
                };
                while clients.try_join_next().is_some() {}
                if let Ok((sock, _)) = accepted
                    && clients.len() < CLIENTS
                {
                    clients.spawn(client(sock, shared.clone()));
                }
            }
        }
    });
    let mut piece = vec![0; 8 << 10];
    while let Some(read) = output.next(child.wait(), &mut piece).await {
        let answer = shared.drawn(read);
        if !answer.is_empty() {
            let _ = answers.try_send(answer);
        }
    }
    answerer.abort();
    let code = child.wait().await.map_or(1, code_of);
    let _ = fs::remove_file(path);
    shared.end(code);
    let _ = stop.send(());
    // (Its name gone, each client attached has `LAST_SCREEN` to be sent the last screen and the
    // code.)
    if let Ok(mut clients) = taking.await {
        let sent = async { while clients.join_next().await.is_some() {} };
        let _ = tokio::time::timeout(LAST_SCREEN, sent).await;
    }
    Ok(())
}

/// How many connections a session serves at once at most (`koh serve`'s each), attached or not.
const CLIENTS: usize = 64;

/// How long a connection has to say what it wants: `koh serve` says it as it connects.
const HELLO_WAIT: Duration = Duration::from_secs(5);

/// How often the screen is resized at most: what is asked meanwhile, the last of it, waits.
const RESIZES: Duration = Duration::from_millis(50);

struct Shared {
    state: Mutex<State>,
    master: fs::File,
    writes: tokio::sync::Mutex<pipe::Sender>,
}

struct State {
    term: Term,
    /// What each attached client is to be sent.
    outs: BTreeMap<u64, Out>,
    next: u64,
    /// The program's exit code, once it has ended.
    ended: Option<i32>,
    /// The size last asked for the screen, while it waits (for `RESIZES` to pass since the screen
    /// was last resized, when).
    asked: Option<ViewSize>,
    resized: Option<Instant>,
}

/// What a client was last sent, its terminal's size (that it is drawn for; and the one it said
/// since, which waits for the next resize), and whether the program rang the bell since.
struct Out {
    sent: Frame,
    size: ViewSize,
    asked: Option<ViewSize>,
    bell: bool,
    wake: Arc<Notify>,
}

impl Shared {
    fn new((cols, rows): (usize, usize), master: fs::File, writes: pipe::Sender) -> Arc<Shared> {
        let mut term = Term::new(cols, rows);
        term.set_history_max(0);
        let state = State {
            term,
            outs: BTreeMap::new(),
            next: 0,
            ended: None,
            asked: None,
            resized: None,
        };
        Arc::new(Shared {
            state: Mutex::new(state),
            master,
            writes: tokio::sync::Mutex::new(writes),
        })
    }

    fn lock(&self) -> MutexGuard<'_, State> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// What the program drew, to the emulator, each client woken: its answers to the program.
    fn drawn(&self, bytes: &[u8]) -> Vec<u8> {
        let mut state = self.lock();
        state.term.feed(bytes);
        let out = state.term.take(0);
        let bell = out.bell;
        for out in state.outs.values_mut() {
            out.bell |= bell;
            out.wake.notify_one();
        }
        out.reply
    }

    /// Client `id`'s terminal is `size` now, if it was not: it is drawn for that, and the screen
    /// is made that size (the last asked wins), both at most once each `RESIZES`.
    fn resize(self: &Arc<Self>, id: u64, size: ViewSize) {
        let mut state = self.lock();
        let Some(out) = state.outs.get_mut(&id) else {
            return;
        };
        if out.asked.unwrap_or(out.size) == size {
            return;
        }
        out.asked = Some(size);
        self.soon(state, size);
    }

    /// The screen asked to be `size`: what was asked applied (`resized`) now, if `RESIZES` has
    /// passed since it last was, or then.
    fn soon(self: &Arc<Self>, mut state: MutexGuard<'_, State>, size: ViewSize) {
        if state.asked.replace(size).is_some() {
            return;
        }
        let due = |at: Instant| (at + RESIZES).saturating_duration_since(Instant::now());
        let wait = state.resized.map_or(Duration::ZERO, due);
        if wait.is_zero() {
            return self.resized(&mut state);
        }
        drop(state);
        let shared = self.clone();
        tokio::spawn(async move {
            tokio::time::sleep(wait).await;
            shared.resized(&mut shared.lock());
        });
    }

    /// The screen made the cells last asked for if it is not, and then the pty told that size,
    /// pixels too; each client drawn for the size it said last; and woken once if either changed
    /// its cells.
    fn resized(&self, state: &mut State) {
        state.resized = Some(Instant::now());
        let asked = state.asked.take();
        let shown = (state.term.shown().cols(), state.term.shown().rows());
        let screen = asked.map(ViewSize::cells).filter(|&cells| cells != shown);
        if let Some((cols, rows)) = screen {
            state.term.resize(cols, rows, None);
        }
        if let Some(size) = asked {
            // (A pty that takes no size is one whose program has gone: nothing is to be told.)
            let _ = fuxix::set_winsize(&self.master, size.tty());
        }
        for out in state.outs.values_mut() {
            // (Each client's size is taken, whatever the screen did.)
            let size = out.asked.take();
            let other = size
                .is_some_and(|size| std::mem::replace(&mut out.size, size).cells() != size.cells());
            if other || screen.is_some() {
                out.wake.notify_one();
            }
        }
    }

    /// A client attached at `size`, which is the screen's from now (once `RESIZES` has passed since
    /// the last resize): it is sent all of it first, drawn for its size from the start.
    fn attach(self: &Arc<Self>, size: ViewSize) -> (u64, Arc<Notify>) {
        let mut state = self.lock();
        let (id, wake) = (state.next, Arc::new(Notify::new()));
        // (A u64 of attaches is never all taken: wrapping is no overflow check that could panic.)
        state.next = state.next.wrapping_add(1);
        let out = Out {
            sent: Frame::default(),
            size,
            asked: None,
            bell: false,
            wake: wake.clone(),
        };
        state.outs.insert(id, out);
        self.soon(state, size);
        (id, wake)
    }

    /// What client `id` is to be sent now, and the program's code if it has ended; none if it is
    /// not attached.
    fn take(&self, id: u64) -> Option<(Vec<u8>, Option<i32>)> {
        let mut state = self.lock();
        let State {
            term, outs, ended, ..
        } = &mut *state;
        let out = outs.get_mut(&id)?;
        let mut frame = term.frame(&mut out.sent, out.size.cells());
        if std::mem::take(&mut out.bell) {
            frame.push(0x07);
        }
        Some((frame, *ended))
    }

    fn end(&self, code: i32) {
        let mut state = self.lock();
        state.ended = Some(code);
        state.outs.values().for_each(|out| out.wake.notify_one());
    }
}

/// A client of the session: one of `koh serve`'s connections, which says first what it wants.
async fn client(mut sock: UnixStream, shared: Arc<Shared>) {
    let hello = tokio::time::timeout(HELLO_WAIT, recv_msg(&mut sock, MAX_CTRL)).await;
    let Ok(Ok(hello)) = hello else { return };
    match hello {
        // (A session is started once, by the connection it begins with.)
        Hello::Start(_) | Hello::Bytes(_) => {}
        Hello::Frames(size) => attached(sock.split(), size, shared).await,
        Hello::Screen => {
            let screen = {
                let state = shared.lock();
                let alt = state.term.shown().is_alt();
                fux_vt::files::text(&state.term, alt).unwrap_or_default()
            };
            // (A screen too long to send is refused: it is not said yes to and then not sent.)
            let screen = encode(&screen, MAX_CTRL).map_err(|e| {
                KohError::failed(format!("the screen's text is too long: {}", e.message))
            });
            let reply = screen.as_ref().map_or_else(Reply::from_err, |_| Reply::Ok);
            if send_msg(&mut sock, &reply, MAX_CTRL).await.is_ok()
                && let Ok(screen) = screen
            {
                let _ = send_framed(&mut sock, &screen).await;
            }
        }
        Hello::Info => {
            let attached = u32::try_from(shared.lock().outs.len()).unwrap_or(u32::MAX);
            let _ = send_msg(&mut sock, &Reply::Ok, MAX_CTRL).await;
            let _ = send_msg(&mut sock, &attached, MAX_CTRL).await;
        }
    }
}

/// A client attached, its terminal that `size`: sent what the screen is, and then what differs
/// as it takes it, and the program's code at its end; what it types is the program's.
async fn attached(
    (mut from, mut to): (impl AsyncRead + Unpin, impl AsyncWrite + Unpin),
    size: ViewSize,
    shared: Arc<Shared>,
) {
    if send_msg(&mut to, &Reply::Ok, MAX_CTRL).await.is_err() {
        return;
    }
    let (id, wake) = shared.attach(size);
    let drawn = async {
        // (Taken again when woken by a change since the last take, not because one was sent. Once
        // the program has ended, taken until empty (a resize may come as one is sent), then Exit.)
        while let Some((bytes, ended)) = shared.take(id) {
            for piece in bytes.chunks(VIEW_CHUNK) {
                send_msg(&mut to, &ViewOutput::Bytes(piece), VIEW_FRAME).await?;
            }
            match ended {
                Some(code) if bytes.is_empty() => {
                    return send_msg(&mut to, &ViewOutput::<&[u8]>::Exit(code), VIEW_FRAME).await;
                }
                Some(_) => {}
                None => wake.notified().await,
            }
        }
        Ok(())
    };
    // (What is typed once the program has ended is dropped: this client is still to be sent the
    // last of it.)
    let typed = async {
        while let Ok(input) = recv_msg(&mut from, VIEW_FRAME).await {
            match input {
                ViewInput::Bytes(bytes) => {
                    let _ = shared.writes.lock().await.write_all(&bytes).await;
                }
                ViewInput::Resize(size) => shared.resize(id, size),
            }
        }
    };
    tokio::select! {
        _ = drawn => {}
        () = typed => {}
    }
    shared.lock().outs.remove(&id);
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::proto::{decode, encode};
    use crate::pty::TAIL;
    use std::io::{Read as _, Write as _};
    use tokio::io::AsyncReadExt as _;

    /// A new folder of the temporary folder's, short enough for sockets; gone when dropped.
    struct Scratch(PathBuf);

    impl Scratch {
        fn new(tag: &str) -> Self {
            let dir = std::env::temp_dir().join(format!("koh-{tag}-{}", std::process::id()));
            let _ = fs::remove_dir_all(&dir);
            fs::create_dir(&dir).unwrap();
            Self(dir)
        }
    }

    impl Drop for Scratch {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    #[test]
    fn a_session_of_an_older_koh_takes_no_attach_of_this_one_and_this_one_none_of_its() {
        // What koh 0.20 says and reads on a session's socket.
        #[derive(Serialize, Deserialize)]
        enum Old {
            Start(Start),
            Attach(ViewSize),
            Screen,
            Info,
        }
        let said = |hello: &Hello| encode(hello, MAX_CTRL).unwrap().split_off(4);
        let old = |hello: &Old| encode(hello, MAX_CTRL).unwrap().split_off(4);
        assert!(decode::<Old>(&said(&Hello::Frames(size(80, 24))), MAX_CTRL).is_err());
        let attach = decode::<Hello>(&old(&Old::Attach(size(80, 24))), MAX_CTRL);
        assert!(matches!(attach, Ok(Hello::Bytes(_))));
        // (What else they say is said alike.)
        assert_eq!(said(&Hello::Screen), old(&Old::Screen));
        assert_eq!(said(&Hello::Info), old(&Old::Info));
    }

    /// A session's state with no program: an 80x24 screen, and no pty but a pipe's end, which
    /// takes no size.
    fn shared() -> Arc<Shared> {
        let (writes, _) = pipe::pipe().unwrap();
        let master = fs::File::from(OwnedFd::from(std::io::pipe().unwrap().1));
        Shared::new((80, 24), master, writes)
    }

    fn size(cols: u16, rows: u16) -> ViewSize {
        let (xpixel, ypixel) = (0, 0);
        ViewSize {
            cols,
            rows,
            xpixel,
            ypixel,
        }
    }

    #[tokio::test]
    async fn a_size_a_terminal_has_already_draws_nothing_anew_and_sizes_are_applied_at_most_so_often()
     {
        let shared = shared();
        let shown = || {
            let state = shared.lock();
            (state.term.shown().cols(), state.term.shown().rows())
        };
        let (one, _) = shared.attach(size(80, 24));
        let (two, _) = shared.attach(size(100, 30));
        tokio::time::sleep(RESIZES * 3).await;
        assert_eq!(shown(), (100, 30));
        for id in [one, two] {
            assert!(!shared.take(id).unwrap().0.is_empty());
        }
        // Each says its size a thousand times as it is: nothing is drawn anew, nothing resized.
        for _ in 0..1000 {
            shared.resize(one, size(80, 24));
            shared.resize(two, size(100, 30));
        }
        assert_eq!(shown(), (100, 30));
        tokio::time::sleep(RESIZES * 3).await;
        for id in [one, two] {
            assert!(shared.take(id).unwrap().0.is_empty());
        }
        // A storm of sizes: the screen is resized at once, then once more when `RESIZES` has
        // passed, to the last.
        for n in 0..1000 {
            shared.resize(one, size(50 + n % 7, 20));
        }
        assert_eq!(shown(), (50, 20));
        tokio::time::sleep(RESIZES * 3).await;
        assert_eq!(shown(), (50 + 999 % 7, 20));
    }

    #[tokio::test(start_paused = true)]
    async fn a_terminal_that_says_two_sizes_by_turns_is_drawn_anew_at_most_so_often() {
        let shared = shared();
        let _ = shared.drawn(b"TOP\r\n");
        let (id, _) = shared.attach(size(80, 24));
        let (two, _) = shared.attach(size(80, 24));
        assert!(
            shared.take(id).unwrap().0.starts_with(b"\x1b[?2026h")
                && shared.take(id).unwrap().0.is_empty()
        );
        // Two sizes by turns, a thousand times over three seconds, as the program draws and the
        // frames are taken: the top row, which never changes, is drawn anew no more often than
        // sizes are applied, for the one that says them and for the other.
        let mut full = [0; 2];
        for n in 0..1000u16 {
            shared.resize(id, size(80 - n % 2 * 20, 24 - n % 2 * 4));
            let _ = shared.drawn(b"x");
            for (full, id) in full.iter_mut().zip([id, two]) {
                let (frame, _) = shared.take(id).unwrap();
                *full += usize::from(frame.windows(3).any(|top| top == b"TOP"));
            }
            tokio::time::sleep(Duration::from_millis(3)).await;
        }
        let most = (Duration::from_secs(3).as_millis() / RESIZES.as_millis()) as usize + 2;
        assert!(
            full.iter().all(|full| (10..=most).contains(full)),
            "{full:?} of {most}"
        );
    }

    #[tokio::test(start_paused = true)]
    async fn a_resize_of_a_viewers_cells_and_the_screens_wakes_it_once() {
        let shared = shared();
        let (id, wake) = shared.attach(size(80, 24));
        tokio::time::sleep(Duration::from_millis(100)).await;
        // Two waiting on its wake before it says new cells, which the screen is made too: one
        // of them is woken, not both. (Both wait first: a wake with none waiting is kept as one.)
        let mut waits = [wake.notified(), wake.notified()].map(Box::pin);
        for wait in &mut waits {
            assert!(!wait.as_mut().enable());
        }
        shared.resize(id, size(100, 30));
        assert_eq!(shared.lock().term.shown().cols(), 100);
        let mut cx = std::task::Context::from_waker(std::task::Waker::noop());
        let woken = waits
            .iter_mut()
            .map(|wait| wait.as_mut().poll(&mut cx).is_ready())
            .filter(|&ready| ready)
            .count();
        assert_eq!(woken, 1);
    }

    #[tokio::test(start_paused = true)]
    async fn sizes_asked_within_50_ms_of_a_resize_are_applied_50_ms_after_it_the_last_of_them() {
        let shared = shared();
        let shown = || {
            let state = shared.lock();
            (state.term.shown().cols(), state.term.shown().rows())
        };
        let (id, _) = shared.attach(size(80, 24));
        tokio::time::sleep(Duration::from_millis(100)).await;
        shared.resize(id, size(90, 24));
        assert_eq!(shown(), (90, 24));
        shared.resize(id, size(70, 20));
        shared.resize(id, size(60, 18));
        tokio::task::yield_now().await;
        tokio::time::sleep(Duration::from_millis(49)).await;
        tokio::task::yield_now().await;
        assert_eq!(shown(), (90, 24));
        tokio::time::sleep(Duration::from_millis(1)).await;
        tokio::task::yield_now().await;
        assert_eq!(shown(), (60, 18));
    }

    #[tokio::test(start_paused = true)]
    async fn the_same_cells_in_other_pixels_reach_the_pty_and_draw_nothing_anew() {
        // Attached at 80x24 in pixels A, then the same cells in pixels B: the program's pty is
        // told B; the screen, the same, is drawn nothing anew.
        let a = ViewSize {
            xpixel: 800,
            ypixel: 480,
            ..size(80, 24)
        };
        let (master, slave) = fuxix::pty(a.tty()).unwrap();
        let (writes, _) = pipe::pipe().unwrap();
        let shared = Shared::new((80, 24), master, writes);
        let (id, wake) = shared.attach(a);
        assert!(!shared.take(id).unwrap().0.is_empty());
        tokio::time::sleep(RESIZES * 2).await;
        assert_eq!(fuxix::winsize(&slave).unwrap(), a.tty());
        let b = ViewSize {
            xpixel: 1600,
            ypixel: 960,
            ..a
        };
        shared.resize(id, b);
        tokio::time::sleep(RESIZES * 2).await;
        assert_eq!(fuxix::winsize(&slave).unwrap(), b.tty());
        assert!(shared.take(id).unwrap().0.is_empty());
        let woken = tokio::time::timeout(Duration::from_millis(1), wake.notified()).await;
        assert!(woken.is_err(), "a viewer was woken for pixels alone");
    }

    #[test]
    fn a_sockets_path_too_long_for_one_says_what_to_do() {
        let long = PathBuf::from("/x".repeat(SUN_PATH / 2));
        let refused = short(long).unwrap_err().message;
        assert!(refused.contains("set XDG_RUNTIME_DIR"), "{refused}");
        assert!(short("/run/user/1/koh/sessions/a".into()).is_ok());
    }

    #[test]
    fn what_connects_to_a_new_session_is_behind_the_connection_that_starts_it() {
        // One connects to the session's name as soon as it can, over and over; what the new
        // session's listener takes first is still always the connection made with it.
        let scratch = Scratch::new("reserve");
        let path = scratch.0.join("s");
        for _ in 0..200 {
            let racing = std::thread::spawn({
                let path = path.clone();
                move || {
                    loop {
                        if let Ok(mut sock) = std::os::unix::net::UnixStream::connect(&path) {
                            sock.write_all(b"o").unwrap();
                            return sock;
                        }
                    }
                }
            });
            let (listener, mut creator) = reserve("s", &path).unwrap();
            creator.write_all(b"c").unwrap();
            let (mut first, _) = listener.accept().unwrap();
            let mut said = [0];
            first.read_exact(&mut said).unwrap();
            assert_eq!(&said, b"c");
            drop(racing.join().unwrap());
            fs::remove_file(&path).unwrap();
        }
    }

    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn a_session_that_takes_no_connections_is_busy_and_not_waited_for() {
        // A session whose queue of connections is full, and that takes none from it: starting
        // one of that name says it is busy, at once, and leaves its socket be.
        let scratch = Scratch::new("busy");
        let path = scratch.0.join("full");
        let socket = tokio::net::UnixSocket::new_stream().unwrap();
        socket.bind(&path).unwrap();
        let _listener = socket.listen(0).unwrap();
        let mut queued = Vec::new();
        let full = loop {
            match UnixStream::connect(&path).await {
                Ok(sock) => queued.push(sock),
                Err(e) => break e,
            }
        };
        assert_eq!(full.kind(), ErrorKind::WouldBlock);
        let asks = Connect {
            size: ViewSize {
                cols: 80,
                rows: 24,
                xpixel: 0,
                ypixel: 0,
            },
            term: String::new(),
            argv: vec!["true".into()],
            cwd: None,
            session: Some("full".into()),
            create: true,
        };
        let begun = tokio::task::spawn(async move {
            let begun = begin("full", &path, (asks, "/bin/sh")).await;
            (begun.map(|_| ()).map_err(|e| e.code), path)
        });
        let begun = tokio::time::timeout(Duration::from_secs(10), begun).await;
        let (begun, path) = begun
            .expect("waited for a session that takes nothing")
            .unwrap();
        assert_eq!(begun, Err(Exit::BUSY));
        assert!(path.exists());
    }

    /// What a session at `path` running `script` sends its first client: the program's code, and
    /// the text of its last screen. `begun` is called once it has said yes.
    async fn ended(path: &Path, script: &str, begun: impl FnOnce()) -> (i32, String) {
        let listener = UnixListener::bind(path).unwrap();
        let mut sock = UnixStream::connect(path).await.unwrap();
        let asked = Connect {
            size: size(80, 24),
            term: String::new(),
            argv: ["sh", "-c", script].map(String::from).into(),
            cwd: None,
            session: None,
            create: true,
        };
        let start = Start::of(asked, "/bin/sh").unwrap();
        send_msg(&mut sock, &Hello::Start(start), MAX_CTRL)
            .await
            .unwrap();
        let held = tokio::spawn({
            let path = path.to_path_buf();
            async move { run(listener, &path).await }
        });
        let reply = recv_msg::<Reply>(&mut sock, MAX_CTRL).await.unwrap();
        reply.into_result().unwrap();
        begun();
        let mut term = Term::new(80, 24);
        let code = loop {
            match recv_msg::<ViewOutput>(&mut sock, VIEW_FRAME).await.unwrap() {
                ViewOutput::Bytes(bytes) => term.feed(&bytes),
                ViewOutput::Exit(code) => break code,
            }
        };
        held.await.unwrap().unwrap();
        (code, fux_vt::files::render(&term, false).unwrap().screen)
    }

    #[tokio::test]
    async fn what_a_program_writes_as_it_ends_is_its_sessions_last_screen() {
        // A program that writes its last screen and ends at once: each time, its client is sent
        // all of it, then its code.
        let scratch = Scratch::new("last");
        let path = scratch.0.join("s");
        let runs = async {
            let mut lost = 0;
            for _ in 0..RUNS {
                let (code, screen) = ended(&path, "printf the-last-screen; exit 3", || {}).await;
                assert_eq!(code, 3);
                lost += usize::from(!screen.starts_with("the-last-screen"));
            }
            lost
        };
        let lost = tokio::time::timeout(Duration::from_secs(120), runs).await;
        assert_eq!(lost.ok(), Some(0), "of {RUNS} last screens");
        // One that leaves the pty open in what it started, which writes nothing, while more
        // connect to the session, silent, than it serves, and then more over and over: it never
        // holds more than it serves, serves one again once those are gone, and ends, its last
        // screen sent. (It ends once that is seen, `go`. On Linux the pty stays open, and the
        // deadline ends the session.)
        let group = scratch.0.join("group");
        let group = group.to_str().unwrap();
        let go = scratch.0.join("go");
        let held = format!("echo $$ > '{group}'; trap '' HUP; sleep 30 &");
        let wait = format!("while [ ! -e '{}' ]; do sleep 0.01; done", go.display());
        let script = format!("{held} {wait}; printf the-last-screen; exit 3");
        let done = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let mut knocks = None;
        let knock = || {
            let (path, done, go) = (path.clone(), done.clone(), go.clone());
            knocks = Some(std::thread::spawn(move || {
                let connect = || std::os::unix::net::UnixStream::connect(&path);
                let held: Vec<_> = (0..CLIENTS + 36).filter_map(|_| connect().ok()).collect();
                std::thread::sleep(Duration::from_millis(200));
                drop(held);
                let asked = encode(&Hello::Info, MAX_CTRL).unwrap();
                let ask = || {
                    let Ok(mut sock) = connect() else {
                        return false;
                    };
                    sock.set_read_timeout(Some(Duration::from_secs(1))).unwrap();
                    let mut reply = [0; 5];
                    let ok = sock
                        .write_all(&asked)
                        .and_then(|()| sock.read_exact(&mut reply));
                    let ok = ok.ok().map(|()| decode::<Reply>(&reply[4..], MAX_CTRL));
                    matches!(ok, Some(Ok(Reply::Ok)))
                };
                let answered = (0..200).any(|_| {
                    let served = ask();
                    if !served {
                        std::thread::sleep(Duration::from_millis(10));
                    }
                    served
                });
                fs::write(&go, "").unwrap();
                while !done.load(std::sync::atomic::Ordering::Relaxed) {
                    if connect().is_err() {
                        std::thread::sleep(Duration::from_millis(1));
                    }
                }
                answered
            }));
        };
        let most = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let tasks = tokio::spawn({
            let most = most.clone();
            async move {
                loop {
                    let alive = tokio::runtime::Handle::current()
                        .metrics()
                        .num_alive_tasks();
                    most.fetch_max(alive, std::sync::atomic::Ordering::Relaxed);
                    tokio::time::sleep(Duration::from_millis(1)).await;
                }
            }
        });
        let begun = Instant::now();
        let quiet = tokio::time::timeout(Duration::from_secs(10), ended(&path, &script, knock));
        let quiet = quiet.await;
        let took = begun.elapsed();
        tasks.abort();
        done.store(true, std::sync::atomic::Ordering::Relaxed);
        let answered = knocks.expect("the session said yes").join().unwrap();
        let killed = |group: &str| {
            let mut pid = String::new();
            fuxix::open_regular(group)
                .unwrap()
                .read_to_string(&mut pid)
                .unwrap();
            let pid: i32 = pid.trim().parse().unwrap();
            // (Gone already, if it ended as its pty was closed.)
            let _ = fuxix::signal_to(-pid, 9);
        };
        killed(group);
        let (code, screen) = quiet.expect("a session ended within 10 s of its program");
        // (Elsewhere, the pty may be closed at once: see `Output`.)
        assert!(took >= TAIL || !cfg!(target_os = "linux"), "{took:?}");
        assert!(
            code == 3 && screen.starts_with("the-last-screen"),
            "{code} {screen:?}"
        );
        // (Its clients, and a few of its own and the test's.)
        let most = most.load(std::sync::atomic::Ordering::Relaxed);
        assert!(most <= CLIENTS + 8, "{most} tasks at once");
        assert!(answered, "served none once the silent were gone");
        // And one that leaves what floods the pty: it ends too.
        let script =
            format!("echo $$ > '{group}'; trap '' HUP; yes & printf the-last-screen; exit 3");
        let flooded =
            tokio::time::timeout(Duration::from_secs(60), ended(&path, &script, || {})).await;
        killed(group);
        assert_eq!(flooded.map(|(code, _)| code).ok(), Some(3));
    }

    /// How many times a program that ends at once is run in a session.
    const RUNS: usize = 200;

    /// What a client attached to `shared` is sent after the frame it is sent first, which is held
    /// (its connection holds 16 bytes, and that frame is more) while `meanwhile` is done.
    async fn after_a_held_frame(shared: Arc<Shared>, meanwhile: impl FnOnce()) -> ViewOutput {
        let (sock, mut peer) = tokio::io::duplex(16);
        tokio::spawn(attached(tokio::io::split(sock), size(80, 24), shared));
        recv_msg::<Reply>(&mut peer, MAX_CTRL).await.unwrap();
        // (Its length being sent, the frame was taken.)
        let mut length = [0; 4];
        peer.read_exact(&mut length).await.unwrap();
        let length = u32::from_be_bytes(length) as usize;
        assert!(length > 16, "a frame of {length} bytes is not held");
        meanwhile();
        peer.read_exact(&mut vec![0; length]).await.unwrap();
        let next = recv_msg::<ViewOutput>(&mut peer, VIEW_FRAME);
        let next = tokio::time::timeout(Duration::from_secs(10), next).await;
        next.expect("nothing was sent after it").unwrap()
    }

    #[tokio::test]
    async fn what_changes_while_a_client_is_sent_a_frame_is_sent_it_next() {
        let shared = shared();
        let marked = || drop(shared.drawn(b"MARK"));
        let next = after_a_held_frame(shared.clone(), marked).await;
        let marked = matches!(&next, ViewOutput::Bytes(b) if b.windows(4).any(|b| b == b"MARK"));
        assert!(marked, "the mark was not sent");
    }

    #[tokio::test]
    async fn a_resize_while_the_last_frame_is_sent_is_drawn_before_the_code() {
        let shared = shared();
        shared.end(3);
        let resized = || {
            shared.resize(0, size(100, 30));
            shared.resized(&mut shared.lock());
        };
        let next = after_a_held_frame(shared.clone(), resized).await;
        assert!(
            matches!(next, ViewOutput::Bytes(b) if !b.is_empty()),
            "no resized frame"
        );
    }

    #[tokio::test]
    async fn a_screen_too_long_to_send_is_refused_and_not_said_yes_to() {
        // A cluster of three that is five bytes, in each cell of the largest screen: its text is
        // more than a message holds.
        let (writes, _) = pipe::pipe().unwrap();
        let master = fs::File::from(OwnedFd::from(std::io::pipe().unwrap().1));
        let shared = Shared::new((500, 500), master, writes);
        let _ = shared.drawn("a\u{301}\u{302}".repeat(500 * 500).as_bytes());
        let (sock, mut peer) = UnixStream::pair().unwrap();
        let served = tokio::spawn(client(sock, shared));
        send_msg(&mut peer, &Hello::Screen, MAX_CTRL).await.unwrap();
        let reply = recv_msg::<Reply>(&mut peer, MAX_CTRL).await.unwrap();
        assert!(matches!(reply, Reply::Err { code: 1, .. }), "{reply:?}");
        served.await.unwrap();
        let mut rest = Vec::new();
        peer.read_to_end(&mut rest).await.unwrap();
        assert!(rest.is_empty(), "{} bytes after the refusal", rest.len());
    }

    #[tokio::test(start_paused = true)]
    async fn a_connection_that_says_nothing_is_let_go() {
        let (sock, _silent) = UnixStream::pair().unwrap();
        let served = tokio::time::timeout(HELLO_WAIT * 2, client(sock, shared())).await;
        assert!(served.is_ok(), "waited on a connection that says nothing");
    }
}
