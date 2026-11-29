//! Named sessions, as mosh has them. A session is a process of its own, `koh hold NAME` (this
//! binary), which owns the pty, the program and an emulator of its screen (`fux-vt`). It is no
//! child that dies with `koh serve`: it leads a process session of its own, and lives on when
//! `koh serve` stops or restarts (under systemd, with `KillMode=process`). `koh serve` reaches it
//! through a Unix socket named by the session, in a folder only its user can enter; the socket
//! goes when the program ends, and the session with it.
//!
//! On each attach the session sends its client a full redraw from the emulator, and then the
//! program's bytes as they come. A client whose backlog grows past `BACKLOG` has it dropped, and
//! gets a fresh redraw when it takes more. Any number of clients may be attached at once.

use std::collections::BTreeMap;
use std::fmt::Write as _;
use std::fs::{self, DirBuilder};
use std::io::ErrorKind;
use std::os::fd::{AsFd as _, OwnedFd};
use std::os::unix::fs::{DirBuilderExt as _, MetadataExt as _, PermissionsExt as _};
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::Duration;

use fux_vt::Term;
use iroh::endpoint::{RecvStream, SendStream};
use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};
use tokio::io::{AsyncRead, AsyncReadExt as _, AsyncWrite, AsyncWriteExt as _};
use tokio::net::unix::pipe;
use tokio::net::{UnixListener, UnixStream};
use tokio::sync::Notify;
use tokio::task::JoinSet;

use crate::proto::{
    Connect, MAX_CTRL, Reply, SessionInfo, VIEW_FRAME, ViewInput, ViewOutput, ViewSize, decode,
    encode, send_msg,
};
use crate::server::{Pty, Start, code_of, spawn_pty};
use crate::{Exit, KohError, Result, is_safe_name};

/// The most bytes a client may be behind by: past that what it has not taken is dropped, and it
/// is sent a redraw in its place.
const BACKLOG: usize = 1 << 20;

/// What `koh serve` says first on a session's socket. A session answers each with a `Reply`;
/// after `Start` and `Attach`, the stream is a terminal's (`ViewOutput` against `ViewInput`).
#[derive(Serialize, Deserialize)]
enum Hello {
    /// The program to run: the first word on a new session's socket.
    Start(Start),
    Attach(ViewSize),
    /// The screen's text, a `String`.
    Screen,
    /// How many clients are attached, a `u32`.
    Info,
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
const SUN_PATH: usize = if cfg!(target_os = "linux") { 108 } else { 104 };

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

async fn put<T: Serialize>(
    to: &mut (impl AsyncWrite + Unpin),
    value: &T,
    max: usize,
) -> Result<()> {
    let body = encode(value, max)?;
    let length = u32::try_from(body.len()).unwrap_or(u32::MAX).to_be_bytes();
    let written = to.write_all(&[&length[..], &body].concat()).await;
    written.map_err(|e| KohError::unreachable(format!("a session's socket: {e}")))
}

async fn get<T: DeserializeOwned>(from: &mut (impl AsyncRead + Unpin), max: usize) -> Result<T> {
    let lost = |e: std::io::Error| KohError::unreachable(format!("a session's socket: {e}"));
    let mut length = [0; 4];
    from.read_exact(&mut length).await.map_err(lost)?;
    let length = usize::try_from(u32::from_be_bytes(length)).unwrap_or(usize::MAX);
    if length > max {
        return Err(KohError::failed("a session's message is over its bound"));
    }
    let mut body = vec![0; length];
    from.read_exact(&mut body).await.map_err(lost)?;
    decode(&body, max)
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
    put(&mut sock, &hello, MAX_CTRL).await?;
    get::<Reply>(&mut sock, MAX_CTRL).await?.into_result()?;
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
    // (On Linux the binary that runs, which may have been replaced by an upgrade since.)
    #[cfg(target_os = "linux")]
    let exe = PathBuf::from("/proc/self/exe");
    #[cfg(not(target_os = "linux"))]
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
    let sock = open(
        name,
        Hello::Attach(size),
        asked.create.then_some((asked, shell)),
    )
    .await?;
    send_msg(send, &Reply::Ok, MAX_CTRL).await?;
    let (mut from, mut to) = sock.into_split();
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
    for name in names {
        if let Ok(mut sock) = open(&name, Hello::Info, None).await
            && let Ok(attached) = get(&mut sock, MAX_CTRL).await
        {
            list.push(SessionInfo { name, attached });
        }
    }
    Ok(list)
}

/// The text of a session's screen.
pub(crate) async fn screen(name: &str) -> Result<String> {
    get(&mut open(name, Hello::Screen, None).await?, MAX_CTRL).await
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
    let held = run(&listener, &path).await;
    if held.is_err() {
        let _ = fs::remove_file(&path);
    }
    held
}

async fn run(listener: &UnixListener, path: &Path) -> Result<()> {
    let lost = |e: std::io::Error| KohError::failed(format!("a session's socket: {e}"));
    let (mut first, _) = listener.accept().await.map_err(lost)?;
    let Hello::Start(start) = get(&mut first, MAX_CTRL).await? else {
        return Err(KohError::usage("a session starts with its program"));
    };
    let Pty {
        mut child,
        master,
        slave,
        mut reads,
        writes,
    } = match spawn_pty(&start) {
        Ok(pty) => pty,
        Err(e) => {
            let _ = put(&mut first, &Reply::from_err(&e), MAX_CTRL).await;
            return Err(e);
        }
    };
    let tty = start.size.tty();
    let mut term = Term::new(tty.cols.into(), tty.rows.into());
    term.set_history_max(0);
    let shared = Arc::new(Shared {
        state: Mutex::new(State {
            term,
            outs: BTreeMap::new(),
            next: 0,
            ended: None,
        }),
        master,
        writes: tokio::sync::Mutex::new(writes),
    });
    let mut clients = JoinSet::new();
    clients.spawn(client(
        first,
        Some(Hello::Attach(start.size)),
        shared.clone(),
    ));
    let mut piece = vec![0; 8 << 10];
    loop {
        let read = tokio::select! {
            biased;
            accepted = listener.accept() => {
                if let Ok((sock, _)) = accepted {
                    clients.spawn(client(sock, None, shared.clone()));
                }
                continue;
            }
            Some(_) = clients.join_next() => continue,
            read = reads.read(&mut piece) => read,
            // (Once the program has ended, what it drew last is all there to be read.)
            _ = child.wait() => reads.try_read(&mut piece),
        };
        let Ok(n @ 1..) = read else { break };
        shared.drawn(piece.get(..n).unwrap_or_default());
    }
    let code = child.wait().await.map_or(1, code_of);
    let _ = fs::remove_file(path);
    shared.end(code);
    drop(slave);
    // (Each client has two seconds to be sent the last of it.)
    let sent = async { while clients.join_next().await.is_some() {} };
    let _ = tokio::time::timeout(Duration::from_secs(2), sent).await;
    Ok(())
}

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
}

/// What a client is to be sent: a redraw, or the bytes since the last it took.
struct Out {
    bytes: Vec<u8>,
    redraw: bool,
    wake: Arc<Notify>,
}

impl Shared {
    fn lock(&self) -> MutexGuard<'_, State> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// What the program drew: to the emulator, and to each client.
    fn drawn(&self, bytes: &[u8]) {
        let mut state = self.lock();
        state.term.feed(bytes);
        // (What the emulator would answer is dropped: the terminals attached answer themselves.)
        drop(state.term.take(0));
        for out in state.outs.values_mut() {
            if out.redraw {
            } else if out.bytes.len() + bytes.len() > BACKLOG {
                (out.bytes, out.redraw) = (Vec::new(), true);
            } else {
                out.bytes.extend_from_slice(bytes);
            }
            out.wake.notify_one();
        }
    }

    fn resize(&self, size: ViewSize) {
        let tty = size.tty();
        let mut state = self.lock();
        let (cols, rows) = (tty.cols.into(), tty.rows.into());
        let shown = state.term.shown();
        if (shown.cols, shown.rows) != (cols, rows) {
            state.term.resize(cols, rows);
            let _ = fuxix::set_winsize(&self.master, tty);
        }
    }

    /// A client attached at `size`, which is the screen's from now: it is sent a redraw first.
    fn attach(&self, size: ViewSize) -> (u64, Arc<Notify>) {
        self.resize(size);
        let mut state = self.lock();
        let (id, wake) = (state.next, Arc::new(Notify::new()));
        state.next += 1;
        let out = Out {
            bytes: Vec::new(),
            redraw: true,
            wake: wake.clone(),
        };
        state.outs.insert(id, out);
        (id, wake)
    }

    /// What client `id` is to be sent now, and the program's code if it has ended.
    fn take(&self, id: u64) -> (Vec<u8>, Option<i32>) {
        let mut state = self.lock();
        let State {
            term, outs, ended, ..
        } = &mut *state;
        match outs.get_mut(&id) {
            Some(out) if out.redraw => {
                out.redraw = false;
                (redraw(term), None)
            }
            Some(out) => (std::mem::take(&mut out.bytes), *ended),
            None => (Vec::new(), Some(1)),
        }
    }

    fn end(&self, code: i32) {
        let mut state = self.lock();
        state.ended = Some(code);
        state.outs.values().for_each(|out| out.wake.notify_one());
    }
}

/// A client of the session: one of `koh serve`'s connections, which says first what it wants.
async fn client(sock: UnixStream, hello: Option<Hello>, shared: Arc<Shared>) {
    let (mut from, mut to) = sock.into_split();
    let hello = match hello {
        Some(hello) => hello,
        None => match get(&mut from, MAX_CTRL).await {
            Ok(hello) => hello,
            Err(_) => return,
        },
    };
    let size = match hello {
        // (A session is started once, by the connection it begins with.)
        Hello::Start(_) => return,
        Hello::Attach(size) => size,
        Hello::Screen => {
            let screen = {
                let state = shared.lock();
                let alt = state.term.shown().is_alt();
                let files = fux_vt::files::render(&state.term, alt);
                files.map(|files| files.screen).unwrap_or_default()
            };
            let _ = put(&mut to, &Reply::Ok, MAX_CTRL).await;
            let _ = put(&mut to, &screen, MAX_CTRL).await;
            return;
        }
        Hello::Info => {
            let attached = u32::try_from(shared.lock().outs.len()).unwrap_or(u32::MAX);
            let _ = put(&mut to, &Reply::Ok, MAX_CTRL).await;
            let _ = put(&mut to, &attached, MAX_CTRL).await;
            return;
        }
    };
    if put(&mut to, &Reply::Ok, MAX_CTRL).await.is_err() {
        return;
    }
    let (id, wake) = shared.attach(size);
    let drawn = async {
        loop {
            let (bytes, ended) = shared.take(id);
            if !bytes.is_empty() {
                for piece in bytes.chunks(VIEW_FRAME - 16) {
                    put(&mut to, &ViewOutput::Bytes(piece.to_vec()), VIEW_FRAME).await?;
                }
            } else if let Some(code) = ended {
                return put(&mut to, &ViewOutput::Exit(code), VIEW_FRAME).await;
            } else {
                wake.notified().await;
            }
        }
    };
    let typed = async {
        loop {
            match get(&mut from, VIEW_FRAME).await {
                Ok(ViewInput::Bytes(bytes)) => {
                    let mut writes = shared.writes.lock().await;
                    if writes.write_all(&bytes).await.is_err() {
                        break;
                    }
                }
                Ok(ViewInput::Resize(size)) => shared.resize(size),
                Err(_) => break,
            }
        }
    };
    tokio::select! {
        _ = drawn => {}
        () = typed => {}
    }
    shared.lock().outs.remove(&id);
}

/// The screen as the emulator has it, for a terminal on either screen and in what modes a
/// program may have left it: the main screen's rows with their colours and its saved cursor;
/// then, if the program is on the alternate screen, its rows and saved cursor over them. Then
/// what decides what the next bytes do: the input modes the program set, the scroll region,
/// the cursor (a wrap that waits too: the last character is written again), the pen, and
/// whether the cursor is shown.
fn redraw(term: &Term) -> Vec<u8> {
    let shown = term.shown();
    let mut out = String::from("\x1b[?1049l\x1b[m\x1b[r\x1b[H\x1b[2J");
    let paint = |out: &mut String, alt| {
        let styled = fux_vt::files::render(term, alt).map(|files| files.styled);
        for (row, line) in styled.unwrap_or_default().lines().enumerate() {
            let _ = write!(out, "\x1b[{};1H{line}", row + 1);
        }
        // (Saved as a program saves it: where, and with what pen. Mode 1049 saves it so too.)
        let saved = term.saved(alt);
        let _ = write!(out, "\x1b[{};{}H", saved.row + 1, saved.col + 1);
        saved.style().sgr(out);
        out.push_str("\x1b7");
    };
    paint(&mut out, false);
    if shown.is_alt() {
        // (With the pen saved, as a program has it; its rows are painted from none.)
        out.push_str("\x1b[?1049h\x1b[m\x1b[2J");
        paint(&mut out, true);
    }
    let on = |set: bool| if set { 'h' } else { 'l' };
    for (mode, set) in [
        (1, shown.app_cursor),
        (7, shown.autowrap()),
        (2004, shown.paste),
        (1004, shown.focus),
        (1006, shown.mouse_sgr),
    ] {
        let _ = write!(out, "\x1b[?{mode}{}", on(set));
    }
    out.push_str("\x1b[?9l\x1b[?1000l\x1b[?1002l\x1b[?1003l");
    if shown.mouse != 0 {
        let _ = write!(out, "\x1b[?{}h", shown.mouse);
    }
    out.push_str(if shown.app_keypad { "\x1b=" } else { "\x1b>" });
    let (top, bottom) = term.margins();
    let _ = write!(out, "\x1b[{};{}r", top + 1, bottom + 1);
    let cursor = shown.cursor;
    let at = |col| shown.cell_at(cursor.row, col).map(|cell| (col, cell));
    // (Of a wide character, its first half.)
    let last = at(cursor.col).and_then(|(col, cell)| match cell.ch {
        '\0' => at(col.checked_sub(1)?),
        _ => Some((col, cell)),
    });
    match last.filter(|_| cursor.waits_to_wrap()) {
        Some((col, cell)) => {
            let _ = write!(out, "\x1b[{};{}H", cursor.row + 1, col + 1);
            cell.style.sgr(&mut out);
            out.extend(cell.chars());
        }
        None => {
            let _ = write!(out, "\x1b[{};{}H", cursor.row + 1, cursor.col + 1);
        }
    }
    cursor.style().sgr(&mut out);
    let _ = write!(out, "\x1b[?25{}", on(shown.cursor_shown));
    out.into_bytes()
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::{Read as _, Write as _};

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
}
