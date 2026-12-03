//! Programs on a pty, with a session or none: checked (`Start`), started, and read (`Output`).

use std::fs::File;
use std::io::Read as _;
use std::os::unix::process::{CommandExt as _, ExitStatusExt as _};
use std::path::{Path, PathBuf};
use std::pin::{Pin, pin};
use std::process::Stdio;
use std::time::Duration;

use serde::{Deserialize, Serialize};
use tokio::io::{AsyncRead, AsyncReadExt as _};
use tokio::net::unix::pipe;
use tokio::time::{Instant, Sleep};

use crate::keys::{expand_home, home_dir};
use crate::proto::{Connect, ViewSize, is_valid_term};
use crate::{Exit, KohError, Result};

pub(crate) fn resolve_cwd(cwd: Option<&str>) -> Result<PathBuf> {
    match cwd {
        Some(dir) => expand_home(Path::new(dir)),
        None => home_dir(),
    }
}

pub(crate) fn check_cmd<'a>(argv: &'a [String], cwd: &Path) -> Result<(&'a str, &'a [String])> {
    if !cwd.is_dir() {
        let missing = format!("no such directory: {}", cwd.display());
        return Err(KohError::new(Exit::CANNOT_START, missing));
    }
    argv.split_first()
        .map(|(p, a)| (p.as_str(), a))
        .ok_or_else(|| KohError::usage("missing command"))
}

/// A program for a pty, as the server has checked it: the client's size and `TERM`, the
/// program (with none asked, the server's shell as a login shell) and its folder.
#[derive(Debug, Serialize, Deserialize)]
pub(crate) struct Start {
    pub(crate) size: ViewSize,
    term: String,
    argv: Vec<String>,
    dir: PathBuf,
    login: bool,
}

impl Start {
    pub(crate) fn of(asked: Connect, shell: &str) -> Result<Self> {
        if !is_valid_term(&asked.term) {
            return Err(KohError::usage(
                "a client's TERM is printable, and at most 64 bytes",
            ));
        }
        let dir = resolve_cwd(asked.cwd.as_deref())?;
        let login = asked.argv.is_empty();
        let argv = if login {
            vec![shell.to_string()]
        } else {
            asked.argv
        };
        check_cmd(&argv, &dir)?;
        Ok(Self {
            size: asked.size,
            term: asked.term,
            argv,
            dir,
            login,
        })
    }
}

/// A program running on a pty: its end of the pty, read (`output`) and written as it is ready.
pub(crate) struct Pty {
    pub(crate) child: tokio::process::Child,
    pub(crate) master: File,
    pub(crate) output: Output<Master>,
    pub(crate) writes: pipe::Sender,
}

/// How long, and how much more, a pty is read after its program's end at most: see `Output`.
pub(crate) const TAIL: Duration = Duration::from_secs(1);
const TAIL_BYTES: usize = 1 << 20;

/// What a program on a pty writes, read from the pty's end here: as it comes while the program
/// lives; once it has ended, until the first of
/// - the pty is closed (EOF or EIO), as it is once all the program wrote has been read and
///   nothing it started still holds the pty;
/// - `TAIL_BYTES` more were read;
/// - `TAIL` has passed since the end was seen (a fixed deadline), and the pty holds nothing
///   now: what it holds then is still read, as `read(2)` has it, not as tokio last saw it.
///
/// What the program wrote and was not read is at most what a pty holds, far less than
/// `TAIL_BYTES`. What the kernel hands the pty's end here later than `TAIL` after the end,
/// while something may still hold the pty, is not read: a pty that is held and one that is
/// late look the same.
pub(crate) struct Output<R> {
    reads: R,
    phase: Phase,
}

/// Where the reading of a pty is.
enum Phase {
    /// Its program lives. The program's end of the pty is kept meanwhile: a program that closes
    /// its own does not close the pty, and what it has not read of it can be seen.
    Running { slave: File },
    /// Its program's end was seen `at`: `left` more bytes are read at most, as tokio has them
    /// ready until `due`, then as the kernel has them now (`None`).
    Draining {
        at: Instant,
        left: usize,
        due: Option<Pin<Box<Sleep>>>,
    },
}

/// A pty's end that is read here: as tokio has it ready, and as the kernel has it now.
pub(crate) trait Reads {
    fn ready(&mut self) -> &mut (impl AsyncRead + Unpin);
    /// A read that does not wait, of what the kernel holds now, whatever tokio last saw.
    fn read_now(&mut self, piece: &mut [u8]) -> std::io::Result<usize>;
}

/// The pty's end here, as tokio reads it, and as a `File` of the same open pty, which does not
/// wait (see `spawn_pty`). (Such a read is never interrupted: Linux's `n_tty_read` and macOS's
/// `ptcread` give up with EAGAIN before the only waits that a signal ends.)
pub(crate) struct Master(pipe::Receiver, File);

impl Reads for Master {
    fn ready(&mut self) -> &mut (impl AsyncRead + Unpin) {
        &mut self.0
    }

    fn read_now(&mut self, piece: &mut [u8]) -> std::io::Result<usize> {
        self.1.read(piece)
    }
}

impl<R: Reads> Output<R> {
    pub(crate) fn new(reads: R, slave: File) -> Self {
        let phase = Phase::Running { slave };
        Self { reads, phase }
    }

    pub(crate) fn ended(&self) -> Option<Instant> {
        match self.phase {
            Phase::Running { .. } => None,
            Phase::Draining { at, .. } => Some(at),
        }
    }

    pub(crate) fn slave(&self) -> Option<&File> {
        match &self.phase {
            Phase::Running { slave } => Some(slave),
            Phase::Draining { .. } => None,
        }
    }

    /// The next piece of what the program wrote, read into `piece`, `ended` being its end;
    /// `None` once there is no more.
    pub(crate) async fn next<'a, T>(
        &mut self,
        ended: impl Future<Output = T>,
        piece: &'a mut [u8],
    ) -> Option<&'a [u8]> {
        let mut ended = pin!(ended);
        let n = loop {
            let Phase::Draining { left, due, .. } = &mut self.phase else {
                // (Its end first: a program whose output never stops is still seen to end. The
                // program's end of the pty goes as it is seen.)
                tokio::select! {
                    biased;
                    _ = &mut ended => {}
                    read = self.reads.ready().read(piece) => break read.ok()?,
                }
                let at = Instant::now();
                let due = Some(Box::pin(tokio::time::sleep_until(at + TAIL)));
                self.phase = Phase::Draining {
                    at,
                    left: TAIL_BYTES,
                    due,
                };
                continue;
            };
            let room = piece.get_mut(..(*left).min(piece.len()));
            let room = room.filter(|room| !room.is_empty())?;
            let read = match due {
                Some(sleep) => tokio::select! {
                    biased;
                    () = sleep.as_mut() => {
                        *due = None;
                        continue;
                    }
                    read = self.reads.ready().read(room) => read,
                },
                // (Past the deadline: what the pty holds now, until a read would wait.)
                None => self.reads.read_now(room),
            };
            let n = read.ok()?;
            *left = left.saturating_sub(n);
            break n;
        };
        piece.get(..n).filter(|read| !read.is_empty())
    }
}

/// Starts the program on a pty of its own, leading a session whose controlling terminal the
/// pty is.
pub(crate) fn spawn_pty(start: &Start) -> Result<Pty> {
    let (prog, args) = check_cmd(&start.argv, &start.dir)?;
    let (master, slave) = fuxix::pty(start.size.tty()).map_err(pty_error)?;
    // (The pty's end here is read and written as it is ready, as a pipe's is: tokio's two ends
    // of one take any descriptor that does not wait.)
    let reads = master
        .try_clone()
        .and_then(pipe::Receiver::from_file_unchecked);
    let writes = master
        .try_clone()
        .and_then(pipe::Sender::from_file_unchecked);
    let (reads, writes) = (reads.map_err(pty_error)?, writes.map_err(pty_error)?);
    let now = master.try_clone().map_err(pty_error)?;
    let end = || slave.try_clone().map(Stdio::from).map_err(pty_error);
    let mut program = std::process::Command::new(prog);
    program
        .args(args)
        .current_dir(&start.dir)
        .stdin(end()?)
        .stdout(end()?)
        .stderr(end()?);
    if start.login {
        let name = Path::new(prog).file_name().unwrap_or_default();
        program.arg0(format!("-{}", name.to_string_lossy()));
    }
    if !start.term.is_empty() {
        program.env("TERM", &start.term);
    }
    fuxix::new_session(&mut program, true);
    let child = tokio::process::Command::from(program)
        .kill_on_drop(true)
        .spawn()
        .map_err(spawn_error("spawn"))?;
    let output = Output::new(Master(reads, now), slave);
    Ok(Pty {
        child,
        master,
        output,
        writes,
    })
}

/// An exit status as a code: 128 + N for signal N.
pub(crate) fn code_of(status: std::process::ExitStatus) -> i32 {
    status
        .code()
        .or_else(|| status.signal().map(|s| 128 + s))
        .unwrap_or(1)
}

/// A program's end, as its `wait` saw it: its code; or, not waited on, a failure (1) and why.
pub(crate) fn reaped(wait: std::io::Result<std::process::ExitStatus>) -> (i32, Option<String>) {
    match wait {
        Ok(status) => (code_of(status), None),
        Err(e) => (1, Some(format!("koh: the program's wait failed: {e}"))),
    }
}

/// A program that did not start, as `what`: not found (127), or that cannot be started (126).
pub(crate) fn spawn_error(what: &str) -> impl FnOnce(std::io::Error) -> KohError {
    move |e| {
        let code = match e.kind() {
            std::io::ErrorKind::NotFound => Exit::NOT_FOUND,
            _ => Exit::CANNOT_START,
        };
        KohError::new(code, format!("{what}: {e}"))
    }
}

fn pty_error(e: std::io::Error) -> KohError {
    KohError::failed(format!("a pty: {e}"))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::task::Poll;
    use tokio::io::ReadBuf;

    /// A pty's end, for a test: `bytes` held by the kernel from `at` on, and then nothing,
    /// ever; or, `flood`, always more, never waited for. Tokio sees `bytes` ready only after
    /// `at`, as it sees a pty's late.
    struct Fake {
        at: Instant,
        bytes: Vec<u8>,
        flood: bool,
    }

    impl Reads for Fake {
        fn ready(&mut self) -> &mut (impl AsyncRead + Unpin) {
            self
        }

        fn read_now(&mut self, piece: &mut [u8]) -> std::io::Result<usize> {
            if self.flood {
                piece.fill(b'y');
                return Ok(piece.len());
            }
            if Instant::now() < self.at || self.bytes.is_empty() {
                return Err(std::io::ErrorKind::WouldBlock.into());
            }
            let n = self.bytes.len().min(piece.len());
            piece[..n].copy_from_slice(&self.bytes.drain(..n).collect::<Vec<_>>());
            Ok(n)
        }
    }

    impl AsyncRead for Fake {
        fn poll_read(
            mut self: Pin<&mut Self>,
            _: &mut std::task::Context<'_>,
            buf: &mut ReadBuf<'_>,
        ) -> Poll<std::io::Result<()>> {
            // (Woken by the test's clock, which is the only thing that changes this.)
            if !self.flood && Instant::now() <= self.at {
                return Poll::Pending;
            }
            match self.read_now(buf.initialize_unfilled()) {
                Ok(n) => buf.advance(n),
                Err(_) => return Poll::Pending,
            }
            Poll::Ready(Ok(()))
        }
    }

    fn output(at: Instant, bytes: &[u8], flood: bool) -> Output<Fake> {
        let bytes = bytes.to_vec();
        let slave = std::fs::File::from(std::os::fd::OwnedFd::from(std::io::pipe().unwrap().1));
        Output::new(Fake { at, bytes, flood }, slave)
    }

    #[test]
    fn a_wait_that_fails_is_a_failure_that_says_why_not_a_hang_up() {
        let (code, said) = reaped(Err(std::io::Error::other("synthetic wait failure")));
        assert_eq!(code, 1);
        assert!(said.is_some_and(|said| said.contains("synthetic wait failure")));
        let status = std::process::ExitStatus::from_raw(3 << 8);
        assert_eq!(reaped(Ok(status)), (3, None));
    }

    #[tokio::test(start_paused = true)]
    async fn a_quiet_pty_is_waited_on_until_its_programs_end_and_a_second_and_what_is_ready_then_read()
     {
        // A pty that has nothing until the deadline, and then its last word, which tokio does
        // not yet see: that is read, and then the reading ends, at the deadline.
        let end = Instant::now();
        let mut output = output(end + TAIL, b"last", false);
        let mut piece = [0; 64];
        assert_eq!(output.next(async {}, &mut piece).await, Some(&b"last"[..]));
        assert_eq!(output.next(async {}, &mut piece).await, None);
        assert_eq!(end.elapsed(), TAIL);
    }

    #[tokio::test(start_paused = true)]
    async fn a_pty_that_is_always_ready_is_read_until_its_programs_end_and_last_bytes_more() {
        // Its program has ended, and the pty is never without more: its end is still seen, and
        // the reading ends once `TAIL_BYTES` more were read.
        let mut output = output(Instant::now(), b"", true);
        let mut piece = vec![0; 8 << 10];
        let mut read = 0;
        while let Some(n) = output.next(async {}, &mut piece).await {
            read += n.len();
            assert!(read <= TAIL_BYTES, "read on past the program's end");
        }
        assert_eq!(read, TAIL_BYTES);
    }
}
