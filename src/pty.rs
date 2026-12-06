//! Programs on a pty, with a session or none: checked (`Start`), started, and read (`Output`).

use std::fs::File;
use std::io::Read as _;
use std::ops::ControlFlow;
use std::os::fd::AsFd as _;
use std::os::unix::process::{CommandExt as _, ExitStatusExt as _};
use std::path::{Path, PathBuf};
use std::pin::pin;
use std::process::Stdio;
use std::time::Duration;

use serde::{Deserialize, Serialize};
use tokio::io::{AsyncRead, AsyncReadExt as _};
use tokio::net::unix::pipe;
use tokio::time::Instant;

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
    /// The program's end of the pty, kept until its end is seen: a program that closes its own
    /// does not close the pty, and what it has not read of it can be seen.
    slave: Option<File>,
    phase: Phase,
}

/// A program's end, as `reaped` has it from its one wait.
pub(crate) type End = (i32, Option<String>);

/// Where the reading of a pty is: stepped with what happened and when, it says what is next.
enum Phase {
    /// Its program lives.
    Running,
    /// The pty was closed before the program's end was seen: that is waited for.
    Closed,
    /// Its program's `end` was seen `at`: `left` more bytes are read at most (none: no more),
    /// as tokio has them ready until `TAIL` after, then (`late`) as the kernel has them now.
    Ended {
        end: End,
        at: Instant,
        left: usize,
        late: bool,
    },
}

/// The program's end; a read of so many bytes (none: EOF, failed, or it would wait); the timer.
enum Event {
    Ended(End),
    Read(usize),
    Due,
}

/// What `Output::next` does next: see the `select!`s there, whose first branch wins a tie.
#[derive(Debug, PartialEq)]
enum Next {
    EndOrRead,
    Wait,
    ReadBy(Instant, usize),
    ReadNow(usize),
    Done(End),
}

impl Phase {
    fn step(&mut self, now: Instant, event: Event) {
        let ended = |end, left| Phase::Ended {
            end,
            at: now,
            left,
            late: false,
        };
        match (&mut *self, event) {
            (Phase::Running, Event::Ended(end)) => *self = ended(end, TAIL_BYTES),
            (Phase::Running, Event::Read(0)) => *self = Phase::Closed,
            (Phase::Closed, Event::Ended(end)) => *self = ended(end, 0),
            (Phase::Ended { left, .. }, Event::Read(0)) => *left = 0,
            (Phase::Ended { left, .. }, Event::Read(n)) => *left = left.saturating_sub(n),
            (Phase::Ended { at, late, .. }, Event::Due) => *late |= now >= *at + TAIL,
            // (Bytes read while it runs; and a second end, which changes nothing.)
            _ => {}
        }
    }

    fn next(&self) -> Next {
        match self {
            Phase::Running => Next::EndOrRead,
            Phase::Closed => Next::Wait,
            Phase::Ended { end, left: 0, .. } => Next::Done(end.clone()),
            &Phase::Ended { at, left, late, .. } if !late => Next::ReadBy(at + TAIL, left),
            &Phase::Ended { left, .. } => Next::ReadNow(left),
        }
    }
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
        Self {
            reads,
            slave: Some(slave),
            phase: Phase::Running,
        }
    }

    /// Whether the pty's slave still has unread input waiting for the program (or any poll event).
    pub(crate) fn has_unread(&self) -> bool {
        self.slave.as_ref().is_some_and(|slave| {
            fuxix::wait([(Some(slave.as_fd()), fuxix::POLLIN)], 0).is_ok_and(|[typed]| typed != 0)
        })
    }

    pub(crate) fn ended(&self) -> Option<Instant> {
        match self.phase {
            Phase::Ended { at, .. } => Some(at),
            Phase::Running | Phase::Closed => None,
        }
    }

    /// The next piece of what the program wrote, read into `piece`, `ended` being its end
    /// (waited for once at most); or its end, once there is no more.
    pub(crate) async fn next<'a>(
        &mut self,
        ended: impl Future<Output = End>,
        piece: &'a mut [u8],
    ) -> ControlFlow<End, &'a [u8]> {
        let mut ended = pin!(ended);
        let reads = &mut self.reads;
        let n = loop {
            let event = match self.phase.next() {
                Next::Done(end) => return ControlFlow::Break(end),
                Next::Wait => Event::Ended(ended.as_mut().await),
                Next::EndOrRead => tokio::select! {
                    biased;
                    end = &mut ended => Event::Ended(end),
                    read = reads.ready().read(piece) => Event::Read(read.unwrap_or(0)),
                },
                Next::ReadBy(due, left) => tokio::select! {
                    biased;
                    () = tokio::time::sleep_until(due) => Event::Due,
                    read = reads.ready().read(room(piece, left)) => Event::Read(read.unwrap_or(0)),
                },
                Next::ReadNow(left) => Event::Read(reads.read_now(room(piece, left)).unwrap_or(0)),
            };
            let n = if let Event::Read(n) = event { n } else { 0 };
            self.phase.step(Instant::now(), event);
            // (The program's end of the pty goes as its end is seen.)
            self.slave
                .take_if(|_| matches!(self.phase, Phase::Ended { .. }));
            if n > 0 {
                break n;
            }
        };
        ControlFlow::Continue(piece.get(..n).unwrap_or_default())
    }
}

/// The first `left` bytes of `piece`, at most.
fn room(piece: &mut [u8], left: usize) -> &mut [u8] {
    piece.get_mut(..left.min(piece.len())).unwrap_or_default()
}

/// Starts the program on a pty of its own, leading a session whose controlling terminal the
/// pty is.
pub(crate) fn spawn_pty(start: &Start) -> Result<Pty> {
    let (prog, args) = check_cmd(&start.argv, &start.dir)?;
    let (master, slave) = fuxix::pty(start.size.tty()).map_err(pty_error)?;
    // (The pty's end here is read and written as it is ready, as a pipe's is: tokio's two ends
    // of one take any descriptor that does not wait.)
    let dup = || master.try_clone().map_err(pty_error);
    let reads = pipe::Receiver::from_file_unchecked(dup()?).map_err(pty_error)?;
    let writes = pipe::Sender::from_file_unchecked(dup()?).map_err(pty_error)?;
    let now = dup()?;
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
fn code_of(status: std::process::ExitStatus) -> i32 {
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
    use std::pin::Pin;
    use std::task::Poll;
    use tokio::io::ReadBuf;

    /// A pty's end, for a test: `bytes` held by the kernel from `at` on, and then nothing,
    /// ever. Tokio sees them ready from `at` on too, but a byte a read: so a test sees which ran.
    struct Fake {
        at: Instant,
        bytes: Vec<u8>,
    }

    impl Reads for Fake {
        fn ready(&mut self) -> &mut (impl AsyncRead + Unpin) {
            self
        }

        fn read_now(&mut self, piece: &mut [u8]) -> std::io::Result<usize> {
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
            if Instant::now() < self.at {
                return Poll::Pending;
            }
            match self.read_now(buf.initialize_unfilled_to(1)) {
                Ok(n) => buf.advance(n),
                Err(_) => return Poll::Pending,
            }
            Poll::Ready(Ok(()))
        }
    }

    fn failed() -> End {
        reaped(Err(std::io::Error::other("synthetic wait failure")))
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
        // The end and a byte ready at once: the end is seen first, and the byte is the tail's.
        let end = Instant::now();
        let slave = || std::fs::File::from(std::os::fd::OwnedFd::from(std::io::pipe().unwrap().1));
        let mut piece = [0; 64];
        let bytes = b"x".to_vec();
        let mut output = Output::new(Fake { at: end, bytes }, slave());
        let next = output.next(async { failed() }, &mut piece).await;
        assert_eq!(next, ControlFlow::Continue(&b"x"[..]));
        assert_eq!(output.ended(), Some(end));
        // A pty that has nothing until the deadline, and then its last word, of which tokio sees
        // a byte: the deadline is seen first, and all the kernel holds is read; and then the
        // reading ends, at the deadline, with the end its program's wait had.
        let (at, bytes) = (end + TAIL, b"last".to_vec());
        let mut output = Output::new(Fake { at, bytes }, slave());
        let next = output.next(async { failed() }, &mut piece).await;
        assert_eq!(next, ControlFlow::Continue(&b"last"[..]));
        assert!(output.slave.is_none());
        let next = output.next(std::future::pending(), &mut piece).await;
        assert_eq!(next, ControlFlow::Break(failed()));
        assert_eq!(end.elapsed(), TAIL);
    }

    #[test]
    fn the_end_is_the_first_wait_and_the_tail_is_read_until_eof_the_cap_or_a_late_read_would_wait()
    {
        use Event::{Due, Ended, Read};
        use Next::{Done, EndOrRead, ReadBy, ReadNow, Wait};
        let t0 = Instant::now();
        let at = |ms| t0 + Duration::from_millis(ms);
        let (due, all) = (at(1000), TAIL_BYTES);
        let tables: [Vec<(u64, Event, Next)>; 4] = [
            // The pty closed first (EOF, EIO): the end is waited for, once, and is the end.
            vec![
                (0, Read(5), EndOrRead),
                (1, Read(0), Wait),
                (9, Ended((3, None)), Done((3, None))),
                (10, Ended((0, None)), Done((3, None))),
            ],
            // The wait failed first: that is the end, whatever is said after; the tail is read.
            vec![
                (0, Ended(failed()), ReadBy(due, all)),
                (1, Ended((0, None)), ReadBy(due, all)),
                (2, Read(100), ReadBy(due, all - 100)),
                (3, Read(0), Done(failed())),
            ],
            // The deadline stops the waiting, not the reading: an early timer changes nothing;
            // after it, what the kernel holds is read until a read would wait.
            vec![
                (0, Ended((3, None)), ReadBy(due, all)),
                (999, Due, ReadBy(due, all)),
                (1000, Due, ReadNow(all)),
                (1000, Read(10), ReadNow(all - 10)),
                (1000, Read(0), Done((3, None))),
            ],
            // What is ever ready is read until `TAIL_BYTES` more were.
            vec![
                (0, Ended((3, None)), ReadBy(due, all)),
                (1, Read(all - 1), ReadBy(due, 1)),
                (2, Read(1), Done((3, None))),
            ],
        ];
        for (table, rows) in tables.into_iter().enumerate() {
            let mut phase = Phase::Running;
            for (ms, event, next) in rows {
                phase.step(at(ms), event);
                assert_eq!(phase.next(), next, "table {table}, at {ms} ms");
            }
        }
    }

    #[test]
    fn a_ptys_reading_ends_once_with_its_programs_one_wait_and_reads_the_tail_its_bounds_allow() {
        // Over many seeds, in ms: a program ends at `end_at` with `end`; `rate` bytes are
        // written each ms until `stop`, when the pty is closed if `closes`, and tokio sees them
        // `lag` late. The end is the wait's, waited for once; reading stops by the deadline;
        // and short of the cap, all written by then is read, ready or not.
        let t0 = Instant::now();
        let ms = |at: Instant| u64::try_from((at - t0).as_millis()).unwrap();
        // (EOF first, capped, late-buffered, failed wait.)
        let mut reached = [0; 4];
        for seed in 0..256_u64 {
            let mut s = seed;
            let mut below = |n: u64| {
                s = s.wrapping_add(0x9E37_79B9_7F4A_7C15);
                let z = (s ^ (s >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
                let z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
                (z ^ (z >> 31)) % n
            };
            let end_at = below(2000);
            let end = if below(4) == 0 { failed() } else { (1, None) };
            let (rate, stop) = (usize::try_from(below(4096)).unwrap(), below(end_at + 2000));
            let (closes, lag) = (below(2) == 0, below(1500));
            let piece = usize::try_from(1024 + below(15 << 10)).unwrap();
            let written = |ms: u64| rate * usize::try_from(ms.min(stop) + 1).unwrap();
            let (mut phase, mut now, mut waits) = (Phase::Running, 0, 0);
            let (mut read, mut tail, mut late, mut closed) = (0, 0, false, false);
            let got = loop {
                assert!(now < 10_000, "seed {seed}: still reading at {now} ms");
                let kernel = written(now) - read;
                let ready = written(now.saturating_sub(lag)).saturating_sub(read);
                let eof = closes && now >= stop && kernel == 0;
                let event = match phase.next() {
                    Next::Done(end) => break end,
                    Next::Wait => {
                        (now, waits, closed) = (now.max(end_at), waits + 1, true);
                        Event::Ended(end.clone())
                    }
                    Next::EndOrRead if now >= end_at => {
                        waits += 1;
                        Event::Ended(end.clone())
                    }
                    Next::ReadBy(due, _) if now >= ms(due) => {
                        late |= kernel > 0;
                        Event::Due
                    }
                    Next::EndOrRead | Next::ReadBy(..) if ready == 0 && !eof => {
                        now += 1;
                        continue;
                    }
                    Next::EndOrRead => Event::Read(ready.min(piece)),
                    Next::ReadBy(_, left) => Event::Read(ready.min(piece).min(left)),
                    Next::ReadNow(left) => Event::Read(kernel.min(piece).min(left)),
                };
                if let Event::Read(n) = event {
                    read += n;
                    tail += n * usize::from(matches!(phase, Phase::Ended { .. }));
                }
                phase.step(t0 + Duration::from_millis(now), event);
            };
            let why = format!("seed {seed}: end {got:?} at {now} ms");
            assert_eq!(got, end, "{why}: the end is not the wait's");
            assert_eq!(waits, 1, "{why}: the program was not waited for once");
            assert!(now <= end_at + 1000, "{why}: read past the deadline");
            assert!(tail <= TAIL_BYTES, "{why}: read past the cap");
            let capped = tail == TAIL_BYTES;
            let full = capped || read >= written(end_at + 1000);
            assert!(full, "{why}: left bytes held unread");
            let cases = [closed, capped, late, end.1.is_some()];
            for (n, case) in reached.iter_mut().zip(cases) {
                *n += usize::from(case);
            }
        }
        assert!(reached.iter().all(|&n| n > 0), "{reached:?}");
    }
}
