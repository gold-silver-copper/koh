//! End-to-end integration tests over real loopback iroh QUIC connections.
// (A test reads files of its own making.)
#![allow(clippy::disallowed_methods)]

use std::fs;
use std::io::{Read as _, Write as _};
use std::net::{Ipv4Addr, SocketAddr};
use std::os::unix::fs::{DirBuilderExt as _, PermissionsExt};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicUsize, Ordering};

use iroh::endpoint::{RecvStream, SendStream};
use std::time::{Duration, Instant};

use koh::Exit;
use koh::client::Client;
use koh::keys::{Role, Route, load_or_create_key};
use koh::proto::{
    Connect, MAX_CHUNK, MAX_CTRL, Reply, Request, VIEW_FRAME, ViewInput, ViewOutput, ViewSize,
    encode, recv_msg, send_msg,
};
use koh::server::{RunningServer, ServeOptions, start_server};

struct TempDir(PathBuf);

impl TempDir {
    /// A new folder, its path short: a session's socket in it is named by a path that a Unix
    /// socket can have. (Under `/tmp` if the temporary folder's own path is long, as macOS's is.)
    fn new(tag: &str) -> Self {
        static NEXT: AtomicUsize = AtomicUsize::new(0);
        let tmp = std::env::temp_dir();
        let tmp = if tmp.as_os_str().len() > 32 {
            "/tmp".into()
        } else {
            tmp
        };
        loop {
            let n = NEXT.fetch_add(1, Ordering::Relaxed);
            let dir = tmp.join(format!("koh-{tag}-{}-{n}", std::process::id()));
            match fs::create_dir(&dir) {
                Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {}
                made => break made.map(|()| Self(dir)).unwrap(),
            }
        }
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

/// A server in this process that allows one client's key, with its other options from `more`.
struct Door {
    tmp: TempDir,
    srv: RunningServer,
    friend: iroh::SecretKey,
    route: Option<Route>,
}

impl Door {
    async fn open(tag: &str, more: ServeOptions) -> Self {
        let tmp = TempDir::new(tag);
        let friend = new_key(&tmp, "client.key");
        let (srv, route) = boot_server(&tmp, vec![friend.public()], more)
            .await
            .unwrap();
        Self {
            tmp,
            srv,
            friend,
            route,
        }
    }

    /// A client of `key` that has connected (and, `proves`, proved its key).
    async fn dial(&self, key: &iroh::SecretKey, proves: bool) -> koh::Result<Client> {
        let route = self.route.clone();
        Client::connect_direct(key.clone(), self.srv.endpoint_id, route, proves).await
    }

    /// The friend's client, connected and with its key proved.
    async fn client(&self) -> Client {
        self.dial(&self.friend, true).await.unwrap()
    }

    /// Waits `secs` until the friend is served, asking again for as long as the server is busy.
    async fn served(&self, secs: u64) {
        let serving = async {
            loop {
                let listed = match self.dial(&self.friend, false).await {
                    Ok(next) => {
                        let listed = ask(&next).await;
                        next.close().await;
                        listed
                    }
                    Err(busy) => Err(busy),
                };
                match listed {
                    Ok(_) => break,
                    Err(busy) => assert_eq!(busy.code, Exit::BUSY, "{busy:?}"),
                }
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
        };
        let served = tokio::time::timeout(Duration::from_secs(secs), serving).await;
        served.expect("a place came back in time");
    }

    async fn shut(self) {
        self.srv.shutdown().await;
    }
}

/// A request the server answers at once and runs nothing for: an exec of no command, which is
/// a usage error once the client's key is taken.
async fn ask(client: &Client) -> koh::Result<()> {
    let none = Request::Exec {
        argv: Vec::new(),
        cwd: None,
    };
    match client.request(&none).await {
        Err(e) if e.code == Exit::USAGE => Ok(()),
        Err(e) => Err(e),
        Ok(_) => panic!("an exec of no command was run"),
    }
}

#[test]
fn exec_keeps_binary_stdout_and_stderr_apart_and_a_line_with_a_leading_dash_is_a_command() {
    let host = Host::start("exec", &[]);
    let (id, addr) = (host.id.as_str(), host.addr());
    let script = "printf 'out\\000line\\n'; printf 'errline\\n' >&2; exit 42";
    let args = ["exec", id, "--direct", &addr, "-C", "/tmp", "--sh", script];
    let out = run_bounded(&mut host.koh(&args), 20, "exec");
    let printed = (b"out\0line\n".to_vec(), b"errline\n".to_vec());
    assert_eq!(
        (out.status.code(), (out.stdout, out.stderr)),
        (Some(42), printed)
    );
    // `exec --sh` runs a line that begins with `-` as `/bin/sh -c -- LINE`.
    let line = "-nosuchcmd 2>/dev/null; echo dash-ok";
    let out = run_bounded(
        &mut host.koh(&["exec", id, "--direct", &addr, "--sh", line]),
        20,
        "exec",
    );
    assert_eq!(
        (out.status.code(), out.stdout),
        (Some(0), b"dash-ok\n".to_vec())
    );
}

/// `koh connect` as a person runs it, in a terminal of the test's own (a pty): what it drew there
/// and how it ended. It is killed when the test lets go of it, however the test ends.
struct InTerminal {
    koh: Child,
    /// The terminal's end here, until it is closed.
    master: Option<fs::File>,
    drawn: Vec<u8>,
}

impl Drop for InTerminal {
    fn drop(&mut self) {
        let _ = self.koh.kill();
        // (The terminal goes first: on macOS a koh killed is not gone while what it wrote waits.)
        drop(self.master.take());
        let _ = self.koh.wait();
    }
}

impl InTerminal {
    fn connect(config: &Path, runtime: &Path, args: &[&str]) -> Self {
        Self::connect_on(Self::pty(), config, runtime, args, true)
    }

    /// A terminal of 80 by 24: its end here, and the end a program has.
    fn pty() -> (fs::File, fs::File) {
        let size = fuxix::Winsize {
            rows: 24,
            cols: 80,
            xpixel: 800,
            ypixel: 480,
        };
        fuxix::pty(size).unwrap()
    }

    /// `koh connect` on this terminal: koh's controlling terminal (`its`), as a shell's is; or
    /// one that is only its standard input and output.
    fn connect_on(
        (tty, theirs): (fs::File, fs::File),
        config: &Path,
        runtime: &Path,
        args: &[&str],
        its: bool,
    ) -> Self {
        let mut koh = Command::new(env!("CARGO_BIN_EXE_koh"));
        koh.env("KOH_CONFIG_DIR", config)
            .env("XDG_RUNTIME_DIR", runtime)
            .env("TERM", "xterm-256color")
            .arg("connect")
            .args(args)
            .stdin(theirs.try_clone().unwrap())
            .stdout(theirs.try_clone().unwrap())
            .stderr(theirs);
        fuxix::new_session(&mut koh, its);
        Self {
            koh: koh.spawn().unwrap(),
            master: Some(tty),
            drawn: Vec::new(),
        }
    }

    fn tty(&self) -> &fs::File {
        self.master.as_ref().unwrap()
    }

    /// Waits until a terminal takes no more of what its program writes (its `slave` end is not
    /// writable), 20 s at most.
    fn takes_no_more(slave: &fs::File) {
        use std::os::fd::AsFd as _;
        let full = || fuxix::wait([(Some(slave.as_fd()), fuxix::POLLOUT)], 0);
        until("the terminal takes no more", || matches!(full(), Ok([0])));
    }

    /// Waits until `done` says so, reading meanwhile what koh draws (a terminal nobody reads
    /// holds its program up). Twenty seconds is the most any of it may take.
    fn until(&mut self, what: &str, mut done: impl FnMut(&mut Self) -> bool) {
        let deadline = Instant::now() + Duration::from_secs(20);
        loop {
            let mut some = [0u8; 4096];
            while let Some(Ok(n @ 1..)) = self.master.as_ref().map(|mut tty| tty.read(&mut some)) {
                self.drawn.extend_from_slice(&some[..n]);
            }
            if done(self) {
                return;
            }
            let last = self.drawn.len().saturating_sub(400);
            let drawn = String::from_utf8_lossy(&self.drawn[last..]);
            assert!(
                Instant::now() < deadline,
                "{what}: not in 20 s. The last it drew: {drawn:?}"
            );
            std::thread::sleep(Duration::from_millis(20));
        }
    }

    /// Types into the terminal, all of it: a pty takes only so much at once (a kilobyte on
    /// macOS), and the rest when koh has read.
    fn types(&self, keys: &[u8]) {
        let (mut typed, deadline) = (0, Instant::now() + Duration::from_secs(20));
        while typed < keys.len() {
            assert!(
                Instant::now() < deadline,
                "koh took {typed} of {} bytes",
                keys.len()
            );
            match self.tty().write(&keys[typed..]) {
                Ok(n) => typed += n,
                Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                    std::thread::sleep(Duration::from_millis(1));
                }
                Err(e) => panic!("typing: {e}"),
            }
        }
    }

    /// Whether koh has drawn `what` since its `from`th byte.
    fn drew(&self, from: usize, what: &[u8]) -> bool {
        let drawn = self.drawn.get(from..).unwrap_or_default();
        drawn.windows(what.len()).any(|drawn| drawn == what)
    }

    /// Tells koh to end `how`, and gives the code it ended with: soon, in three seconds. (koh's
    /// own are a second for its terminal and 500 ms for its server; a loaded runner needs the rest.)
    fn told(&mut self, how: &str) -> Option<i32> {
        let told = Instant::now();
        signal(&self.koh.id().to_string(), how);
        loop {
            let ended = self.koh.try_wait().unwrap();
            assert!(
                told.elapsed() < Duration::from_secs(3),
                "{how}: still there"
            );
            if let Some(ended) = ended {
                return ended.code();
            }
            std::thread::sleep(Duration::from_millis(20));
        }
    }

    /// The exit code koh ended with.
    fn ends(&mut self) -> Option<i32> {
        let mut code = None;
        let ended = |me: &mut Self| {
            code = me.koh.try_wait().unwrap().map(|status| status.code());
            code.is_some()
        };
        self.until("koh connect ends", ended);
        code.flatten()
    }
}

#[test]
fn cli_keys_and_usage_errors() {
    let tmp = TempDir::new("cli");
    let (code, id, _) = koh(&tmp.0, &["id"]);
    assert_eq!((code, id.len()), (Some(0), 64));
    // A cap of `koh serve` out of its range is a usage error, and so is an argument that is
    // no UTF-8.
    let caps = [
        ("--max-connections", "18446744073709551615"),
        ("--max-connections", "65536"),
        ("--max-connections", "many"),
    ];
    for (flag, value) in caps {
        // (And a flag that is none after it: a cap taken is no server that runs on.)
        let (code, _, said) = koh(&tmp.0, &["serve", "--no-relay", flag, value, "--none"]);
        assert!(
            code == Some(2) && said.contains(flag) && said.contains("1 to 65535"),
            "{said}"
        );
    }
    // (Nothing was started for them: not even the key.)
    assert!(!tmp.0.join("server.key").exists());
    use std::os::unix::ffi::OsStrExt as _;
    let not_utf8 = Command::new(env!("CARGO_BIN_EXE_koh"))
        .arg(std::ffi::OsStr::from_bytes(b"\xff"))
        .output();
    assert_eq!(not_utf8.unwrap().status.code(), Some(2));
}

#[test]
fn each_usage_error_is_said_as_it_is_and_exits_2() {
    // (The first wrong word is told; after `--` none is koh's.)
    let usage = r#"id --key-file => --key-file requires a value
        id bogus => unexpected argument "bogus"
        key => usage: koh key reset [client|server] --yes
        key reset => refusing to delete key without --yes
        key reset bogus --yes => unexpected argument "bogus"
        serve --bogus => unexpected serve flag "--bogus"
        serve --direct nope => bad --direct: invalid socket address syntax
        serve --allow => --allow requires a value
        serve --direct => --direct requires a value
        exec => usage: koh exec SERVER [-C DIR] -- PROG ARG...
        exec srv => missing command (use `-- PROG ...` or `--sh 'LINE'`)
        exec srv extra => unexpected exec argument "extra"
        exec srv --direct nope => bad --direct: invalid socket address syntax
        exec srv --relay-url => --relay-url requires a value
        exec srv -C => -C requires a value
        exec srv --sh => --sh requires a value
        exec -- srv => usage: koh exec SERVER [-C DIR] -- PROG ARG...
        exec -- -C => usage: koh exec SERVER [-C DIR] -- PROG ARG...
        exec --bogus srv => unexpected exec argument "--bogus"
        exec srv --bogus --direct x => unexpected exec argument "--bogus"
        connect => usage: koh connect SERVER [--session NAME] [-C DIR] [-- PROG...]
        connect -- srv => usage: koh connect SERVER [--session NAME] [-C DIR] [-- PROG...]
        connect -- --session => usage: koh connect SERVER [--session NAME] [-C DIR] [-- PROG...]
        connect a b => unexpected argument "b"
        connect srv --session => --session requires a value
        connect --direct nope srv => bad --direct: invalid socket address syntax
        connect srv --bogus -- x => unexpected argument "--bogus"
        sessions => usage: koh sessions SERVER
        sessions srv --session x => unexpected argument "--session"
        sessions srv -- x => unexpected argument "--"
        sessions --direct nope => bad --direct: invalid socket address syntax
        output srv => usage: koh output SERVER --session NAME
        output --session n => usage: koh output SERVER --session NAME
        output a b --session n => unexpected argument "b"
        output srv --session => --session requires a value
        hold a b => unknown command "hold" (try `koh --help`)"#;
    let tmp = TempDir::new("usage");
    for case in usage.lines() {
        let (args, said) = case.trim().split_once(" => ").unwrap();
        let args: Vec<_> = args.split(' ').collect();
        assert_eq!(
            koh(&tmp.0, &args),
            (Some(2), String::new(), format!("koh: {said}"))
        );
    }
}

/// A server that allows `allow`, with its other options from `more`, or why it could not start.
async fn boot_server(
    tmp: &TempDir,
    allow: Vec<iroh::EndpointId>,
    more: ServeOptions,
) -> koh::Result<(RunningServer, Option<Route>)> {
    fs::create_dir_all(tmp.0.join("srv_cfg")).unwrap();
    let srv = start_server(ServeOptions {
        key_file: Some(tmp.0.join("srv_cfg/server.key")),
        direct: Some(SocketAddr::from((Ipv4Addr::LOCALHOST, 0))),
        allow,
        shell: Some("/bin/sh".into()),
        disable_relay: true,
        quiet: true,
        ..more
    })
    .await?;
    let route = Some(Route::Direct(srv.direct_addr.unwrap()));
    Ok((srv, route))
}

fn new_key(tmp: &TempDir, name: &str) -> iroh::SecretKey {
    fs::create_dir_all(tmp.0.join("cli_cfg")).unwrap();
    load_or_create_key(Role::Client, Some(&tmp.0.join("cli_cfg").join(name))).unwrap()
}

#[tokio::test]
async fn connections_are_capped_before_auth_and_a_place_comes_back_when_one_ends() {
    let more = ServeOptions {
        max_connections: std::num::NonZeroU16::MIN,
        proof_timeout: Duration::from_secs(60),
        ..ServeOptions::default()
    };
    let door = Door::open("max-conn", more).await;
    let stranger = new_key(&door.tmp, "stranger.key");
    // A peer the server does not know, which proves nothing, holds the one place. A second is
    // let connect to be told so, and has not asked yet: it holds the one place there is for
    // that. A third is refused before it has connected at all, and that is the server being
    // busy as much as the second's answer is: exit 75, not 3.
    let first = door.dial(&stranger, false).await.unwrap();
    let second = door.dial(&door.friend, false).await.unwrap();
    let third = door
        .dial(&door.friend, false)
        .await
        .err()
        .expect("a refusal");
    assert!(
        third.code == Exit::BUSY && third.message.contains("server busy"),
        "{third:?}"
    );
    assert_eq!(ask(&second).await.unwrap_err().code, Exit::BUSY);
    second.close().await;
    // The first goes: its place is the next client's.
    first.close().await;
    door.served(20).await;
    door.shut().await;
}

#[tokio::test]
async fn a_connection_that_proves_no_allowed_key_in_time_is_closed() {
    let more = ServeOptions {
        proof_timeout: Duration::from_secs(1),
        ..ServeOptions::default()
    };
    let door = Door::open("proof-deadline", more).await;
    let stranger = new_key(&door.tmp, "stranger.key");
    let silent = door.dial(&stranger, true).await.unwrap();
    let (known, since) = (door.client().await, Instant::now());
    ask(&known).await.unwrap();
    let conn = silent.connection();
    // Closed within 5 s, five times its deadline: the time is the rule.
    let closed = tokio::time::timeout(Duration::from_secs(5), conn.closed()).await;
    let closed = closed.expect("the silent connection was closed within 5 s");
    let refused = koh::proto::CloseCode::Refused as u64;
    assert!(
        matches!(&closed, iroh::endpoint::ConnectionError::ApplicationClosed(close) if close.error_code.into_inner() == refused),
        "{closed:?}"
    );
    // One that proved its key in time stays past its own deadline. (The wait is the test.)
    tokio::time::sleep_until((since + Duration::from_millis(1500)).into()).await;
    ask(&known).await.unwrap();
    known.close().await;
    silent.close().await;
    door.shut().await;
}

#[test]
fn a_command_that_fails_gives_its_place_back_at_once() {
    let host = Host::start("close-on-error", &["--max-connections", "1"]);
    // No such program: the command fails after it connected. The server has one place, and the
    // next command must find it free, not wait out the first one's connection.
    let none = ["--", "/nonexistent/koh-no-such-program"];
    assert_eq!(host.asked("exec", &none).0, Some(127));
    assert_eq!(host.asked("exec", &["--", "true"]).0, Some(0));
}

#[tokio::test]
async fn a_connection_s_place_comes_back_when_its_requests_have_ended() {
    let more = ServeOptions {
        max_connections: std::num::NonZeroU16::MIN,
        ..ServeOptions::default()
    };
    let door = Door::open("place-requests", more).await;
    // A command that ignores SIGHUP, of a client that then leaves: it finishes well within the
    // 2 s the server gives a command after its hangup (with `sleep 1`, one loaded run in 23 was
    // served first). (It writes `deaf` once the trap is set, so the client never leaves before
    // the shell has read its first word.)
    let (deaf, ended) = (door.tmp.0.join("deaf"), door.tmp.0.join("ended"));
    let script = "trap '' HUP; : > deaf; sleep 0.5; : > ended";
    let exec = Request::Exec {
        argv: sh(script),
        cwd: Some(door.tmp.0.display().to_string()),
    };
    let client = door.dial(&door.friend, false).await.unwrap();
    let streams = client.request(&exec).await.unwrap();
    until("the command is deaf to a hangup", || deaf.exists());
    drop(streams);
    client.close().await;
    // The place stays the connection's until its command has ended, then is the next client's.
    door.served(20).await;
    assert!(ended.exists(), "served beside the command");
    door.shut().await;
}

#[test]
fn a_fifo_where_the_list_of_clients_is_holds_no_server() {
    let tmp = TempDir::new("fifo-list");
    // A FIFO where the server reads who is allowed at every request, with a writer that says
    // nothing, then one whole line and an unfinished one, then with none: whoever reads it is
    // not kept waiting for a writer, and a pause in the writer is not a line end.
    let mut writer = fuxix::fifo(tmp.0.join("clients")).unwrap();
    let key = tmp.0.join("server.key");
    let ids = [1, 2].map(|b| iroh::SecretKey::from_bytes(&[b; 32]).public());
    let (tell, told) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        let load = || {
            let list = koh::keys::load_clients(Some(&key), |_, _| {});
            let ids = list.map(|l| l.iter().map(|p| p.id).collect::<Vec<_>>());
            ids.map_err(|e| e.to_string())
        };
        let silent = load();
        write!(writer, "one {}\ntwo {}", ids[0], ids[1]).unwrap();
        let paused = load();
        drop(writer);
        tell.send((silent, paused, load()))
    });
    let read = told.recv_timeout(Duration::from_secs(20)).unwrap();
    assert_eq!(read, (Ok(vec![]), Ok(vec![ids[0]]), Ok(vec![])));
}

#[tokio::test]
async fn a_handshake_that_never_finishes_gives_its_place_back_at_the_deadline() {
    let more = ServeOptions {
        max_connections: std::num::NonZeroU16::MIN,
        proof_timeout: Duration::from_secs(2),
        ..ServeOptions::default()
    };
    let door = Door::open("handshake", more).await;
    let server = door.srv.direct_addr.unwrap();
    // A peer whose packets reach the server and to whom nothing comes back: a socket that passes
    // on what it is sent and never reads the answers. Its handshake begins and cannot end, and it
    // sends its first packet again and again, which keeps the transport from giving it up.
    let bind = || tokio::net::UdpSocket::bind((Ipv4Addr::LOCALHOST, 0));
    let (front, back) = (bind().await.unwrap(), bind().await.unwrap());
    let front_addr = front.local_addr().unwrap();
    let (passed, mut passed_on) = tokio::sync::watch::channel(0u32);
    let forward = tokio::spawn(async move {
        let mut packet = vec![0u8; 65_536];
        while let Ok((len, _)) = front.recv_from(&mut packet).await {
            let _ = back.send_to(&packet[..len], server).await;
            passed.send_modify(|count| *count += 1);
        }
    });
    let stalled = tokio::spawn(Client::connect_direct(
        door.friend.clone(),
        door.srv.endpoint_id,
        Some(Route::Direct(front_addr)),
        false,
    ));
    let first = passed_on.wait_for(|count| *count > 0);
    let first = tokio::time::timeout(Duration::from_secs(20), first).await;
    first.expect("the stalled peer sent a packet").unwrap();
    // It has the server's one place: a client that comes now is told the server is busy.
    let early = door.dial(&door.friend, false).await.unwrap();
    let busy = ask(&early).await.unwrap_err();
    assert_eq!(busy.code, Exit::BUSY, "{busy:?}");
    early.close().await;
    // The deadline is counted from when the server took that up, handshake and all: two seconds
    // on, the place is the next client's, though the stalled peer is still sending.
    door.served(8).await;
    assert!(!stalled.is_finished(), "the stalled peer gave up by itself");
    stalled.abort();
    forward.abort();
    door.shut().await;
}

/// The names in `dir`, in order.
fn names_in(dir: &std::path::Path) -> Vec<String> {
    let mut names: Vec<String> = fs::read_dir(dir)
        .unwrap()
        .map(|entry| entry.unwrap().file_name().to_string_lossy().into_owned())
        .collect();
    names.sort();
    names
}

/// `koh serve` as a process of its own, killed when this is dropped; the lines it says on its
/// standard error, read as it says them.
struct Served {
    server: Child,
    said: std::sync::mpsc::Receiver<String>,
}

impl Drop for Served {
    fn drop(&mut self) {
        let _ = self.server.kill();
        let _ = self.server.wait();
    }
}

impl Served {
    fn spawn(serve: &mut Command) -> Self {
        use std::io::BufRead as _;
        let mut server = serve
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        let (tell, said) = std::sync::mpsc::channel();
        let lines = std::io::BufReader::new(server.stderr.take().unwrap()).lines();
        std::thread::spawn(move || lines.map_while(Result::ok).try_for_each(|l| tell.send(l)));
        Self { server, said }
    }

    /// What follows `label` on a line the server says as it starts, twenty seconds at most.
    fn says(&self, label: &str) -> String {
        let deadline = Instant::now() + Duration::from_secs(20);
        let mut all = String::new();
        loop {
            let long = deadline.saturating_duration_since(Instant::now());
            match self.said.recv_timeout(long) {
                Ok(line) => match line.strip_prefix(label) {
                    Some(rest) => return rest.trim().to_string(),
                    None => all.push_str(&line),
                },
                Err(_) => panic!("koh serve did not say {label:?}; it said {all:?}"),
            }
        }
    }
}

#[test]
fn a_key_that_is_a_symlink_is_read_as_the_file_it_leads_to() {
    // (koh has no anti-symlink mechanics. The one this replaced was a number written by hand
    // for each system, and the wrong one on arm64 Linux, where it refused nothing.)
    let tmp = TempDir::new("key-link");
    let (real, link) = (tmp.0.join("real.key"), tmp.0.join("link.key"));
    let made = load_or_create_key(Role::Client, Some(&real)).unwrap();
    std::os::unix::fs::symlink(&real, &link).unwrap();
    let read = load_or_create_key(Role::Client, Some(&link)).unwrap();
    assert_eq!(read.public(), made.public());
}

/// `koh` run with `args`, its configuration and runtime directory `dir`: how it ended, and what
/// it said on its standard output and its standard error.
fn koh(dir: &Path, args: &[&str]) -> (Option<i32>, String, String) {
    let mut koh = Command::new(env!("CARGO_BIN_EXE_koh"));
    koh.env("XDG_RUNTIME_DIR", dir)
        .env("KOH_CONFIG_DIR", dir)
        .args(args);
    let said = koh.stdin(Stdio::null()).output().unwrap();
    let text = |bytes: &[u8]| String::from_utf8_lossy(bytes).trim_end().to_string();
    (said.status.code(), text(&said.stdout), text(&said.stderr))
}

#[tokio::test]
async fn a_message_with_more_after_it_is_no_message() {
    let door = Door::open("more-after", ServeOptions::default()).await;
    let (client, key) = (door.client().await, &door.friend);
    // A request as it is sent, and one byte more inside its frame.
    let conn = client.connection();
    let (mut send, mut recv) = koh::net::open_authed_stream(&conn, key).await.unwrap();
    let none = Request::Exec {
        argv: Vec::new(),
        cwd: None,
    };
    let mut body = postcard::to_allocvec(&none).unwrap();
    body.push(0);
    let framed = [&u32::try_from(body.len()).unwrap().to_be_bytes()[..], &body].concat();
    koh::proto::send_framed(&mut send, &framed).await.unwrap();
    // The server reads no request in it, and answers none: it closes the connection.
    let answer = recv_msg::<koh::proto::Reply>(&mut recv, MAX_CTRL);
    let answer = tokio::time::timeout(Duration::from_secs(20), answer).await;
    assert!(matches!(answer, Ok(Err(_))), "{answer:?}");
    client.close().await;
    door.shut().await;
}

// ---- a real `koh serve`, real `koh connect` ---------------------------

/// Waits, twenty seconds at most, until `done` says so.
fn until(what: &str, mut done: impl FnMut() -> bool) {
    let deadline = Instant::now() + Duration::from_secs(20);
    while !done() {
        assert!(Instant::now() < deadline, "not in 20 s: {what}");
        std::thread::sleep(Duration::from_millis(20));
    }
}

fn signal(pid: &str, signal: &str) {
    let _ = Command::new("kill").args([signal, pid]).status();
}

/// All direct child pids of `ppid`.
fn children_of(ppid: i32) -> Vec<i32> {
    let Ok(out) = Command::new("ps").args(["-e", "-o", "pid=,ppid="]).output() else {
        return Vec::new();
    };
    String::from_utf8_lossy(&out.stdout)
        .lines()
        .filter_map(|line| {
            let mut fields = line.split_whitespace();
            let pid: i32 = fields.next()?.parse().ok()?;
            let parent: i32 = fields.next()?.parse().ok()?;
            (parent == ppid && pid > 1).then_some(pid)
        })
        .collect()
}

/// Whether `pid` is still a live `koh hold` process (guards against killing an unrelated reused pid).
fn is_koh_hold(pid: i32) -> bool {
    let Ok(out) = Command::new("ps")
        .args(["-o", "stat=,args=", "-p", &pid.to_string()])
        .output()
    else {
        return false;
    };
    let line = String::from_utf8_lossy(&out.stdout);
    let mut parts = line.split_whitespace();
    let Some(stat) = parts.next() else {
        return false;
    };
    !stat.starts_with('Z') && parts.any(|word| word == "hold")
}

/// A real `koh serve`, its configuration in the test's folder, and two keys it allows: a
/// client's (`cli_cfg`) and the relay's (`tap_cfg`).
struct Host {
    tmp: TempDir,
    /// The `koh` that serves.
    exe: PathBuf,
    served: Option<Served>,
    /// `koh hold` pids spawned by this host's servers (recorded before each server stops so they
    /// are still found after reparenting to PID 1).
    holds: std::collections::BTreeSet<i32>,
    port: u16,
    extra: Vec<String>,
    id: String,
}

impl Drop for Host {
    fn drop(&mut self) {
        // Record any `koh hold` children while the current `koh serve` is still their parent,
        // then stop `koh serve` so no new `koh hold` can be spawned while we tear them down.
        self.record_holds();
        self.served.take();
        for hold in std::mem::take(&mut self.holds) {
            if !is_koh_hold(hold) {
                continue;
            }
            // Find the PTY child before killing `koh hold` so it is not reparented to PID 1 first.
            let children = children_of(hold);
            let _ = fuxix::signal_to(-hold, 9);
            let _ = fuxix::signal_to(hold, 9);
            for child in children {
                let _ = fuxix::signal_to(-child, 9);
                let _ = fuxix::signal_to(child, 9);
            }
        }
    }
}

impl Host {
    fn start(tag: &str, extra: &[&str]) -> Self {
        let tmp = TempDir::new(tag);
        for dir in ["cli_cfg", "tap_cfg", "home", "crun"] {
            fs::create_dir_all(tmp.0.join(dir)).unwrap();
        }
        let mut host = Self {
            tmp,
            exe: env!("CARGO_BIN_EXE_koh").into(),
            served: None,
            holds: std::collections::BTreeSet::new(),
            port: 0,
            extra: extra.iter().map(|arg| arg.to_string()).collect(),
            id: String::new(),
        };
        host.serve();
        host
    }

    fn record_holds(&mut self) {
        if let Some(served) = &self.served
            && let Ok(pid) = i32::try_from(served.server.id())
        {
            self.holds.extend(children_of(pid));
        }
    }

    fn key(&self, who: &str) -> iroh::SecretKey {
        load_or_create_key(Role::Client, Some(&self.tmp.0.join(who).join("client.key"))).unwrap()
    }

    fn addr(&self) -> String {
        format!("127.0.0.1:{}", self.port)
    }

    /// Starts the server: the first time on a port the system gives it, and anew after `stop`
    /// on that port and the same state.
    fn serve(&mut self) {
        let mut serve = Command::new(&self.exe);
        serve.args([
            "serve",
            "--no-relay",
            "--shell",
            "/bin/sh",
            "--direct",
            &self.addr(),
        ]);
        for who in ["cli_cfg", "tap_cfg"] {
            serve.args(["--allow", &self.key(who).public().to_string()]);
        }
        serve
            .args(&self.extra)
            .env("KOH_CONFIG_DIR", self.tmp.0.join("srv_cfg"))
            .env("XDG_RUNTIME_DIR", self.tmp.0.join("run"))
            .env("HOME", self.tmp.0.join("home"));
        let served = Served::spawn(&mut serve);
        self.id = served.says("koh server id:");
        let bound: SocketAddr = served.says("listening:").parse().unwrap();
        self.port = bound.port();
        self.served = Some(served);
    }

    fn stop_by(&mut self, how: &str) {
        self.record_holds();
        let mut served = self.served.take().unwrap();
        signal(&served.server.id().to_string(), how);
        wait_child(&mut served.server, 15, "koh serve stop");
    }

    /// `koh connect` to this server in a terminal of the test's, running `program` there (none
    /// is the server's shell).
    fn attach(&self, program: &[String]) -> InTerminal {
        self.attach_on(InTerminal::pty(), program, true)
    }

    fn attach_on(&self, pty: (fs::File, fs::File), program: &[String], its: bool) -> InTerminal {
        let addr = self.addr();
        let mut args = vec![self.id.as_str(), "--direct", &addr];
        if !program.is_empty() {
            args.push("--");
            args.extend(program.iter().map(String::as_str));
        }
        let (config, runtime) = (self.tmp.0.join("cli_cfg"), self.tmp.0.join("crun"));
        InTerminal::connect_on(pty, &config, &runtime, &args, its)
    }

    /// `koh connect --session NAME` to this server, in a terminal of the test's.
    fn session(&self, name: &str) -> InTerminal {
        self.session_with(name, &[])
    }

    /// `koh connect --session NAME MORE...`.
    fn session_with(&self, name: &str, more: &[&str]) -> InTerminal {
        self.session_on(InTerminal::pty(), name, more)
    }

    /// `koh connect --session NAME MORE...` on a terminal of the test's.
    fn session_on(&self, pty: (fs::File, fs::File), name: &str, more: &[&str]) -> InTerminal {
        let addr = self.addr();
        let mut args = vec![self.id.as_str(), "--direct", &addr, "--session", name];
        args.extend(more);
        let (config, runtime) = (self.tmp.0.join("cli_cfg"), self.tmp.0.join("crun"));
        InTerminal::connect_on(pty, &config, &runtime, &args, true)
    }

    /// A client of this server's in this process, with the client's key.
    async fn client(&self) -> Client {
        let (id, addr) = (self.id.parse().unwrap(), self.addr().parse().unwrap());
        let route = Some(Route::Direct(addr));
        Client::connect_direct(self.key("cli_cfg"), id, route, true)
            .await
            .unwrap()
    }

    /// `koh WORD SERVER MORE...` to this server: how it ended, and what it printed.
    fn said(&self, word: &str, more: &[&str]) -> (Option<i32>, String) {
        let addr = self.addr();
        let mut koh = self.koh(&[word, &self.id, "--direct", &addr]);
        let out = run_bounded(koh.args(more), 20, word);
        (
            out.status.code(),
            String::from_utf8_lossy(&out.stdout).into_owned(),
        )
    }

    /// A `koh` of the client's, with its key and a runtime directory of its own.
    fn koh(&self, args: &[&str]) -> Command {
        let mut koh = Command::new(env!("CARGO_BIN_EXE_koh"));
        koh.args(args)
            .env("KOH_CONFIG_DIR", self.tmp.0.join("cli_cfg"))
            .env("XDG_RUNTIME_DIR", self.tmp.0.join("crun"))
            .env("HOME", self.tmp.0.join("home"))
            .stdin(Stdio::null())
            .stdout(Stdio::null());
        koh
    }
}

#[test]
fn koh_connect_in_a_terminal_has_its_keys_and_ends_when_the_program_does() {
    let host = Host::start("connect-tty", &[]);
    // The detach key, Ctrl-] and a dot: koh leaves with 0, and the program, which had the
    // client's TERM, is hung up.
    let pid = host.tmp.0.join("pid");
    let script = "echo $$ > \"$0\"; echo \"READY-$TERM\"; exec sleep 60";
    let program = ["sh", "-c", script, pid.to_str().unwrap()].map(String::from);
    let mut first = host.attach(&program);
    first.until("the terminal shows READY", |tty| {
        tty.drew(0, b"READY-xterm-256color")
    });
    first.types(b"\x1d.");
    assert_eq!(first.ends(), Some(0));
    let pid = fs::read_to_string(&pid).unwrap();
    until("the program is hung up", || !pid_running(pid.trim()));
    // koh's key typed twice is the key's own byte, typed to the program; and C-b is no key of
    // koh's: it is the program's as it is typed.
    let program = "stty -icanon -echo; echo READY; od -An -tx1 -N2 | tr -s ' '; head -c 1 >/dev/null; stty size; head -c 1 >/dev/null; exit 7";
    let mut second = host.attach(&sh(program));
    second.until("the terminal shows READY", |tty| tty.drew(0, b"READY"));
    second.types(b"\x1d\x1d\x02");
    second.until("the program reads the two bytes", |tty| {
        tty.drew(0, b"1d 02")
    });
    // The terminal's size is the program's, also when it changes.
    let size = fuxix::Winsize {
        rows: 30,
        cols: 100,
        xpixel: 1000,
        ypixel: 600,
    };
    fuxix::set_winsize(second.tty(), size).unwrap();
    // (The client looks at its terminal's size ten times a second.)
    std::thread::sleep(Duration::from_millis(300));
    second.types(b"x");
    second.until("the program has the terminal's size", |tty| {
        tty.drew(0, b"30 100")
    });
    // The program's end is the end of `koh connect`, with the program's status: nobody has to
    // type the detach key at a program that is over. No local files were created.
    second.types(b"y");
    assert_eq!(second.ends(), Some(7));
    assert_eq!(names_in(&host.tmp.0.join("crun")), [""; 0]);
}

#[test]
fn a_program_that_draws_nothing_until_it_is_typed_to_is_typed_to() {
    // (As cat, but what it gives back is no echo: the terminal here echoes until koh has it raw.)
    let host = Host::start("cat", &[]);
    let mut tty = host.attach(&sh("exec tr x y"));
    tty.types(b"xxx\n");
    tty.until("it gives back what it was typed", |tty| tty.drew(0, b"yyy"));
    tty.types(b"\x1d.");
    assert_eq!(tty.ends(), Some(0));
}

#[test]
fn koh_connect_runs_its_program_again_when_the_link_comes_back() {
    let mut host = Host::start("again", &[]);
    // No program is the server's shell, as a login shell.
    let mut tty = host.attach(&[]);
    tty.types(b"echo \"up$0\"\n");
    tty.until("the login shell runs", |tty| tty.drew(0, b"up-sh"));
    let mut named = host.session("again");
    let (_shell, _) = shell_of(&named, &host.tmp.0.join("again.pid"));
    // Each line typed, in hex: what a program run anew is sent of the keys typed while down.
    let mut hex = host.attach(&sh(
        "echo ready; while IFS= read -r l; do printf %s \"$l\" | od -An -tx1; done",
    ));
    hex.until("it runs", |t| t.drew(0, b"ready"));
    // Stopped as Ctrl-C does, and as a service is told to end (`systemctl restart`): its
    // clients hear of it at once, and not after the eight seconds of silence that end a link
    // that died. What is typed meanwhile is held: typed into the session, which lives on, and
    // dropped for a program that is run anew, which it was not typed to.
    for how in ["-INT", "-TERM"] {
        let drawn = [tty.drawn.len(), named.drawn.len(), hex.drawn.len()];
        host.stop_by(how);
        let told = Instant::now();
        for (t, drawn) in [&mut tty, &mut named, &mut hex].into_iter().zip(drawn) {
            t.until("link down", |t| t.drew(drawn, b"no link"));
        }
        for t in [&mut tty, &mut named] {
            t.types(format!("echo back-''{how}\n").as_bytes());
        }
        // An Escape that waits to be a key, or a Ctrl-] that waits for the next.
        hex.types(if how == "-INT" { b"\x1b" } else { b"\x1d" });
        assert!(told.elapsed() < Duration::from_secs(5), "{how}");
        host.serve();
        let (back, again) = (format!("back-{how}"), format!("again-{how}"));
        named.until("held input after reconnect", |t| {
            t.drew(drawn[1], back.as_bytes())
        });
        tty.until("a new shell's prompt", |t| t.drew(drawn[0], b"$ "));
        tty.types(format!("echo again-''{how}\n").as_bytes());
        tty.until("the program runs anew", |t| {
            t.drew(drawn[0], again.as_bytes())
        });
        assert!(!tty.drew(drawn[0], back.as_bytes()), "{how}");
        hex.until("run anew", |t| t.drew(drawn[2], b"ready"));
        hex.types(b"x\n");
        hex.until("a key typed after", |t| t.drew(drawn[2], b" 78"));
        assert!(
            !hex.drew(drawn[2], b" 1b") && !hex.drew(drawn[2], b" 1d"),
            "{how}"
        );
    }
    hex.types(b"\x04");
    assert_eq!(hex.ends(), Some(0));
    named.types(b"exit\n");
    assert_eq!(named.ends(), Some(0));
    tty.types(b"exit 3\n");
    assert_eq!(tty.ends(), Some(3));
}

/// Types into a session's shell that it writes its pid to `file`: the shell is killed when the
/// guard goes, however the test ends (and its session with it).
fn shell_of(tty: &InTerminal, file: &Path) -> (KillPid, String) {
    tty.types(format!("echo $$ > '{}'\n", file.display()).as_bytes());
    let shell = KillPid::new(file.to_path_buf());
    let pid = shell.pid();
    (shell, pid)
}

#[test]
fn a_session_outlives_its_client_and_koh_serve_and_ends_with_its_program() {
    let mut host = Host::start("sess", &[]);
    let start = host.tmp.0.join("start");
    fs::create_dir(&start).unwrap();
    let in_start = ["-C", start.to_str().unwrap()];
    let mut first = host.session_with("work", &in_start);
    let (mut shell, pid) = shell_of(&first, &host.tmp.0.join("shell.pid"));
    first.types(b"echo first-''drawn\n");
    first.until("the shell runs", |tty| tty.drew(0, b"first-drawn"));
    // Its client killed, the session lives on: a new client is shown its screen as it is, and
    // types into the same shell.
    drop(first);
    let mut tty = host.session_with("work", &in_start);
    tty.until("the screen is redrawn", |tty| tty.drew(0, b"first-drawn"));
    let same = format!("same-{pid}");
    tty.types(b"echo same-$$\n");
    tty.until("the same shell", |tty| tty.drew(0, same.as_bytes()));
    // `koh serve` restarted: the client attaches again by itself, and is redrawn.
    // The folder it was started in is gone by then: it is the session's no more, and the
    // client that asked for it is attached all the same.
    let drawn = tty.drawn.len();
    host.stop_by("-TERM");
    tty.until("link down", |tty| tty.drew(drawn, b"no link"));
    fs::remove_dir(&start).unwrap();
    host.serve();
    tty.until("redrawn after the restart", |tty| {
        tty.drew(drawn, same.as_bytes())
    });
    tty.types(b"echo again-$$\n");
    let again = format!("again-{pid}");
    tty.until("the same shell again", |tty| {
        tty.drew(drawn, again.as_bytes())
    });
    assert_eq!(
        host.said("sessions", &[]),
        (Some(0), "work\tattached\n".into())
    );
    // The program's end is the session's: its socket goes, and so does it.
    tty.types(b"exit 4\n");
    assert_eq!(tty.ends(), Some(4));
    shell.dead_within(5, "the session's shell");
    assert_eq!(host.said("sessions", &[]), (Some(0), String::new()));
    assert_eq!(names_in(&host.tmp.0.join("run/koh/sessions")), [""; 0]);
    let output = host.said("output", &["--session", "work"]);
    assert_eq!(output.0, Some(127));
}

/// What a terminal shows, after `prefed` (what it had before) and what it was sent: the screen
/// shown, its rows with their looks, the cursor and whether it is shown, and the input modes.
fn state(prefed: &[u8], drawn: &[u8]) -> String {
    let mut term = fux_vt::Term::new(80, 24);
    term.feed(prefed);
    term.feed(drawn);
    let shown = term.shown();
    let rows = fux_vt::files::render(&term, shown.which()).map(|files| files.styled);
    let (cursor, modes) = (shown.cursor(), fux_vt::files::modes(&term));
    let at = (cursor.row(), cursor.col(), shown.cursor_shown());
    format!("alt {} at {at:?}; {modes}\n{rows:?}", shown.is_alt())
}

/// Waits until each terminal of `others`, after what it had before, is in the state the
/// `reference` is in, once that has `ready` in it.
fn same_state(
    what: &str,
    reference: &mut InTerminal,
    others: &mut [(&mut InTerminal, &[u8])],
    ready: &str,
) {
    let deadline = Instant::now() + Duration::from_secs(20);
    loop {
        reference.until(what, |_| true);
        let want = state(b"", &reference.drawn);
        let mut same = want.contains(ready);
        for (tty, prefed) in others.iter_mut() {
            tty.until(what, |_| true);
            same &= state(prefed, &tty.drawn) == want;
        }
        if same {
            return;
        }
        if Instant::now() > deadline {
            for (tty, prefed) in others.iter() {
                assert_eq!(state(prefed, &tty.drawn), want, "{what}");
            }
            panic!("{what}: not {ready:?} in 20 s: {want}");
        }
        std::thread::sleep(Duration::from_millis(20));
    }
}

#[test]
fn each_terminal_attached_shows_the_sessions_screen_and_gets_its_own_back() {
    let host = Host::start("sess-redraw", &[]);
    // On the main screen, text and a cursor in bold that the alternate screen saves; on that,
    // modes, a scroll region, a red pen and a wrap that waits at a row's end. A key: what is
    // written then wraps and scrolls in the region, and the main screen is back with its
    // cursor. A key: the program ends.
    let script = concat!(
        "stty raw -echo; ",
        "printf 'main-one\\r\\nmain-two\\r\\n\\033[1m\\033[3;4H\\033[?1049h'; ",
        "printf '\\033[mon-alt\\033[?2004h\\033[?1002h\\033[2;10r\\033[31m\\033[5;1H%78sZQ' ''; ",
        "head -c 1 >/dev/null; ",
        "printf 'AB\\n\\n\\n\\n\\n\\n\\nCD\\033[?1049lback'; ",
        "head -c 1 >/dev/null",
    );
    let mut one = host.session_with("redraw", &["--", "sh", "-c", script]);
    one.until("the alternate screen", |tty| tty.drew(0, b"ZQ"));
    // Each terminal attached since shows what the first does: one as a new terminal is, and
    // one with a screen, a pen and a scroll region of its own.
    let mut two = host.session("redraw");
    let mut three = host.session("redraw");
    let away: &[u8] = b"old-main\r\n\x1b[3;5r\x1b[44m";
    same_state(
        "the redraw",
        &mut one,
        &mut [(&mut two, b""), (&mut three, away)],
        "ZQ",
    );
    // What either types is the session's, and each shows what it draws next.
    two.types(b"k");
    same_state(
        "back on the main screen",
        &mut one,
        &mut [(&mut two, b""), (&mut three, away)],
        "back",
    );
    let (code, screen) = host.said("output", &["--session", "redraw"]);
    assert!(
        code == Some(0) && screen.contains("main-two") && screen.contains("back"),
        "{screen}"
    );
    one.types(b"k");
    assert_eq!(
        (one.ends(), two.ends(), three.ends()),
        (Some(0), Some(0), Some(0))
    );
    // Left, a terminal shows what it had: none of the session's.
    let left = state(away, &three.drawn);
    assert!(
        left.contains("old-main") && !left.contains("back") && left.starts_with("alt false"),
        "{left}"
    );
}

/// A terminal of 80 by 24 that was sent `bytes`.
fn fed(bytes: &[u8]) -> fux_vt::Term {
    let mut term = fux_vt::Term::new(80, 24);
    term.feed(bytes);
    term
}

/// What of a terminal is its user's: its scrollback and main screen, which screen is shown, its
/// colours, the tab stops, each screen's keyboard flags with those pushed beneath (kitty keeps the
/// alternate screen's for the next program there), its title with those put aside, its scroll
/// region, the character set in use and autowrap. (Read by asking it: the flags are popped and the titles
/// brought back, to be read.)
fn users(mut term: fux_vt::Term) -> String {
    let main = fux_vt::files::render(&term, fux_vt::Which::Main).map(|files| files.styled);
    let history = term.take(0).history;
    let (margins, wrap) = (term.margins(), term.shown().autowrap());
    // (The character set in use: what a `q` printed is.)
    term.feed(b"\x1b[Hq");
    let shown = fux_vt::files::render(&term, fux_vt::Which::Main).map(|files| files.screen);
    let charset = shown.unwrap_or_default().chars().next();
    let colours: Vec<_> = (0..=255).map(|n| term.palette(n)).collect();
    let colours = (colours, term.foreground(), term.background());
    let mut tabs = vec![];
    term.feed(b"\x1b[H");
    while tabs.last() != Some(&term.shown().cursor().col()) {
        tabs.push(term.shown().cursor().col());
        term.feed(b"\t");
    }
    let alt = term.shown().is_alt();
    let mut flags = vec![];
    for screen in ["\x1b[?1049l", "\x1b[?1049h"] {
        term.feed(screen.as_bytes());
        for _ in 0..3 {
            flags.push(term.shown().modes().keys);
            term.feed(b"\x1b[<1u");
        }
    }
    let mut titles = vec![term.title().to_string()];
    for _ in 0..4 {
        term.feed(b"\x1b[23t");
        titles.push(term.title().to_string());
    }
    format!(
        "alt {alt}; {colours:?}\ntabs {tabs:?}, flags {flags:?}, titles {titles:?}, margins \
         {margins:?}, charset {charset:?}, autowrap {wrap}\n{history:?}\n{main:?}"
    )
}

#[test]
fn what_is_the_users_of_a_terminal_is_as_it_was_after_a_session_whatever_its_program_did() {
    let mut host = Host::start("sess-users", &[]);
    // The user's terminal: lines scrolled off, colours of its own, two titles put aside, tab
    // stops of its own, two entries of keyboard flags on each screen, a scroll region, DEC line
    // drawing in use, autowrap off, and a prompt on the region's last row.
    let scrolled: String = (0..30).map(|n| format!("line {n}\r\n")).collect();
    let user = [
        scrolled.as_str(),
        "\x1b]4;1;#123456\x07\x1b]10;#aabbcc\x07\x1b]11;#010203\x07",
        "\x1b]2;first\x07\x1b[22t\x1b]2;second\x07\x1b[22t\x1b]2;mine\x07",
        "\x1b[3g\x1b[5G\x1bH\x1b[13G\x1bH\x1b[70G\x1bH\r\x1b[>1u\x1b[>5u",
        "\x1b[?1049h\x1b[>7u\x1b[>9u\x1b[?1049l\x1b[3;20r\x1b[?7l\x1b[20;1H\x1b(0$ ",
    ]
    .concat();
    let fresh = || fed(user.as_bytes());
    // The program resets the terminal whole, sets and gives back a colour, brings back five
    // titles, pops nine entries of flags, names the window, and pushes flags of its own.
    let script = concat!(
        "printf '\\033c\\033]4;1;#ff0000\\007\\033]104\\007\\033[23t\\033[23t\\033[23t\\033[23t\\033[23t'; ",
        "printf '\\033[<9u\\033]2;evil\\007\\033]11;#ffffff\\007\\033[>3u\\033[3g\\033[?1000hready'; ",
        "head -c 1 >/dev/null",
    );
    let mut tty = host.session_with("users", &["--", "sh", "-c", script]);
    tty.until("the program's drawing", |tty| tty.drew(0, b"ready"));
    // Shown meanwhile: the program's screen, its text as it is (not in the user's line drawing),
    // with its flags in koh's entry.
    let shown = |tty: &InTerminal| {
        let mut shown = fresh();
        shown.feed(&tty.drawn);
        let text = fux_vt::files::render(&shown, fux_vt::Which::Alt).map(|files| files.screen);
        let keys = shown.shown().modes().keys;
        shown.shown().is_alt() && keys == 3 && text.is_some_and(|text| text.contains("ready"))
    };
    assert!(shown(&tty), "{:?}", tty.drawn);
    // The link lost and back: still nothing of the user's taken.
    let drawn = tty.drawn.len();
    host.stop_by("-TERM");
    tty.until("link down", |tty| tty.drew(drawn, b"no link"));
    host.serve();
    let drawn = tty.drawn.len();
    tty.until("drawn again", |tty| tty.drew(drawn, b"ready") && shown(tty));
    tty.types(b"\x1d.");
    assert_eq!(tty.ends(), Some(0));
    let mut after = fresh();
    after.feed(&tty.drawn);
    assert_eq!(
        users(after),
        users(fresh()),
        "{:?}",
        String::from_utf8_lossy(&tty.drawn)
    );
    // And what was said of it: none of the program's own resets, colours, titles or flags.
    let drawn = String::from_utf8_lossy(&tty.drawn);
    for never in [
        "\x1bc", "\x1b]4", "\x1b]104", "\x1b]11", "\x1b[23t", "\x1b[<9u", "evil", "\x1b[3g",
    ] {
        assert!(!drawn.contains(never), "{never:?} in {drawn:?}");
    }
    // End the session cleanly so `head -c 1` and `koh hold users` do not outlive the test.
    let mut end = host.session("users");
    end.types(b"\n");
    assert_eq!(end.ends(), Some(0));
}

#[test]
fn dropping_a_test_host_ends_any_sessions_it_left_behind() {
    let mut host = Host::start("sess-drop", &[]);
    let pid = host.tmp.0.join("child.pid");
    let script = "echo $$ > \"$0\"; head -c 1 >/dev/null";
    let mut tty = host.session_with("orphan", &["--", "sh", "-c", script, pid.to_str().unwrap()]);
    until("the session's program wrote its pid", || {
        fs::read_to_string(&pid).is_ok_and(|s| !s.trim().is_empty())
    });
    let child = fs::read_to_string(&pid).unwrap().trim().to_string();
    let hold = parent_of(&child);
    assert!(pid_running(&hold) && pid_running(&child));
    tty.types(b"\x1d.");
    assert_eq!(tty.ends(), Some(0));
    // Also survive a server restart (reparenting `koh hold` to PID 1) before `Host` drops.
    host.stop_by("-TERM");
    host.serve();
    assert!(pid_running(&hold) && pid_running(&child));
    drop(host);
    until("koh hold is gone after Host::drop", || !pid_running(&hold));
    until("the session's program is gone after Host::drop", || {
        !pid_running(&child)
    });
}

/// A session's socket's first word, as `koh serve` says it (`Hello::Frames`, 4, of 80 by 24; 1 is
/// koh 0.20's `Attach`), and then what is typed, each a frame of the socket's.
fn attach_and_type(
    hello: u8,
    size: (u16, u16),
    typed: &[u8],
) -> Result<Vec<u8>, std::num::TryFromIntError> {
    let size = ViewSize {
        cols: size.0,
        rows: size.1,
        xpixel: 0,
        ypixel: 0,
    };
    let hello = [vec![hello], postcard::to_allocvec(&size).unwrap()].concat();
    let typed = postcard::to_allocvec(&ViewInput::Bytes(typed.to_vec())).unwrap();
    let frame =
        |body: &[u8]| u32::try_from(body.len()).map(|n| [&n.to_be_bytes()[..], body].concat());
    Ok([frame(&hello)?, frame(&typed)?].concat())
}

/// The pid of `pid`'s parent.
fn parent_of(pid: &str) -> String {
    let ps = Command::new("ps").args(["-o", "ppid=", "-p", pid]).output();
    String::from_utf8(ps.unwrap().stdout)
        .unwrap()
        .trim()
        .to_string()
}

#[test]
fn a_session_that_ends_takes_away_its_own_socket_and_no_other() {
    let host = Host::start("sess-own", &[]);
    let socket = host.tmp.0.join("run/koh/sessions/own");
    // A program that, once it is typed to, draws more than a client that takes nothing can be
    // sent, and ends.
    let script = "echo $$ > \"$0\"; read go; head -c 3000000 /dev/zero | tr '\\0' x";
    let pid = host.tmp.0.join("pid");
    let mut first = host.session_with("own", &["--", "sh", "-c", script, pid.to_str().unwrap()]);
    let shell = KillPid::new(pid);
    let old = parent_of(&shell.pid());
    first.until("the session runs", |_| socket.exists());
    drop(first);
    // A client of the session's own that takes nothing: the session's end waits on it.
    let mut stalled = std::os::unix::net::UnixStream::connect(&socket).unwrap();
    stalled
        .write_all(&attach_and_type(4, (80, 24), b"go\n").unwrap())
        .unwrap();
    until("the program's end takes the socket away", || {
        !socket.exists()
    });
    // Meanwhile a session of that name starts anew; and then the old one ends.
    let mut tty = host.session("own");
    let (_shell, _) = shell_of(&tty, &host.tmp.0.join("new.pid"));
    stalled
        .set_read_timeout(Some(Duration::from_secs(20)))
        .unwrap();
    let mut taken = Vec::new();
    stalled.read_to_end(&mut taken).unwrap();
    until("the old session is gone", || !pid_running(&old));
    // The new one's socket is its own still: it is there, and the session is found by it.
    assert!(socket.exists());
    assert_eq!(
        host.said("sessions", &[]),
        (Some(0), "own\tattached\n".into())
    );
    tty.types(b"exit\n");
    assert_eq!(tty.ends(), Some(0));
}

#[test]
fn a_client_that_takes_nothing_as_the_program_ends_is_sent_its_last_screen_and_code() {
    let host = Host::start("sess-drain", &[]);
    let socket = host.tmp.0.join("run/koh/sessions/drain");
    // A program that, once it is typed to, draws far more than a client that takes nothing can
    // be sent (every row anew, again and again), then its last screen, and ends.
    let script = concat!(
        "read go; awk 'BEGIN { for (i = 0; i < 20000; i++) { for (j = 0; j < 60; j++) ",
        "printf \"%d \", i + j; print \"\" } }'; printf '\\033[2J\\033[Hthe-last-screen'; exit 3"
    );
    let mut first = host.session_with("drain", &["--", "sh", "-c", script]);
    first.until("the session runs", |_| socket.exists());
    drop(first);
    let read_all = |mut sock: std::os::unix::net::UnixStream| {
        sock.set_read_timeout(Some(Duration::from_secs(30)))
            .unwrap();
        let mut taken = Vec::new();
        sock.read_to_end(&mut taken).unwrap();
        taken
    };
    // Attached as koh 0.20 attached: refused, unanswered.
    let mut old = std::os::unix::net::UnixStream::connect(&socket).unwrap();
    // (Its first word only: what was sent and not read would reset the connection.)
    let hello = attach_and_type(1, (80, 24), b"").unwrap();
    old.write_all(&hello[..9]).unwrap();
    assert_eq!(read_all(old), b"");
    // Attached by a client that takes nothing for longer after the program's end than a session
    // waited before, and then takes all: it has the last screen, and the program's code.
    let mut stalled = std::os::unix::net::UnixStream::connect(&socket).unwrap();
    stalled
        .write_all(&attach_and_type(4, (400, 100), b"go\n").unwrap())
        .unwrap();
    until("the program's end takes the socket away", || {
        !socket.exists()
    });
    std::thread::sleep(Duration::from_secs(4));
    let taken = read_all(stalled);
    let (mut term, mut rest, mut code) = (fux_vt::Term::new(400, 100), &taken[..], None);
    let mut first = true;
    while let [a, b, c, d, more @ ..] = rest {
        let length = u32::from_be_bytes([*a, *b, *c, *d]) as usize;
        let (body, after) = more.split_at(length);
        if !std::mem::take(&mut first) {
            match postcard::from_bytes::<ViewOutput>(body).unwrap() {
                ViewOutput::Bytes(bytes) => term.feed(&bytes),
                ViewOutput::Exit(exit) => code = Some(exit),
            }
        }
        rest = after;
    }
    let screen = fux_vt::files::render(&term, fux_vt::Which::Main).map(|files| files.screen);
    let screen = screen.unwrap_or_default();
    assert!(
        code == Some(3) && screen.starts_with("the-last-screen"),
        "{code:?} {} bytes: {:?}",
        taken.len(),
        screen.get(..200)
    );
}

#[test]
fn terminals_of_other_sizes_each_show_the_part_of_the_screen_they_have_room_for() {
    let host = Host::start("sess-sizes", &[]);
    // A program that draws its screen anew whenever its size changes: each row the last digit of
    // its number, all of it, the first saying the size.
    let script = concat!(
        "echo $$ > \"$0\"; stty raw -echo; old=; while :; do s=$(stty size); if [ \"$s\" != \"$old\" ]; then old=$s; ",
        "set -- $s; printf '\\033[H\\033[2J'; i=1; while [ $i -le $1 ]; do ",
        "printf '\\033[%d;1H%s' $i \"$(printf \"%${2}s\" '' | tr ' ' $((i % 10)))\"; i=$((i + 1)); done; ",
        "printf '\\033[1;1Hsize-%s-%s' $2 $1; fi; sleep 0.05; done",
    );
    let winsize = |(cols, rows)| fuxix::Winsize {
        rows,
        cols,
        xpixel: 0,
        ypixel: 0,
    };
    let pty = |cols, rows| fuxix::pty(winsize((cols, rows))).unwrap();
    // What a terminal of `cols` by `rows` shows of the program's screen of `of`: the part it has
    // room for, and nothing beside.
    let wanted = |(cols, rows): (u16, u16), of: (u16, u16)| -> Vec<String> {
        let size = format!("size-{}-{}", of.0, of.1);
        let row = |y: u16| match y {
            0 => format!("{size}{}", "1".repeat(usize::from(of.0) - size.len())),
            y => ((y + 1) % 10).to_string().repeat(of.0.into()),
        };
        let row = |y| row(y).chars().take(cols.min(of.0).into()).collect();
        (0..rows)
            .map(|y| if y < of.1 { row(y) } else { String::new() })
            .collect()
    };
    let pid = host.tmp.0.join("pid");
    let program = ["--", "sh", "-c", script, pid.to_str().unwrap()];
    let mut one = host.session_on(pty(80, 24), "sizes", &program);
    let _program = KillPid::new(pid);
    one.until("drawn", |tty| tty.drew(0, b"size-80-24"));
    let mut two = host.session_on(pty(100, 30), "sizes", &[]);
    let mut terms = [(80, 24), (100, 30)].map(|(cols, rows)| (fux_vt::Term::new(cols, rows), 0));
    // Each terminal, as the program is of `of`: its own size, and resized to it.
    let mut each_shows = |mut ttys: [&mut InTerminal; 2],
                          sizes: [(u16, u16); 2],
                          of: (u16, u16)| {
        let deadline = Instant::now() + Duration::from_secs(20);
        loop {
            let mut shown = Vec::new();
            for ((tty, (term, fed)), size) in ttys.iter_mut().zip(&mut terms).zip(sizes) {
                if (term.shown().cols(), term.shown().rows()) != (size.0.into(), size.1.into()) {
                    term.feed(&tty.drawn[*fed..]);
                    *fed = tty.drawn.len();
                    term.resize(size.0.into(), size.1.into(), None);
                    fuxix::set_winsize(tty.tty(), winsize(size)).unwrap();
                }
            }
            for (tty, (term, fed)) in ttys.iter_mut().zip(&mut terms) {
                tty.until("drawing", |_| true);
                term.feed(&tty.drawn[*fed..]);
                *fed = tty.drawn.len();
                let screen =
                    fux_vt::files::render(term, fux_vt::Which::Alt).map(|files| files.screen);
                let lines = screen.unwrap_or_default();
                shown.push(
                    lines
                        .lines()
                        .map(|l| l.trim_end().to_string())
                        .collect::<Vec<_>>(),
                );
            }
            let wanted = sizes.map(|size| wanted(size, of)).to_vec();
            if shown == wanted {
                return;
            }
            assert!(Instant::now() < deadline, "{of:?}: {shown:#?}");
            std::thread::sleep(Duration::from_millis(50));
        }
    };
    // The last terminal attached or resized gives the program its size; each shows its part.
    each_shows([&mut one, &mut two], [(80, 24), (100, 30)], (100, 30));
    each_shows([&mut one, &mut two], [(60, 20), (100, 30)], (60, 20));
    each_shows([&mut one, &mut two], [(60, 20), (120, 40)], (120, 40));
    each_shows([&mut one, &mut two], [(60, 20), (50, 10)], (50, 10));
    one.types(b"\x1d.");
    two.types(b"\x1d.");
    assert_eq!((one.ends(), two.ends()), (Some(0), Some(0)));
}

#[test]
fn a_terminal_that_stops_taking_a_sessions_drawing_is_put_back_once_it_takes_again() {
    let host = Host::start("sess-stopped", &[]);
    let fresh = || fed(b"line\r\n\x1b[3;20r\x1b[20;1H\x1b[>1u$ ");
    // (Every cell of another colour than the one before it: a screen of it is many bytes. Told
    // to, it draws its last screen and ends.)
    let draws = r"echo $$ > $0; trap 'printf '\''\033[2J\033[HLAST-SCREEN'\''; exit 3' USR1; while :; do printf '\033[31mfl\033[32moo\033[33md-\033[34mof\033[35m-l\033[36min\033[37mes'; done";
    // A terminal stopped in the middle of the drawing (nobody reads it), and koh told to end, or
    // left, or the program ends: once the terminal takes again (or at once, if it has room for
    // that), it is put back, the program's last screen shown first, and what was the user's is as
    // it was.
    for (n, how) in ["-TERM", "-HUP", "", "end"].into_iter().enumerate() {
        let pty = InTerminal::pty();
        let slave = pty.1.try_clone().unwrap();
        let pid = host.tmp.0.join(format!("pid{n}"));
        let program = ["--", "sh", "-c", draws, pid.to_str().unwrap()];
        let mut tty = host.session_on(pty, &format!("stopped{n}"), &program);
        let program = KillPid::new(pid);
        tty.until("the flood is drawn", |tty| tty.drew(0, b"es"));
        InTerminal::takes_no_more(&slave);
        match how {
            "end" => {
                signal(&program.pid(), "-USR1");
                std::thread::sleep(Duration::from_secs(2));
                // (Taken slowly at first: koh hears of the end while the terminal is still behind.)
                for _ in 0..150 {
                    let mut some = [0u8; 1024];
                    if let Ok(n @ 1..) = tty.tty().read(&mut some) {
                        tty.drawn.extend_from_slice(&some[..n]);
                    }
                    std::thread::sleep(Duration::from_millis(10));
                }
            }
            "" => {
                tty.types(b"\x1d.");
                std::thread::sleep(Duration::from_secs(2));
            }
            how => {
                signal(&tty.koh.id().to_string(), how);
                std::thread::sleep(Duration::from_millis(300));
            }
        }
        assert_eq!(tty.ends(), Some(if how == "end" { 3 } else { 0 }), "{how}");
        if how == "end" {
            let drawn = String::from_utf8_lossy(&tty.drawn);
            let (last, left) = (drawn.rfind("LAST-SCREEN"), drawn.rfind("\x1b[?1049l"));
            assert!(last.is_some() && last < left, "{last:?} {left:?}");
        }
        let mut after = fresh();
        after.feed(&tty.drawn);
        assert_eq!(users(after), users(fresh()), "{how}");
    }
}

#[test]
fn first_attaches_at_once_start_one_program() {
    let host = Host::start("sess-race", &[]);
    let runtime = tokio::runtime::Runtime::new().unwrap();
    let pids = runtime.block_on(async {
        let mut clients = Vec::new();
        for _ in 0..16 {
            clients.push(host.client().await);
        }
        let asks = Connect {
            size: ViewSize {
                cols: 80,
                rows: 24,
                xpixel: 0,
                ypixel: 0,
            },
            term: String::new(),
            argv: sh("echo pid-$$-; exec sleep 60"),
            cwd: None,
            session: Some("race".into()),
            create: true,
        };
        // Sixteen clients ask at once to attach to a session that is not there; each is shown
        // the pid of the program it attached to.
        let mut attaching = tokio::task::JoinSet::new();
        for client in clients {
            let asks = Request::Connect(asks.clone());
            attaching.spawn(async move {
                let (send, mut recv) = client.request(&asks).await.unwrap();
                let mut drawn = Vec::new();
                loop {
                    let next = recv_msg::<ViewOutput>(&mut recv, VIEW_FRAME);
                    let next = tokio::time::timeout(Duration::from_secs(20), next).await;
                    let ViewOutput::Bytes(bytes) = next.unwrap().unwrap() else {
                        panic!("the program ended");
                    };
                    drawn.extend(bytes);
                    let drawn = String::from_utf8_lossy(&drawn);
                    if let Some(pid) = drawn.split("pid-").nth(1).and_then(|at| at.split_once('-'))
                    {
                        return (pid.0.to_string(), client, send, recv);
                    }
                }
            });
        }
        let mut pids = std::collections::BTreeSet::new();
        let mut attached = Vec::new();
        while let Some(joined) = attaching.join_next().await {
            let (pid, client, send, recv) = joined.unwrap();
            pids.insert(pid);
            attached.push((client, send, recv));
        }
        pids
    });
    for pid in &pids {
        signal(pid, "-KILL");
    }
    // One program, which they share.
    assert_eq!(pids.len(), 1, "{pids:?}");
}

#[test]
fn what_a_program_writes_as_it_ends_reaches_koh_connect_with_no_session() {
    // A program on a pty of its own that writes its last word and ends at once: each time, the
    // client is sent all of it, then its code.
    let host = Host::start("connect-last", &[]);
    let runtime = tokio::runtime::Runtime::new().unwrap();
    let runs = 200;
    let lost = runtime.block_on(async {
        let client = host.client().await;
        let asks = Request::Connect(Connect {
            size: ViewSize {
                cols: 80,
                rows: 24,
                xpixel: 0,
                ypixel: 0,
            },
            term: String::new(),
            argv: sh("printf the-last-word; exit 3"),
            cwd: None,
            session: None,
            create: false,
        });
        let each = || async {
            let (_send, mut recv) = client.request(&asks).await.unwrap();
            let mut drawn = Vec::new();
            loop {
                match recv_msg::<ViewOutput>(&mut recv, VIEW_FRAME).await.unwrap() {
                    ViewOutput::Bytes(bytes) => drawn.extend(bytes),
                    ViewOutput::Exit(code) => break (code, drawn),
                }
            }
        };
        let mut lost = 0;
        for _ in 0..runs {
            let each = tokio::time::timeout(Duration::from_secs(20), each()).await;
            let (code, drawn) = each.expect("a program's end reached its client within 20 s");
            assert_eq!(code, 3);
            lost += usize::from(!drawn.windows(13).any(|word| word == b"the-last-word"));
        }
        lost
    });
    assert_eq!(lost, 0, "of {runs} last words");
}

#[test]
fn typing_as_a_program_ends_cuts_neither_its_last_output_nor_its_code_with_no_session() {
    // A program that writes 200 KiB and ends, to a client that reads it slowly over koh
    // connect's narrow window and types a key for each piece it is sent: what it types once the
    // program has ended finds no pty, and it is still sent all of it, then the code.
    let host = Host::start("connect-typed", &[]);
    let runtime = tokio::runtime::Runtime::new().unwrap();
    let (runs, all) = (10, 200 << 10);
    runtime.block_on(async {
        let opts = koh::client::DialOptions {
            key_file: Some(host.tmp.0.join("cli_cfg").join("client.key")),
            direct: Some(host.addr().parse().unwrap()),
            relay: None,
        };
        let client = Client::connect_view(&host.id, &opts).await.unwrap();
        let script = format!("stty -echo; head -c {all} /dev/zero | tr '\\0' x; exit 3");
        let asks = Request::Connect(Connect {
            size: ViewSize {
                cols: 80,
                rows: 24,
                xpixel: 0,
                ypixel: 0,
            },
            term: String::new(),
            argv: sh(&script),
            cwd: None,
            session: None,
            create: false,
        });
        let each = || async {
            let (mut send, mut recv) = client.request(&asks).await.unwrap();
            let mut drawn = 0;
            loop {
                match recv_msg::<ViewOutput>(&mut recv, VIEW_FRAME).await {
                    Ok(ViewOutput::Bytes(bytes)) => {
                        drawn += bytes.iter().filter(|&&b| b == b'x').count();
                        let key = ViewInput::Bytes(b"k".to_vec());
                        let _ = send_msg(&mut send, &key, VIEW_FRAME).await;
                        tokio::time::sleep(Duration::from_millis(1)).await;
                    }
                    Ok(ViewOutput::Exit(code)) => break (Some(code), drawn),
                    Err(_) => break (None, drawn),
                }
            }
        };
        for _ in 0..runs {
            let each = tokio::time::timeout(Duration::from_secs(30), each()).await;
            let ended = each.expect("a program's end reached its client within 30 s");
            assert_eq!(ended, (Some(3), all));
        }
    });
}

/// A program that takes what is typed as it is typed, into the file `out`: it says READY once
/// its terminal is raw, and then reads.
fn reads_into(out: &Path) -> Vec<String> {
    let script = "stty raw -echo; echo READY; exec cat > \"$0\"";
    ["sh", "-c", script, out.to_str().unwrap()]
        .map(String::from)
        .to_vec()
}

/// A file's identity: the node it is (`dev`, `ino`) and, of a device, which (`rdev`).
fn identity(file: &fs::File) -> (u64, u64, u64) {
    use std::os::unix::fs::MetadataExt as _;
    let m = file.metadata().unwrap();
    (m.dev(), m.ino(), m.rdev())
}

/// This process's descriptors of the file `its`, by what `/dev/fd/N` leads to (never opened: a
/// reopened ptmx would be a new pty). The test first finds its own with it, so on each OS it runs
/// on this is shown to see a terminal, before "none" is believed.
fn holding(its: (u64, u64, u64)) -> Vec<String> {
    use std::os::unix::fs::MetadataExt as _;
    let fds = fs::read_dir("/dev/fd")
        .unwrap()
        .map(|fd| fd.unwrap().path())
        .collect::<Vec<_>>();
    // One closed since it was listed (read_dir's own, at least) is gone; any other error fails.
    let is = |fd: &std::path::PathBuf| match fs::metadata(fd) {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound || e.raw_os_error() == Some(9) => false,
        m => m.map(|m| (m.dev(), m.ino(), m.rdev())).unwrap() == its,
    };
    fds.iter()
        .filter(|fd| is(fd))
        .map(|fd| fd.display().to_string())
        .collect()
}

#[tokio::test(flavor = "multi_thread")]
async fn koh_connect_lets_its_terminal_go_when_it_returns() {
    use std::os::fd::AsRawFd as _;
    let door = Door::open("lets-go", ServeOptions::default()).await;
    let (_tty, theirs) = InTerminal::pty();
    let output = theirs.try_clone().unwrap();
    let its = identity(&theirs);
    let mut known = [theirs.as_raw_fd(), output.as_raw_fd()].map(|fd| format!("/dev/fd/{fd}"));
    known.sort_unstable();
    let mut found = holding(its);
    found.sort_unstable();
    assert_eq!(found, known, "the scan finds what this test has");
    let opts = koh::client::ConnectOptions {
        argv: sh("exit 5"),
        ..Default::default()
    };
    let ended = door.client().await.connect_terminal(opts, theirs, output);
    assert_eq!(ended.await.unwrap(), 5);
    // No thread of koh's has the terminal still: no descriptor of this process is it. (Whether it
    // is hung up says nothing: a child another test forks has it until that child execs.)
    assert_eq!(holding(its), Vec::<String>::new());
    door.shut().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn a_request_too_long_to_send_is_refused_here_and_not_tried_again() {
    let door = Door::open("too-long", ServeOptions::default()).await;
    let (_tty, theirs) = InTerminal::pty();
    let output = theirs.try_clone().unwrap();
    let opts = koh::client::ConnectOptions {
        argv: vec!["x".repeat(MAX_CTRL)],
        ..Default::default()
    };
    let ended = door.client().await.connect_terminal(opts, theirs, output);
    let ended = tokio::time::timeout(Duration::from_secs(10), ended).await;
    let ended = ended.expect("it was tried again").map_err(|e| e.code);
    assert_eq!(ended, Err(Exit::USAGE));
    door.shut().await;
}

#[test]
fn only_a_session_that_was_there_is_said_to_have_ended_while_there_was_no_link() {
    let mut host = Host::start("meanwhile", &[]);
    // A program of no session whose file goes while there is no link, and a session whose
    // program ends then: each is not found when the link is back.
    let prog = host.tmp.0.join("prog");
    fs::write(&prog, "#!/bin/sh\necho READY\nexec sleep 60\n").unwrap();
    fs::set_permissions(&prog, PermissionsExt::from_mode(0o755)).unwrap();
    let mut plain = host.attach(&[prog.to_str().unwrap().into()]);
    plain.until("it runs", |t| t.drew(0, b"READY"));
    let named = host.session("gone");
    let (shell, _) = shell_of(&named, &host.tmp.0.join("gone.pid"));
    // And a session of that program first asked for while one that never answers holds its
    // name: its first attach loses its link, and when it is back its program is not found.
    let dir = host.tmp.0.join("run/koh/sessions");
    let silent = std::os::unix::net::UnixListener::bind(dir.join("first")).unwrap();
    silent.set_nonblocking(true).unwrap();
    let first = host.session_with("first", &["--", prog.to_str().unwrap()]);
    let mut held = None;
    until("its first attach is asked", || {
        held = silent.accept().ok();
        held.is_some()
    });
    let mut terms = [
        (plain, &b"spawn: "[..], false),
        (named, b"no session", true),
        (first, b"spawn: ", false),
    ];
    let drawn = terms.each_ref().map(|(t, ..)| t.drawn.len());
    host.stop_by("-TERM");
    for ((t, ..), drawn) in terms.iter_mut().zip(drawn) {
        t.until("link down", |t| t.drew(drawn, b"no link"));
    }
    let drawn = terms.each_ref().map(|(t, ..)| t.drawn.len());
    fs::remove_file(&prog).unwrap();
    drop((shell, held, silent));
    fs::remove_file(dir.join("first")).unwrap();
    let socket = dir.join("gone");
    until("the session is gone", || !socket.exists());
    host.serve();
    for ((t, error, said), drawn) in terms.iter_mut().zip(drawn) {
        assert_eq!(t.ends(), Some(127));
        t.until("its error", |t| t.drew(drawn, error));
        assert_eq!(t.drew(drawn, b"ended meanwhile"), *said);
    }
}

#[test]
fn a_session_that_never_answers_holds_up_no_list_of_them() {
    let host = Host::start("silent", &[]);
    let dir = host.tmp.0.join("run/koh/sessions");
    let made = fs::DirBuilder::new()
        .recursive(true)
        .mode(0o700)
        .create(&dir);
    made.unwrap();
    // Listed first: one that says yes and then never how many are attached (it holds the
    // connection till the list is done), and one that takes connections and never answers;
    // then one that answers.
    use std::os::unix::net::UnixListener;
    let acked = UnixListener::bind(dir.join("a-acked")).unwrap();
    let _silent = UnixListener::bind(dir.join("a-silent")).unwrap();
    let live = UnixListener::bind(dir.join("b-live")).unwrap();
    let ack = |listener: UnixListener| {
        let (mut sock, _) = listener.accept().unwrap();
        let mut length = [0; 4];
        sock.read_exact(&mut length).unwrap();
        let mut hello = vec![0; u32::from_be_bytes(length) as usize];
        sock.read_exact(&mut hello).unwrap();
        sock.write_all(&encode(&Reply::Ok, MAX_CTRL).unwrap())
            .unwrap();
        sock
    };
    let holds = std::thread::spawn(move || ack(acked));
    let answers = std::thread::spawn(move || {
        ack(live)
            .write_all(&encode(&2u32, MAX_CTRL).unwrap())
            .unwrap();
    });
    let listed = host.said("sessions", &[]);
    assert_eq!(listed, (Some(0), "b-live\tattached\n".into()));
    answers.join().unwrap();
    drop(holds.join().unwrap());
}

#[test]
fn the_exit_code_is_the_programs() {
    let host = Host::start("code", &[]);
    // The program's status; of one a signal ended, 128 and the signal.
    for (script, code) in [("exit 7", 7), ("kill -9 $$", 137)] {
        assert_eq!(host.attach(&sh(script)).ends(), Some(code), "{script}");
    }
}

#[test]
fn what_was_typed_before_the_key_that_leaves_is_typed() {
    let host = Host::start("before", &[]);
    // What is typed right before `Ctrl-] .`, in one write with it (a paste and the key, a fast
    // hand): koh leaves, and the program has it, all of it and in its order. More than a pty
    // holds at once (a kilobyte on macOS), so that the last of it waits on the server for the
    // program to read what is before it, while the client is leaving; and less than the second
    // koh gives that on its way out may type on a slow machine (README: "it has a second for
    // that"; at 40 KB a macOS runner typed some 35 KB in it).
    let typed: Vec<u8> = (0..1500)
        .flat_map(|n| format!("{n:07}\n").into_bytes())
        .collect();
    // (The program is hung up as koh leaves: this one ignores that, to write what it read.)
    let out = host.tmp.0.join("out");
    let mut program = reads_into(&out);
    program[2] = format!("trap '' HUP; {}", program[2]);
    let mut tty = host.attach(&program);
    tty.until("the program is ready", |tty| tty.drew(0, b"READY"));
    tty.types(&[&typed[..], b"\x1d."].concat());
    assert_eq!(tty.ends(), Some(0));
    until("the program has read all that was typed", || {
        fs::read(&out).unwrap_or_default() == typed
    });
}

// (Linux only: on macOS CI the terminal went on taking and this never came to hold what is unread.)
#[cfg(target_os = "linux")]
#[test]
fn a_program_that_ends_with_typing_unread_ends_for_its_client_at_once() {
    let host = Host::start("unread", &[]);
    // A program that reads nothing, with more typed meanwhile than its pty takes, so that the
    // pty holds what the program has not read; and it ends. The program has ended when the
    // server looks for that, and nothing waits a second for a program that is gone to read
    // it: the client has the program's status then.
    let gate = host.tmp.0.join("gate");
    // (Raw: a pty that is canonical drops what does not fit, and takes on.)
    let script = "stty raw -echo; echo READY; until [ -e \"$0\" ]; do sleep 0.05; done; exit 42";
    let program = ["sh", "-c", script, gate.to_str().unwrap()].map(String::from);
    let mut tty = host.attach(&program);
    tty.until("the program is ready", |tty| tty.drew(0, b"READY"));
    let (burst, mut over, mut full, ready) = (vec![b'x'; 64 << 10], None, 0, Instant::now());
    let ended = loop {
        // (As much as the terminal takes, and nothing once koh is gone; what koh draws is read.)
        // Once the terminal has refused what is typed 100 times running, all of it held up behind the
        // program, the program ends.
        match tty.tty().write(&burst) {
            Err(_) => full += 1,
            Ok(_) if full < 100 => full = 0,
            Ok(_) => {}
        }
        if full == 100 {
            fs::write(&gate, "").unwrap();
            over = Some(Instant::now());
        }
        let setup = ready.elapsed() < Duration::from_secs(10) || full >= 100;
        assert!(
            setup,
            "setup: the terminal took all that was typed for 10 s"
        );
        let mut drawn = [0; 4096];
        while let Ok(n @ 1..) = tty.tty().read(&mut drawn) {
            tty.drawn.extend_from_slice(&drawn[..n]);
        }
        if let Some(ended) = tty.koh.try_wait().unwrap() {
            break ended.code();
        }
        assert!(ready.elapsed().as_secs() < 20, "koh is still there");
        std::thread::sleep(Duration::from_millis(2));
    };
    assert_eq!(ended, Some(42));
    // From the program's end (it looks for the gate every 50 ms) to koh's, well under the
    // second that was waited; and koh never said that there was no link: there was one, and
    // the program's last word on it.
    let after = over.map(|over| over.elapsed());
    assert!(
        after.is_some_and(|after| after < Duration::from_millis(800)),
        "{after:?}"
    );
    assert!(!tty.drew(0, b"no link"));
}

#[test]
fn koh_connect_started_on_a_terminal_that_takes_nothing_ends_when_it_is_told_to() {
    let host = Host::start("stalled-first", &[]);
    let (config, runtime) = (host.tmp.0.join("cli_cfg"), host.tmp.0.join("crun"));
    // A terminal that takes nothing from before koh starts (another program has filled it,
    // and nobody reads). Told to end, it ends, each of the three ways: told as soon as it has made the terminal
    // raw (it echoes no more), as a rule before anything is drawn. (koh has no controlling terminal here;
    // a shell's child has one and is not its controlling process: koh's code runs alike in
    // both. macOS ends a controlling process only once its terminal takes what waits.)
    for (how, code) in [("-TERM", 0), ("-HUP", 0), ("-INT", 130)] {
        let (tty, theirs) = InTerminal::pty();
        let mut fills = Command::new("sh");
        fills
            .args(["-c", "stty raw echo <&1; exec head -c 4194304 /dev/zero"])
            .stdout(theirs.try_clone().unwrap());
        let _fills = Waits(fills.spawn().unwrap());
        InTerminal::takes_no_more(&theirs);
        let asks = [&host.id, "--direct", &host.addr()];
        let mut stty = Command::new("stty");
        stty.arg("-a").stdin(theirs.try_clone().unwrap());
        let mut koh = InTerminal::connect_on((tty, theirs), &config, &runtime, &asks, false);
        until("the terminal is raw", || {
            let said = stty.output().unwrap().stdout;
            String::from_utf8_lossy(&said)
                .split_whitespace()
                .any(|flag| flag == "-echo")
        });
        assert_eq!(koh.told(how), Some(code), "{how}");
        drop(koh); // (before the filler: see InTerminal's drop)
    }
}

#[test]
fn koh_connect_ends_when_it_is_told_to_though_its_terminal_takes_nothing() {
    let host = Host::start("stalled", &[]);
    // A terminal that takes nothing more (one behind a path that is stuck), under a program
    // that goes on printing: koh's writing to it waits, and so would putting it back. Told to
    // end, koh ends all the same, each of the three ways, and soon. Left by its user meanwhile
    // (`Ctrl-] .`), it waits for its terminal to take what puts it back, as a program waits for
    // its terminal (2 s: more than leaving takes it else), and ends then; or once told to.
    let rows = [
        ("-TERM", 0, false),
        ("-HUP", 0, false),
        ("-INT", 130, false),
        ("-INT", 130, true), // (told while it waits: it ends as it was told to, not as it was left)
        ("", 0, true),
    ];
    for (how, code, left) in rows {
        // (Every cell of another colour than the one before it: a screen of it is many bytes.)
        let draws = r"while :; do printf '\033[31mfl\033[32moo\033[33md-\033[34mof\033[35m-l\033[36min\033[37mes'; done";
        let flood = ["sh", "-c", draws].map(String::from);
        let pty = InTerminal::pty();
        let slave = pty.1.try_clone().unwrap();
        let mut tty = host.attach_on(pty, &flood, false); // (not its: see above)
        tty.until("the flood is drawn", |tty| {
            tty.drawn.windows(2).any(|drawn| drawn == b"es")
        });
        // (Not read from here on: what koh writes fills the terminal, and waits.)
        InTerminal::takes_no_more(&slave);
        if left {
            // (Full once its kernel has moved what it holds to where it is read: Linux does so
            // a while after, and takes a few KiB more meanwhile.)
            std::thread::sleep(Duration::from_millis(300));
            InTerminal::takes_no_more(&slave);
            tty.types(b"\x1d.");
            std::thread::sleep(Duration::from_secs(2));
            assert!(tty.koh.try_wait().unwrap().is_none(), "{how}: gone");
        }
        let from = tty.drawn.len();
        match how {
            "" => {
                tty.until("the terminal is put back", |tty| {
                    tty.drew(from, b"\x1b[?1049l")
                });
                assert_eq!(tty.ends(), Some(0));
            }
            how => assert_eq!(tty.told(how), Some(code), "{how}"),
        }
    }
}

fn sh(script: &str) -> Vec<String> {
    ["sh", "-c", "--", script].map(String::from).to_vec()
}

/// A `koh wait` that runs. It is killed if the test lets go of it before it has ended.
struct Waits(Child);

impl Drop for Waits {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

#[tokio::test]
async fn each_client_dials_from_its_own_key_and_proves_the_client_key() {
    let door = Door::open("ephemeral-dial", ServeOptions::default()).await;
    let (key, route) = (door.friend.public(), door.route.clone());
    // Two clients of one key are served at once, and the server never meets the key as a
    // transport's: each dials from a key of its own, and proves the client's in a request.
    let (a, b) = (door.client().await, door.client().await);
    let (r1, r2) = tokio::join!(ask(&a), ask(&b));
    assert!(r1.is_ok() && r2.is_ok());
    assert!(door.srv.endpoint.remote_info(key).await.is_none());
    let cfg = koh::net::transport_config(false);
    let dial = || koh::net::connect_server(door.srv.endpoint_id, route.clone(), cfg.clone());
    let ((e1, _, _), (e2, _, _)) = (dial().await.unwrap(), dial().await.unwrap());
    assert!(e1.id() != key && e2.id() != key && e1.id() != e2.id());
    e1.close().await;
    e2.close().await;
    a.close().await;
    b.close().await;
    door.shut().await;
}

#[test]
fn clients_file_rejects_extra_fields_and_keeps_valid_lines() {
    let tmp = TempDir::new("clients-parse");
    let (key, file) = (tmp.0.join("server.key"), tmp.0.join("clients"));
    let k = iroh::SecretKey::from_bytes(&[1; 32]).public();
    // Each line of the file, and whether it is a client: NAME ID and no more, a comment and a
    // blank line are none, nor is a line that is said again on its own (its control bytes
    // escaped). The last has no line feed after its `\r`.
    let rows = [
        ("# comment".into(), None),
        (String::new(), None),
        (format!("full {k}"), Some("full")),
        (format!("ws {k}   "), Some("ws")),
        (format!("cp {k} cp=/srv"), None),
        (format!("t2 {k} # inline"), None),
        (format!("t3 {k} --cp /srv\x1b[2K"), None),
        ("bad_id notakey".into(), None),
        ("lone_word".into(), None),
        (format!("cr {k}\r"), Some("cr")),
    ];
    let text: Vec<_> = rows.iter().map(|(l, _)| l.as_str()).collect();
    fs::write(&file, text.join("\n")).unwrap();
    let mut skipped = Vec::new();
    let listed = koh::keys::load_clients(Some(&key), |n, _| skipped.push(n)).unwrap();
    let names: Vec<_> = listed.iter().map(|e| e.name.as_str()).collect();
    assert_eq!(names, ["full", "ws", "cr"]);
    let ignored = rows
        .iter()
        .enumerate()
        .filter(|(_, (l, w))| w.is_none() && !l.is_empty() && !l.starts_with('#'));
    assert_eq!(skipped, ignored.map(|(i, _)| i + 1).collect::<Vec<_>>());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn server_refuses_scoped_and_unknown_field_clients_lines() {
    let tmp = TempDir::new("clients-enforce");
    let (bot_cfg, crun) = (tmp.0.join("bot_cfg"), tmp.0.join("crun"));
    for d in [tmp.0.join("srv_cfg"), bot_cfg.clone(), crun.clone()] {
        fs::create_dir_all(d).unwrap();
    }
    let valid = new_key(&tmp, "v.key");
    let scoped = load_or_create_key(Role::Client, Some(&bot_cfg.join("client.key"))).unwrap();
    // A key on a line with more than NAME ID is no client's; one that is also on a line of its
    // own is.
    let (file, v) = (tmp.0.join("srv_cfg/clients"), valid.public());
    let ignored = format!("cpbot {} cp=/srv\nold_valid {v} cp=/srv\n", scoped.public());
    fs::write(&file, format!("{ignored}valid {v}\n")).unwrap();
    let (srv, route) = boot_server(&tmp, Vec::new(), ServeOptions::default())
        .await
        .unwrap();
    let dial = |k| Client::connect_direct(k, srv.endpoint_id, route.clone(), false);
    let marker = tmp.0.join("ran");
    let refused = dial(scoped).await.unwrap();
    let touch = sh(&format!("touch {}", marker.display()));
    assert_eq!(
        refused.exec(touch, None).await.unwrap_err().code,
        Exit::REFUSED
    );
    refused.close().await;
    assert!(!marker.exists(), "refused key ran a command");
    // A refused `koh connect` exits 4 at once (it is not dialled again), and starts nothing.
    let (id, addr) = (
        srv.endpoint_id.to_string(),
        srv.direct_addr.unwrap().to_string(),
    );
    let marker = marker.to_str().unwrap();
    let asks = [&id, "--direct", &addr, "--", "touch", marker];
    assert_eq!(InTerminal::connect(&bot_cfg, &crun, &asks).ends(), Some(4));
    assert!(!Path::new(marker).exists(), "refused key ran a program");
    // The file is read at every request, on a connection that lives: the line taken away
    // revokes the key. A file that is no UTF-8 is no list of anyone, its good line before the
    // bad byte too. (A file that cannot be read is said as a failure, 1, where that reply comes
    // before the close that refuses, 4.)
    let (good, mixed) = (format!("valid {v}\n"), format!("{ignored}valid {v}\n"));
    let lists = [
        (ignored.into_bytes(), Exit::REFUSED),
        ([good.as_bytes(), b"\xff\n"].concat(), Exit::FAILED),
    ];
    for (list, or) in lists {
        fs::write(&file, &mixed).unwrap();
        let client = dial(valid.clone()).await.unwrap();
        assert_eq!(client.exec(vec!["true".into()], None).await.unwrap(), 0);
        fs::write(&file, &list).unwrap();
        let refused = ask(&client).await.unwrap_err().code;
        let said = String::from_utf8_lossy(&list);
        assert!(
            [Exit::REFUSED, or].contains(&refused),
            "{refused:?}: {said}"
        );
        client.close().await;
    }
    srv.shutdown().await;
}

fn wait_child(child: &mut Child, secs: u64, what: &str) -> std::process::ExitStatus {
    let until = Instant::now() + Duration::from_secs(secs);
    loop {
        if let Some(st) = child.try_wait().unwrap() {
            return st;
        }
        if Instant::now() >= until {
            let _ = child.kill();
            let _ = child.wait();
            panic!("{what} timed out after {secs}s");
        }
        std::thread::sleep(Duration::from_millis(20));
    }
}

fn box_sh(host: &Host, script: &str) {
    // (`box` is this host, named in the client's `servers` file.)
    let servers = format!("# a comment\nbox {} direct={}\n", host.id, host.addr());
    fs::write(host.tmp.0.join("cli_cfg/servers"), servers).unwrap();
    let bin = Path::new(env!("CARGO_BIN_EXE_koh")).parent().unwrap();
    let mut paths = vec![bin.to_path_buf()];
    if let Some(old) = std::env::var_os("PATH") {
        paths.extend(std::env::split_paths(&old));
    }
    let mut sh = Command::new("/bin/sh");
    sh.args(["-ec", script])
        .current_dir(&host.tmp.0)
        .env("PATH", std::env::join_paths(paths).unwrap())
        .env("KOH_CONFIG_DIR", host.tmp.0.join("cli_cfg"))
        .env("XDG_RUNTIME_DIR", host.tmp.0.join("crun"))
        .env("XDG_CONFIG_HOME", host.tmp.0.join("xdg_cfg"))
        .env("HOME", host.tmp.0.join("home"));
    let out = run_bounded(&mut sh, 120, "box_sh");
    let text = |bytes: &[u8]| String::from_utf8_lossy(bytes).into_owned();
    assert!(
        out.status.success(),
        "{:?}\n{}\n{}",
        out.status,
        text(&out.stdout),
        text(&out.stderr)
    );
}

#[test]
fn exec_exits_when_remote_command_ends_even_with_open_stdin() {
    let host = Host::start("exec-open-stdin", &[]);
    let addr = host.addr();
    // Its standard input a pipe that stays open: the command's end is koh's, with all it
    // printed (more than a pipe holds, too).
    let awk = "BEGIN { for (i = 0; i < 4096; i++) printf \"0123456789abcdef0123456789abcdef\\n\" }";
    let ways: [(&[&str], i32, Vec<u8>); 2] = [
        (
            &[
                "exec",
                &host.id,
                "--direct",
                &addr,
                "--sh",
                "printf 'hi\\n'; exit 7",
            ],
            7,
            b"hi\n".to_vec(),
        ),
        (
            &["exec", &host.id, "--direct", &addr, "--", "awk", awk],
            0,
            b"0123456789abcdef0123456789abcdef\n".repeat(4096),
        ),
    ];
    for (args, code, printed) in ways {
        let mut koh = host.koh(args);
        let (stdin, _open) = std::io::pipe().unwrap();
        let out = run_bounded(koh.stdin(stdin), 20, "koh with open stdin");
        assert_eq!(
            (out.status.code(), out.stdout),
            (Some(code), printed),
            "{args:?}"
        );
    }
    // A terminal's input is sent as its end: `cat` there ends at once.
    let (_tty, terminal) = InTerminal::pty();
    let mut koh = host.koh(&[
        "exec",
        &host.id,
        "--direct",
        &addr,
        "--sh",
        "cat; echo after",
    ]);
    let out = run_bounded(koh.stdin(terminal), 20, "exec on a terminal");
    assert_eq!(
        (out.status.code(), out.stdout),
        (Some(0), b"after\n".to_vec())
    );
    // At every open-fd limit where `koh exec` can bind, both stdout and stderr arrive
    // without needing spare descriptors to duplicate them. (At marginal limits 11-12, iroh's
    // background probes can print a socket warning to stderr, so stderr is matched by marker.)
    box_sh(
        &host,
        "found=0
         for n in 10 11 12 13 14 15 16 18 20 24 32; do
           set +e
           (ulimit -n \"$n\" 2>/dev/null && exec koh exec box -- /bin/sh -c 'printf O; printf ERRMARK >&2') >o 2>e
           rc=$?
           set -e
           if [ \"$rc\" = 0 ]; then
             found=1
             [ \"$(cat o)\" = O ]
             grep -q ERRMARK e
           fi
         done
         [ \"$found\" = 1 ]",
    );
}

#[test]
fn exec_handles_nonblocking_socketpair() {
    use std::net::Shutdown;
    use std::os::fd::OwnedFd;
    use std::os::unix::net::UnixStream;
    let host = Host::start("nonblock-sock", &[]);
    let addr = host.addr();
    // Non-blocking stdin: the second line is sent only after the first has been echoed.
    let (mut peer, sock) = UnixStream::pair().unwrap();
    sock.set_nonblocking(true).unwrap();
    let mut child = host
        .koh(&["exec", &host.id, "--direct", &addr, "--sh", "cat; exit 37"])
        .stdin(OwnedFd::from(sock.try_clone().unwrap()))
        .stdout(OwnedFd::from(sock))
        .spawn()
        .unwrap();
    peer.write_all(b"hello\n").unwrap();
    let (echoed, mut peer_r) =
        read_exact_bounded::<6, _>(peer.try_clone().unwrap(), &mut child, 20, "echo");
    assert_eq!(&echoed, b"hello\n");
    peer.write_all(b"world\n").unwrap();
    peer.shutdown(Shutdown::Write).unwrap();
    assert_eq!(
        wait_child(&mut child, 20, "nonblock stdin").code(),
        Some(37)
    );
    let mut rest = Vec::new();
    peer_r.read_to_end(&mut rest).unwrap();
    assert_eq!(rest, b"world\n");
    // Non-blocking stdout and stderr: 1.5 MiB (more than a Unix socket's buffer) to a reader
    // that comes late with a small buffer arrives whole on each stream. (The wait only lets the
    // buffer fill: a reader at once is the easier test.)
    let expected: Vec<u8> = (0..15000)
        .flat_map(|i| format!("{i:099}\n").into_bytes())
        .collect();
    for (to_stderr, code) in [(false, 19), (true, 17)] {
        let (mut peer, sock) = UnixStream::pair().unwrap();
        sock.set_nonblocking(true).unwrap();
        let redir = if to_stderr { " >&2" } else { "" };
        let cmd = format!(
            "awk 'BEGIN {{ for (i = 0; i < 15000; i++) printf \"%099d\\n\", i }}'{redir}; exit {code}"
        );
        let mut koh = host.koh(&["exec", &host.id, "--direct", &addr, "--sh", &cmd]);
        match to_stderr {
            true => koh.stderr(OwnedFd::from(sock)),
            false => koh
                .stdin(OwnedFd::from(sock.try_clone().unwrap()))
                .stdout(OwnedFd::from(sock)),
        };
        let mut child = koh.spawn().unwrap();
        drop(koh);
        peer.shutdown(Shutdown::Write).unwrap();
        let reader = std::thread::spawn(move || {
            std::thread::sleep(Duration::from_millis(400));
            let (mut out, mut buf) = (Vec::new(), [0u8; 256]);
            while let Ok(n @ 1..) = peer.read(&mut buf) {
                out.extend_from_slice(&buf[..n]);
            }
            out
        });
        assert_eq!(
            wait_child(&mut child, 20, "nonblock output").code(),
            Some(code)
        );
        assert!(reader.join().unwrap() == expected, "{to_stderr}");
    }
}

struct KillPid {
    path: PathBuf,
    disarmed: bool,
}

impl KillPid {
    fn new(path: PathBuf) -> Self {
        Self {
            path,
            disarmed: false,
        }
    }

    /// The pid the file says, once it says one (it is written after it is made).
    fn pid(&self) -> String {
        let pid = || {
            fs::read_to_string(&self.path)
                .unwrap_or_default()
                .trim()
                .to_string()
        };
        until("the pid is written", || pid().parse::<u32>().is_ok());
        pid()
    }

    fn dead_within(&mut self, secs: u64, what: &str) {
        let pid = self.pid();
        let deadline = Instant::now() + Duration::from_secs(secs);
        while pid_running(&pid) {
            assert!(
                Instant::now() < deadline,
                "{what}: pid {pid} still alive after {secs}s"
            );
            std::thread::sleep(Duration::from_millis(25));
        }
        self.disarmed = true;
    }
}

impl Drop for KillPid {
    fn drop(&mut self) {
        if self.disarmed {
            return;
        }
        if let Ok(pid) = fs::read_to_string(&self.path) {
            let pid = pid.trim();
            if !pid.is_empty() && pid_running(pid) {
                signal(pid, "-KILL");
            }
        }
    }
}

fn pid_running(pid: &str) -> bool {
    let out = Command::new("ps")
        .args(["-o", "stat=", "-p", pid])
        .output()
        .ok();
    out.is_some_and(|o| {
        let s = String::from_utf8_lossy(&o.stdout);
        let t = s.trim();
        !t.is_empty() && !t.starts_with('Z')
    })
}

fn read_exact_bounded<const N: usize, R: std::io::Read + Send + 'static>(
    mut r: R,
    child: &mut Child,
    secs: u64,
    what: &str,
) -> ([u8; N], R) {
    let (tx, rx) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        let mut buf = [0u8; N];
        let res = r.read_exact(&mut buf).map(|()| (buf, r));
        let _ = tx.send(res);
    });
    match rx.recv_timeout(Duration::from_secs(secs)) {
        Ok(Ok(pair)) => pair,
        Ok(Err(e)) => {
            let _ = child.kill();
            let _ = child.wait();
            panic!("{what}: read_exact failed: {e}");
        }
        Err(_) => {
            let _ = child.kill();
            let _ = child.wait();
            panic!("{what}: read_exact timed out after {secs}s");
        }
    }
}

fn run_bounded(cmd: &mut Command, secs: u64, what: &str) -> std::process::Output {
    let mut child = cmd
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let (out, err) = (
        drain(child.stdout.take().unwrap()),
        drain(child.stderr.take().unwrap()),
    );
    let status = wait_child(&mut child, secs, what);
    let (stdout, stderr) = (out.join().unwrap(), err.join().unwrap());
    std::process::Output {
        status,
        stdout,
        stderr,
    }
}

/// A minimal raw QUIC peer for tests that control the server's reply/close sequence.
struct RawExecPeer {
    tmp: TempDir,
    ep: iroh::Endpoint,
    id: String,
    addr: String,
    task: tokio::task::JoinHandle<()>,
}

impl RawExecPeer {
    async fn start<F, Fut>(tag: &'static str, mut respond: F) -> Self
    where
        F: FnMut(iroh::endpoint::Connection, SendStream, RecvStream) -> Fut + Send + 'static,
        Fut: std::future::Future<Output = bool> + Send,
    {
        let tmp = TempDir::new(tag);
        fs::create_dir_all(tmp.0.join("cli_cfg")).unwrap();
        fs::create_dir_all(tmp.0.join("crun")).unwrap();
        let srv_key = load_or_create_key(Role::Server, Some(&tmp.0.join("srv.key"))).unwrap();
        let id = srv_key.public().to_string();
        let ep = koh::net::bind_server(
            srv_key,
            Some(SocketAddr::from((Ipv4Addr::LOCALHOST, 0))),
            true,
        )
        .await
        .unwrap();
        let addr = ep.bound_sockets()[0].to_string();
        let ep_srv = ep.clone();
        let task = tokio::spawn(async move {
            while let Some(incoming) = ep_srv.accept().await {
                let Ok(conn) = incoming.await else { continue };
                let Ok((send, mut recv)) = conn.accept_bi().await else {
                    continue;
                };
                if koh::net::verify_client(&conn, &mut recv).await.is_err() {
                    continue;
                }
                let Ok(_): koh::Result<Request> = recv_msg(&mut recv, MAX_CTRL).await else {
                    continue;
                };
                if !respond(conn, send, recv).await {
                    break;
                }
            }
        });
        Self {
            tmp,
            ep,
            id,
            addr,
            task,
        }
    }

    fn koh(&self, target: &str, extra: &[&str]) -> Command {
        let mut cmd = Command::new(env!("CARGO_BIN_EXE_koh"));
        cmd.args(["exec", target, "--direct", &self.addr])
            .args(extra)
            .args(["--", "true"])
            .env("KOH_CONFIG_DIR", self.tmp.0.join("cli_cfg"))
            .env("XDG_RUNTIME_DIR", self.tmp.0.join("crun"))
            .stdin(Stdio::null());
        cmd
    }

    async fn close(self) {
        self.ep.close().await;
        self.task.abort();
        let _ = self.task.await;
    }
}

impl Host {
    /// `koh exec` of this host: `/bin/sh -c SCRIPT _ ARGS…`, its output piped.
    fn exec(&self, script: &str, args: &[&str]) -> Command {
        let (id, addr) = (&self.id, self.addr());
        let mut koh = self.koh(&[
            "exec", id, "--direct", &addr, "--", "/bin/sh", "-c", script, "_",
        ]);
        koh.args(args).stdout(Stdio::piped()).stderr(Stdio::piped());
        koh
    }

    /// One of the client's `koh` commands about this server, run to its end: how it ended,
    /// what it printed and what it said.
    fn asked(&self, command: &str, args: &[&str]) -> (Option<i32>, String, String) {
        let mut koh = self.koh(&[command, &self.id, "--direct", &self.addr()]);
        koh.args(args).stdout(Stdio::piped()).stderr(Stdio::piped());
        let said = koh.output().unwrap();
        let text = |bytes: &[u8]| String::from_utf8_lossy(bytes).into_owned();
        (said.status.code(), text(&said.stdout), text(&said.stderr))
    }
}

/// All that `from` gives, read on a thread of its own.
fn drain(mut from: impl std::io::Read + Send + 'static) -> std::thread::JoinHandle<Vec<u8>> {
    std::thread::spawn(move || {
        let mut all = Vec::new();
        let _ = from.read_to_end(&mut all);
        all
    })
}

#[test]
fn exec_b_simultaneous_four_mib_each_way_no_deadlock() {
    let host = Host::start("exec-b", &[]);
    let n = 4 << 20;
    let byte = |i: u32, times: u32, plus: u32| (i * times + plus).to_le_bytes()[0];
    let sent_in: Vec<u8> = (0..n).map(|i| byte(i, 31, 17)).collect();
    let sent_out: Vec<u8> = (0..n).map(|i| byte(i, 131, 7)).collect();
    let (out_file, in_file) = (host.tmp.0.join("out.bin"), host.tmp.0.join("in.bin"));
    fs::write(&out_file, &sent_out).unwrap();
    // The remote writes 4 MiB to stdout before it reads 4 MiB of stdin; the client writes
    // stdin while it reads stdout.
    let files = [out_file.to_str().unwrap(), in_file.to_str().unwrap()];
    let mut koh = host.exec("cat \"$1\"; cat > \"$2\"", &files);
    let mut child = koh.stdin(Stdio::piped()).spawn().unwrap();
    let mut stdin = child.stdin.take().unwrap();
    let writer = std::thread::spawn(move || stdin.write_all(&sent_in).map(|()| sent_in));
    let got_out = drain(child.stdout.take().unwrap());
    assert!(wait_child(&mut child, 30, "4 MiB each way").success());
    let sent_in = writer.join().unwrap().unwrap();
    assert!(got_out.join().unwrap() == sent_out, "stdout");
    assert!(fs::read(&in_file).unwrap() == sent_in, "stdin");
}

#[test]
fn exec_c_broken_stdout_pipe_returns_141_and_hangs_up_producer() {
    let host = Host::start("exec-c", &[]);
    let pid_file = host.tmp.0.join("yes.pid");
    let mut guard = KillPid::new(pid_file.clone());
    let script = "echo $$ > \"$1.tmp\" && mv \"$1.tmp\" \"$1\"; exec yes";
    let mut child = host
        .exec(script, &[pid_file.to_str().unwrap()])
        .spawn()
        .unwrap();
    let out = child.stdout.take().unwrap();
    let (head, out) = read_exact_bounded::<2, _>(out, &mut child, 20, "exec-c y");
    assert_eq!(&head, b"y\n");
    drop(out);
    let st = wait_child(&mut child, 20, "koh exec with closed stdout pipe");
    assert_eq!(st.code(), Some(141));
    guard.dead_within(20, "remote yes after stdout EPIPE");
}

#[tokio::test]
async fn exec_d_link_lost_after_start_exits_255_not_3() {
    let (lose, lost) = tokio::sync::oneshot::channel::<()>();
    let lost = std::sync::Arc::new(tokio::sync::Mutex::new(Some(lost)));
    let peer = RawExecPeer::start("exec-d", move |conn, mut send, _recv| {
        let lost = lost.clone();
        async move {
            let _ = send_msg(&mut send, &koh::proto::Reply::Ok, MAX_CTRL).await;
            let started = koh::proto::ExecServerMsg::Stdout(b"started\n".to_vec());
            let _ = send_msg(&mut send, &started, MAX_CHUNK).await;
            if let Some(lost) = lost.lock().await.take() {
                let _ = lost.await;
            }
            conn.close(0u32.into(), b"lost");
            false
        }
    })
    .await;
    // A server that is never reached is 3. (Within the 15 s a dial is given.)
    let wrong = load_or_create_key(Role::Server, Some(&peer.tmp.0.join("wrong.key")));
    let wrong = wrong.unwrap().public().to_string();
    let mut unreached = peer.koh(&wrong, &["--relay-url", "http://127.0.0.1:1"]);
    let unreached =
        tokio::task::spawn_blocking(move || run_bounded(&mut unreached, 30, "unreached"));
    assert_eq!(unreached.await.unwrap().status.code(), Some(3));
    // A link lost after the answer and some output is 255, not 3, and that output is kept.
    let mut koh = peer.koh(&peer.id, &[]);
    let mut child = koh.stdout(Stdio::piped()).spawn().unwrap();
    let ended = tokio::task::spawn_blocking(move || {
        let out = child.stdout.take().unwrap();
        let (started, _out) = read_exact_bounded::<8, _>(out, &mut child, 20, "exec-d started");
        let _ = lose.send(());
        (started, wait_child(&mut child, 20, "exec-d lost link"))
    });
    let (started, st) = ended.await.unwrap();
    peer.close().await;
    assert_eq!((&started, st.code()), (b"started\n", Some(255)));
}

#[test]
fn exec_e_stdout_write_error_exits_1_not_0() {
    let host = Host::start("exec-e", &[]);
    // A stdout whose writes fail, and not with a closed pipe (EFBIG, on Linux and macOS: a
    // file of at most 0 blocks, and SIGXFSZ ignored): koh says so and ends with 1.
    let out_file = host.tmp.0.join("zero-limit.out");
    let script = "trap '' XFSZ; ulimit -f 0; exec \"$1\" exec \"$2\" --direct \"$3\" -- printf 'hello\\n' > \"$4\"";
    let (koh, file) = (env!("CARGO_BIN_EXE_koh"), out_file.to_str().unwrap());
    let mut sh = Command::new("/bin/sh");
    sh.args(["-c", script, "_", koh, &host.id, &host.addr(), file])
        .env("KOH_CONFIG_DIR", host.tmp.0.join("cli_cfg"))
        .env("XDG_RUNTIME_DIR", host.tmp.0.join("crun"))
        .stdin(Stdio::null());
    let out = run_bounded(&mut sh, 20, "koh exec with EFBIG stdout");
    let said = String::from_utf8_lossy(&out.stderr);
    assert!(
        out.status.code() == Some(1) && said.contains("write:"),
        "{said}"
    );
}

#[tokio::test]
async fn exec_g_stream_eof_without_exit_status_exits_255_not_0() {
    let peer = RawExecPeer::start("exec-g", |_conn, mut send, _recv| async move {
        let _ = send_msg(&mut send, &koh::proto::Reply::Ok, MAX_CTRL).await;
        let partial = koh::proto::ExecServerMsg::Stdout(b"partial\n".to_vec());
        let _ = send_msg(&mut send, &partial, MAX_CHUNK).await;
        let _ = send.finish();
        let _ = tokio::time::timeout(Duration::from_secs(20), send.stopped()).await;
        false
    })
    .await;
    let mut cmd = peer.koh(&peer.id, &[]);
    let out = tokio::task::spawn_blocking(move || run_bounded(&mut cmd, 20, "exec-g"));
    let out = out.await.unwrap();
    peer.close().await;
    let said = String::from_utf8_lossy(&out.stderr);
    assert_eq!(
        (out.status.code(), out.stdout),
        (Some(255), b"partial\n".to_vec()),
        "{said}"
    );
    assert!(said.contains("no exit status came"), "{said}");
}

#[test]
fn exec_hangup_kills_hup_ignoring_group_member() {
    let host = Host::start("exec-group-member", &[]);
    let pid_file = host.tmp.0.join("worker.pid");
    let mut guard = KillPid::new(pid_file.clone());
    // The leader ends at its hangup; a worker of its group that ignores SIGHUP is killed.
    let script = "cat >/dev/null; (trap '' HUP; echo READY; exec sleep 301) & echo $! > \"$1.tmp\" && mv \"$1.tmp\" \"$1\"; wait";
    let mut child = host
        .exec(script, &[pid_file.to_str().unwrap()])
        .spawn()
        .unwrap();
    let out = child.stdout.take().unwrap();
    let (ready, _out) = read_exact_bounded::<6, _>(out, &mut child, 20, "group member READY");
    assert_eq!(&ready, b"READY\n");
    guard.pid();
    signal(&child.id().to_string(), "-TERM");
    let st = wait_child(&mut child, 20, "koh exec on SIGTERM (group member)");
    assert_eq!(st.code(), Some(143));
    guard.dead_within(20, "HUP-ignoring group member");
}

#[test]
fn exec_signal_exits_while_stdout_pipe_is_blocked() {
    use std::os::fd::OwnedFd;
    use std::os::unix::net::UnixStream;
    let host = Host::start("exec-sig-blocked", &[]);
    let usr1 = tokio::signal::unix::SignalKind::user_defined1().as_raw_value();
    // Told to end while its write to a stdout that nobody reads waits (a pipe, and a socket
    // that does not block): it ends with the signal's code, what was written is a start of
    // what the command wrote, and the command is gone.
    for nonblocking in [false, true] {
        let pid_file = host.tmp.0.join(format!("yes-{nonblocking}.pid"));
        let mut guard = KillPid::new(pid_file.clone());
        let script = "echo $$ > \"$1.tmp\" && mv \"$1.tmp\" \"$1\"; exec yes";
        let mut cmd = host.exec(script, &[pid_file.to_str().unwrap()]);
        let (mut child, out): (_, Box<dyn std::io::Read + Send>) = match nonblocking {
            true => {
                let (peer, sock) = UnixStream::pair().unwrap();
                sock.set_nonblocking(true).unwrap();
                (
                    cmd.stdout(OwnedFd::from(sock)).spawn().unwrap(),
                    Box::new(peer),
                )
            }
            false => {
                let mut child = cmd.spawn().unwrap();
                let out = child.stdout.take().unwrap();
                (child, Box::new(out))
            }
        };
        drop(cmd);
        let (one, mut out) = read_exact_bounded::<1, _>(out, &mut child, 20, "first byte");
        // (Time for what is not read to fill the pipe: sooner, the write does not wait, and the
        // test is the easier one.)
        std::thread::sleep(Duration::from_millis(500));
        signal(&child.id().to_string(), "-USR1");
        let st = wait_child(&mut child, 20, "koh exec USR1 blocked");
        assert_eq!(st.code(), Some(128 + usr1), "nonblocking {nonblocking}");
        let mut got = one.to_vec();
        let _ = out.read_to_end(&mut got);
        assert!(got.iter().enumerate().all(|(i, &b)| b == b"y\n"[i % 2]));
        guard.dead_within(20, "remote yes");
    }
}

#[tokio::test]
async fn exec_signal_before_reply_ok_closes_link() {
    let (asked, was_asked) = tokio::sync::oneshot::channel();
    let (stopped, was_stopped) = tokio::sync::oneshot::channel();
    let tell = std::sync::Arc::new(tokio::sync::Mutex::new(Some((asked, stopped))));
    let peer = RawExecPeer::start("exec-sig-pre-ok", move |_conn, send, _recv| {
        let tell = tell.clone();
        async move {
            // No answer: the client's SIGTERM must close the link at once.
            if let Some((asked, stopped)) = tell.lock().await.take() {
                let _ = asked.send(());
                let saw = tokio::time::timeout(Duration::from_secs(20), send.stopped()).await;
                let _ = stopped.send(saw.is_ok());
            }
            false
        }
    })
    .await;
    let mut child = peer.koh(&peer.id, &[]).spawn().unwrap();
    let asked = tokio::time::timeout(Duration::from_secs(20), was_asked).await;
    asked.expect("the request came").unwrap();
    signal(&child.id().to_string(), "-TERM");
    let st = tokio::task::spawn_blocking(move || wait_child(&mut child, 20, "pre-Ok TERM"));
    let st = st.await.unwrap();
    let saw = tokio::time::timeout(Duration::from_secs(30), was_stopped).await;
    peer.close().await;
    assert_eq!(
        (st.code(), saw.ok().and_then(Result::ok)),
        (Some(143), Some(true))
    );
}

#[test]
fn exec_stdin_closed_early_does_not_hang_sender() {
    let host = Host::start("exec-early-stdin", &[]);
    // The remote closes stdin at once while the client still sends 64 MiB: the command's end
    // and output are koh's all the same.
    let mut koh = host.exec("exec 0<&-; sleep 1; echo done", &[]);
    let mut child = koh.stdin(Stdio::piped()).spawn().unwrap();
    let mut stdin = child.stdin.take().unwrap();
    let writer = std::thread::spawn(move || {
        let block = vec![0u8; 64 << 10];
        (0..1024).try_for_each(|_| stdin.write_all(&block))
    });
    let out = drain(child.stdout.take().unwrap());
    assert!(wait_child(&mut child, 20, "early stdin close").success());
    let _ = writer.join();
    assert_eq!(out.join().unwrap(), b"done\n");
}

#[test]
fn exec_serve_shutdown_with_hup_ignoring_exec_and_live_connect() {
    let mut host = Host::start("exec-srv-shut", &[]);
    // A live `koh connect` beside a `koh exec` whose command ignores SIGHUP: SIGTERM to
    // `koh serve` ends it (within `stop_by`'s fifteen seconds), the exec with 255, and kills
    // the command.
    let mut tty = host.attach(&sh("echo CONNECTED; exec sleep 60"));
    tty.until("the program is up", |tty| tty.drew(0, b"CONNECTED"));
    let pid_file = host.tmp.0.join("hup-exec.pid");
    let mut guard = KillPid::new(pid_file.clone());
    let script =
        "trap '' HUP; echo $$ > \"$1.tmp\" && mv \"$1.tmp\" \"$1\"; echo READY; exec sleep 600";
    let mut exec = host
        .exec(script, &[pid_file.to_str().unwrap()])
        .spawn()
        .unwrap();
    let out = exec.stdout.take().unwrap();
    let (ready, _out) = read_exact_bounded::<6, _>(out, &mut exec, 20, "serve shutdown READY");
    assert_eq!(&ready, b"READY\n");
    host.stop_by("-TERM");
    assert_eq!(
        wait_child(&mut exec, 20, "koh exec on serve SIGTERM").code(),
        Some(255)
    );
    guard.dead_within(20, "HUP-ignoring exec after serve SIGTERM");
}

#[tokio::test]
async fn exec_stdin_reset_hangs_up_remote_command_without_false_eof() {
    let door = Door::open("exec-stdin-reset", ServeOptions::default()).await;
    let client = door.client().await;
    let marker = door.tmp.0.join("completed_after_eof");
    // (Deaf to the hangup, so only the kill after it ends `cat`: a stdin closed before that is
    // an end of input it takes, and the marker is made.)
    // It says so once it is deaf, and the reset comes after that.
    let script = format!(
        "trap '' HUP; echo deaf; cat > /dev/null; : > '{}'",
        marker.display()
    );
    let argv = ["/bin/sh", "-c", &script].map(String::from).to_vec();
    let (mut send, mut recv) = client
        .request(&Request::Exec { argv, cwd: None })
        .await
        .unwrap();
    let said = koh::proto::recv_msg_opt::<koh::proto::ExecServerMsg>(&mut recv, MAX_CHUNK).await;
    assert!(
        matches!(&said, Ok(Some(koh::proto::ExecServerMsg::Stdout(b))) if b == b"deaf\n"),
        "{said:?}"
    );
    send.write_all(b"partial input").await.unwrap();
    // Simulate a truncated stdin stream (link reset mid-transfer, not clean FIN): the remote
    // command must be hung up instead of receiving a clean EOF and making the marker.
    send.reset(0u32.into()).unwrap();
    // (The stream ends once the command has been hung up, killed and reaped.)
    let ended = async {
        loop {
            let msg =
                koh::proto::recv_msg_opt::<koh::proto::ExecServerMsg>(&mut recv, MAX_CHUNK).await;
            match msg {
                Ok(Some(koh::proto::ExecServerMsg::Exit(code))) => {
                    panic!("a reset stdin let the command exit {code}")
                }
                Ok(Some(_)) => {}
                _ => break,
            }
        }
    };
    tokio::time::timeout(Duration::from_secs(20), ended)
        .await
        .expect("the stream did not end");
    assert!(
        !marker.exists(),
        "remote command saw clean EOF on reset stdin"
    );
    client.close().await;
    door.shut().await;
}
