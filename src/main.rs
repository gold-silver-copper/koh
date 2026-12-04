//! koh CLI entrypoint: zero-macro parser, unified help, strict exit codes.
#![forbid(unsafe_code)]

use std::io::Write as _;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::process::ExitCode;

use koh::client::{Client, ConnectOptions, DialOptions};
use koh::keys::{Role, load_or_create_key, parse_endpoint_id, parse_relay_url, reset_key};
use koh::proto::{MAX_CTRL, Request, SessionInfo, recv_msg};
use koh::server::{ServeOptions, cap, run_serve};
use koh::{Exit, KohError, Result};

const HELP: &str = include_str!("help.txt");
/// What `koh help-agents` says after the help: recipes for scripts and agents.
const RECIPES: &str = include_str!("help-agents.txt");

fn main() -> ExitCode {
    let words = std::env::args_os().skip(1);
    let Ok(args) = words
        .map(std::ffi::OsString::into_string)
        .collect::<std::result::Result<Vec<String>, _>>()
    else {
        let err = KohError::usage("arguments must be valid UTF-8");
        report_err(&err);
        return ExitCode::from(err.code.0);
    };
    let rt = match tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
    {
        Ok(rt) => rt,
        Err(e) => {
            let err = KohError::internal(format!("tokio runtime: {e}"));
            report_err(&err);
            return ExitCode::from(err.code.0);
        }
    };
    let done = rt.block_on(run(args));
    // What `run` waited for is done; what it left (a blocking write to a terminal or pipe that
    // takes nothing, a blocked read of stdin) would hold koh's exit for good if waited for.
    rt.shutdown_background();
    match done {
        Ok(code) => ExitCode::from(code.0),
        Err(err) => {
            report_err(&err);
            ExitCode::from(err.code.0)
        }
    }
}

fn report_err(err: &KohError) {
    let _ = writeln!(std::io::stderr(), "koh: {}", err.message);
}

/// The value of `flag`, the next word.
fn value<'a>(words: &mut std::slice::Iter<'a, String>, flag: &str) -> Result<&'a str> {
    let value = words.next().map(String::as_str);
    value.ok_or_else(|| KohError::usage(format!("{flag} requires a value")))
}

fn direct(value: &str) -> Result<SocketAddr> {
    let bad = |e: std::net::AddrParseError| KohError::usage(format!("bad --direct: {e}"));
    value.parse().map_err(bad)
}

async fn run(args: Vec<String>) -> Result<Exit> {
    let Some(cmd) = args.first().map(String::as_str) else {
        let _ = std::io::stdout().write_all(HELP.as_bytes());
        return Ok(Exit::OK);
    };
    if matches!(cmd, "-h" | "--help" | "help" | "help-agents") {
        let recipes = if cmd == "help-agents" { RECIPES } else { "" };
        let _ = std::io::stdout().write_all([HELP, recipes].concat().as_bytes());
        return Ok(Exit::OK);
    }
    if matches!(cmd, "-V" | "--version" | "version") {
        let _ = writeln!(std::io::stdout(), "koh {}", env!("CARGO_PKG_VERSION"));
        return Ok(Exit::OK);
    }

    let rest = args.get(1..).unwrap_or_default();
    match cmd {
        "id" => cmd_id(rest),
        "key" => cmd_key(rest),
        "serve" => cmd_serve(rest).await,
        "exec" => cmd_exec(rest).await,
        "connect" => cmd_connect(rest).await,
        "sessions" | "output" => cmd_session(rest, cmd == "output").await,
        "hold" if let [name] = rest => koh::session::hold(name).await.map(|()| Exit::OK),
        other => Err(KohError::usage(format!(
            "unknown command {other:?} (try `koh --help`)"
        ))),
    }
}

/// `[client|server] [--key-file FILE]`, and `--yes` for a `reset`.
fn key_args(args: &[String], reset: bool) -> Result<(Role, Option<PathBuf>, bool)> {
    let (mut role, mut key_file, mut yes, mut words) = (Role::Client, None, false, args.iter());
    while let Some(a) = words.next() {
        match a.as_str() {
            "--key-file" => key_file = Some(value(&mut words, a)?.into()),
            "--yes" if reset => yes = true,
            "client" => role = Role::Client,
            "server" => role = Role::Server,
            _ => return Err(KohError::usage(format!("unexpected argument {a:?}"))),
        }
    }
    Ok((role, key_file, yes))
}

fn cmd_id(args: &[String]) -> Result<Exit> {
    let (role, key_file, _) = key_args(args, false)?;
    let key = load_or_create_key(role, key_file.as_deref())?;
    let _ = writeln!(std::io::stdout(), "{}", key.public());
    Ok(Exit::OK)
}

fn cmd_key(args: &[String]) -> Result<Exit> {
    let Some((_, args)) = args.split_first().filter(|(first, _)| *first == "reset") else {
        return Err(KohError::usage(
            "usage: koh key reset [client|server] --yes",
        ));
    };
    let (role, key_file, yes) = key_args(args, true)?;
    if !yes {
        return Err(KohError::usage("refusing to delete key without --yes"));
    }
    reset_key(role, key_file.as_deref())?;
    Ok(Exit::OK)
}

async fn cmd_serve(args: &[String]) -> Result<Exit> {
    let (mut opts, mut words) = (ServeOptions::default(), args.iter());
    while let Some(a) = words.next() {
        match a.as_str() {
            "--key-file" => opts.key_file = Some(value(&mut words, a)?.into()),
            "--direct" => opts.direct = Some(direct(value(&mut words, a)?)?),
            "--allow" => opts.allow.push(parse_endpoint_id(value(&mut words, a)?)?),
            "--shell" => opts.shell = Some(value(&mut words, a)?.to_owned()),
            "--no-relay" => opts.disable_relay = true,
            // (A value that is no number is out of the range too, and is told the same.)
            "--max-connections" => {
                opts.max_connections = cap(a, value(&mut words, a)?.parse().unwrap_or(0))?;
            }
            _ => return Err(KohError::usage(format!("unexpected serve flag {a:?}"))),
        }
    }
    run_serve(opts).await?;
    Ok(Exit::OK)
}

/// A command that dials a server: its dialling flags, its server (the first word that is no
/// flag), each of its own `flags` (by its names, with a value), and with `dashes` the words after
/// `--` (the program's). Any other word is unexpected, as `what`'s argument.
fn dial(
    args: &[String],
    what: &str,
    dashes: bool,
    flags: &mut [(&[&str], &mut Option<String>)],
) -> Result<(Option<String>, DialOptions, Vec<String>)> {
    let (mut server, mut opts, mut words) = (None, DialOptions::default(), args.iter());
    while let Some(a) = words.next() {
        let flag = flags
            .iter_mut()
            .find(|(names, _)| names.contains(&a.as_str()));
        match (a.as_str(), flag) {
            ("--", _) if dashes => return Ok((server, opts, words.cloned().collect())),
            ("--key-file", _) => opts.key_file = Some(value(&mut words, a)?.into()),
            ("--direct", _) => opts.direct = Some(direct(value(&mut words, a)?)?),
            ("--relay-url", _) => opts.relay = Some(parse_relay_url(value(&mut words, a)?)?),
            (_, Some((_, slot))) => **slot = Some(value(&mut words, a)?.to_owned()),
            _ if server.is_none() && !a.starts_with('-') => server = Some(a.clone()),
            _ => return Err(KohError::usage(format!("unexpected {what}argument {a:?}"))),
        }
    }
    Ok((server, opts, Vec::new()))
}

async fn cmd_exec(args: &[String]) -> Result<Exit> {
    let (mut cwd, mut sh_line) = (None, None);
    let flags: &mut [(&[&str], _)] = &mut [(&["-C", "--cwd"], &mut cwd), (&["--sh"], &mut sh_line)];
    let (server, opts, argv) = dial(args, "exec ", true, flags)?;
    let server =
        server.ok_or_else(|| KohError::usage("usage: koh exec SERVER [-C DIR] -- PROG ARG..."))?;
    let argv = match sh_line {
        Some(line) => vec!["/bin/sh".into(), "-c".into(), "--".into(), line],
        None if !argv.is_empty() => argv,
        None => {
            let missing = "missing command (use `-- PROG ...` or `--sh 'LINE'`)";
            return Err(KohError::usage(missing));
        }
    };
    let client = Client::connect(&server, &opts).await?;
    let code = client.exec(argv, cwd).await;
    client.close().await;
    Ok(Exit(u8::try_from(code?).unwrap_or(1)))
}

/// `koh connect`.
async fn cmd_connect(args: &[String]) -> Result<Exit> {
    let mut asks = ConnectOptions::default();
    let flags: &mut [(&[&str], _)] = &mut [
        (&["-C", "--cwd"], &mut asks.cwd),
        (&["--session"], &mut asks.session),
    ];
    let (server, opts, argv) = dial(args, "", true, flags)?;
    asks.argv = argv;
    let usage = "usage: koh connect SERVER [--session NAME] [-C DIR] [-- PROG...]";
    let server = server.ok_or_else(|| KohError::usage(usage))?;
    let client = Client::connect_view(&server, &opts).await?;
    let code = client.connect_interactive(asks).await?;
    Ok(Exit(u8::try_from(code).unwrap_or(1)))
}

/// `koh sessions SERVER`, and `koh output SERVER --session NAME` (`output`).
async fn cmd_session(args: &[String], output: bool) -> Result<Exit> {
    let mut session = None;
    let flags: &mut [(&[&str], _)] = &mut [(&["--session"], &mut session)];
    let flags = if output { flags } else { &mut [] };
    let (server, opts, _) = dial(args, "", false, flags)?;
    let (server, req) = match (server, session) {
        (Some(server), None) if !output => (server, Request::Sessions),
        (Some(server), Some(session)) => (server, Request::Output { session }),
        _ if output => return Err(KohError::usage("usage: koh output SERVER --session NAME")),
        _ => return Err(KohError::usage("usage: koh sessions SERVER")),
    };
    let client = Client::connect(&server, &opts).await?;
    let said = async {
        let (_send, mut recv) = client.request(&req).await?;
        let mut out = std::io::stdout().lock();
        if output {
            let screen: String = recv_msg(&mut recv, MAX_CTRL).await?;
            for line in screen.lines() {
                let _ = writeln!(out, "{}", fux::plain(line));
            }
        } else {
            for s in recv_msg::<Vec<SessionInfo>>(&mut recv, MAX_CTRL).await? {
                let attached = if s.attached > 0 {
                    "attached"
                } else {
                    "detached"
                };
                let _ = writeln!(out, "{}\t{attached}", s.name);
            }
        }
        Ok(Exit::OK)
    };
    let said = said.await;
    client.close().await;
    said
}
