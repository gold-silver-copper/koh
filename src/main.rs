//! koh CLI entrypoint: zero-macro parser, unified help, strict exit codes.
#![forbid(unsafe_code)]

use std::io::Write as _;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::process::ExitCode;

use koh::client::{Client, ConnectOptions, DialOptions};
use koh::keys::{
    PeerEntry, Role, Route, load_clients, load_or_create_key, load_servers, parse_endpoint_id,
    parse_relay_url, reset_key, save_peers, validate_peer_name,
};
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

fn take_opt(args: &[String], i: &mut usize, flag: &str) -> Result<String> {
    *i += 1;
    args.get(*i)
        .cloned()
        .ok_or_else(|| KohError::usage(format!("{flag} requires a value")))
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
        "servers" | "clients" => cmd_peers(rest, cmd == "servers"),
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

fn parse_role(s: &str) -> Result<Role> {
    match s {
        "client" => Ok(Role::Client),
        "server" => Ok(Role::Server),
        _ => Err(KohError::usage(format!(
            "role must be `client` or `server`, got {s:?}"
        ))),
    }
}

fn cmd_id(args: &[String]) -> Result<Exit> {
    let (mut role, mut key_file) = (Role::Client, None::<PathBuf>);
    let mut i = 0;
    while let Some(a) = args.get(i).map(String::as_str) {
        match a {
            "--key-file" => key_file = Some(PathBuf::from(take_opt(args, &mut i, a)?)),
            "client" | "server" => role = parse_role(a)?,
            _ => return Err(KohError::usage(format!("unexpected argument {a:?}"))),
        }
        i += 1;
    }
    let key = load_or_create_key(role, key_file.as_deref())?;
    let _ = writeln!(std::io::stdout(), "{}", key.public());
    Ok(Exit::OK)
}

fn cmd_key(args: &[String]) -> Result<Exit> {
    if args.first().map(String::as_str) != Some("reset") {
        return Err(KohError::usage(
            "usage: koh key reset [client|server] --yes",
        ));
    }
    let (mut role, mut yes, mut key_file) = (Role::Client, false, None::<PathBuf>);
    let mut i = 1;
    while let Some(a) = args.get(i).map(String::as_str) {
        match a {
            "--yes" => yes = true,
            "--key-file" => key_file = Some(PathBuf::from(take_opt(args, &mut i, a)?)),
            "client" | "server" => role = parse_role(a)?,
            _ => return Err(KohError::usage(format!("unexpected argument {a:?}"))),
        }
        i += 1;
    }
    if !yes {
        return Err(KohError::usage("refusing to delete key without --yes"));
    }
    reset_key(role, key_file.as_deref())?;
    Ok(Exit::OK)
}

/// `--key-file PATH` wherever it is in `args`, and the words that are not it.
fn key_file_and_rest(args: &[String]) -> Result<(Option<PathBuf>, Vec<String>)> {
    let (mut key_file, mut rest) = (None, Vec::new());
    let mut i = 0;
    while let Some(a) = args.get(i).map(String::as_str) {
        match a {
            "--key-file" => key_file = Some(PathBuf::from(take_opt(args, &mut i, a)?)),
            _ => rest.push(a.to_string()),
        }
        i += 1;
    }
    Ok((key_file, rest))
}

/// The words after a subcommand: as many as its usage names, and no more.
fn words<'a, const N: usize>(clean: &'a [String], usage: &str) -> Result<&'a [String; N]> {
    let words = clean.get(1..).unwrap_or_default();
    words.try_into().map_err(|_| KohError::usage(usage))
}

fn cmd_peers(args: &[String], servers: bool) -> Result<Exit> {
    let (file, kind) = if servers {
        ("servers", "server")
    } else {
        ("clients", "client")
    };
    let (key_file, clean) = key_file_and_rest(args)?;
    let mut list = if servers {
        load_servers(key_file.as_deref())?
    } else {
        load_clients(key_file.as_deref(), |n, line| {
            let _ = writeln!(
                std::io::stderr(),
                "koh: clients:{n}: ignored, not NAME ID: {line:?}"
            );
        })?
    };
    match clean.first().map(String::as_str) {
        None => {
            for e in &list {
                let route = match &e.route {
                    Some(Route::Direct(a)) => format!(" direct={a}"),
                    Some(Route::Relay(u)) => format!(" relay={u}"),
                    None => String::new(),
                };
                let _ = writeln!(std::io::stdout(), "{} {}{route}", e.name, e.id);
            }
        }
        Some("add") => {
            let usage = if servers {
                "usage: koh servers add NAME ID [--direct IP:PORT | --relay-url URL]"
            } else {
                "usage: koh clients add NAME ID"
            };
            let (Some(name), Some(id_s)) = (clean.get(1), clean.get(2)) else {
                return Err(KohError::usage(usage));
            };
            if !servers && clean.len() > 3 {
                return Err(KohError::usage(usage));
            }
            validate_peer_name(name)?;
            let id = parse_endpoint_id(id_s)?;
            let mut route = None;
            let mut j = 3;
            while let Some(a) = clean.get(j).map(String::as_str) {
                match a {
                    "--direct" => {
                        let addr: SocketAddr = take_opt(&clean, &mut j, a)?
                            .parse()
                            .map_err(|e| KohError::usage(format!("bad --direct: {e}")))?;
                        route = Some(Route::Direct(addr));
                    }
                    "--relay-url" => {
                        route = Some(Route::Relay(parse_relay_url(&take_opt(
                            &clean, &mut j, a,
                        )?)?));
                    }
                    _ => return Err(KohError::usage(format!("unexpected argument {a:?}"))),
                }
                j += 1;
            }
            list.retain(|e| e.name != *name);
            list.push(PeerEntry {
                name: name.clone(),
                id,
                route,
            });
            save_peers(key_file.as_deref(), file, &list)?;
        }
        Some("rm") => {
            let [name] = words(&clean, &format!("usage: koh {file} rm NAME"))?;
            let before = list.len();
            list.retain(|e| e.name != *name);
            if list.len() == before {
                return Err(KohError::failed(format!("no {kind} named {name:?}")));
            }
            save_peers(key_file.as_deref(), file, &list)?;
        }
        Some("rename") => {
            let [old, new] = words(&clean, &format!("usage: koh {file} rename OLD NEW"))?;
            validate_peer_name(new)?;
            let Some(entry) = list.iter_mut().find(|e| e.name == *old) else {
                return Err(KohError::failed(format!("no {kind} named {old:?}")));
            };
            entry.name = new.clone();
            save_peers(key_file.as_deref(), file, &list)?;
        }
        Some(other) => {
            return Err(KohError::usage(format!(
                "unknown {file} subcommand {other:?}"
            )));
        }
    }
    Ok(Exit::OK)
}

async fn cmd_serve(args: &[String]) -> Result<Exit> {
    let mut opts = ServeOptions::default();
    let mut i = 0;
    while let Some(a) = args.get(i).map(String::as_str) {
        match a {
            "--key-file" => opts.key_file = Some(PathBuf::from(take_opt(args, &mut i, a)?)),
            "--direct" => {
                let v = take_opt(args, &mut i, a)?;
                opts.direct = Some(
                    v.parse()
                        .map_err(|e| KohError::usage(format!("bad --direct: {e}")))?,
                );
            }
            "--allow" => opts
                .allow
                .push(parse_endpoint_id(&take_opt(args, &mut i, a)?)?),
            "--shell" => opts.shell = Some(take_opt(args, &mut i, a)?),
            "--no-relay" => opts.disable_relay = true,
            "--max-connections" => {
                // (A value that is no number is out of the range too, and is told the same.)
                opts.max_connections = cap(a, take_opt(args, &mut i, a)?.parse().unwrap_or(0))?;
            }
            _ => return Err(KohError::usage(format!("unexpected serve flag {a:?}"))),
        }
        i += 1;
    }
    run_serve(opts).await?;
    Ok(Exit::OK)
}

fn parse_common_dial(args: &[String], i: &mut usize, opts: &mut DialOptions) -> Result<bool> {
    let Some(a) = args.get(*i).map(String::as_str) else {
        return Ok(false);
    };
    match a {
        "--key-file" => opts.key_file = Some(PathBuf::from(take_opt(args, i, a)?)),
        "--direct" => {
            let v = take_opt(args, i, a)?;
            opts.direct = Some(
                v.parse()
                    .map_err(|e| KohError::usage(format!("bad --direct: {e}")))?,
            );
        }
        "--relay-url" => opts.relay = Some(parse_relay_url(&take_opt(args, i, a)?)?),
        _ => return Ok(false),
    }
    Ok(true)
}

fn parse_dial_args(
    args: &[String],
    allow_dash_dash: bool,
    mut on_arg: impl FnMut(&str, &[String], &mut usize) -> Result<()>,
) -> Result<(DialOptions, Vec<String>)> {
    let mut opts = DialOptions::default();
    let mut argv = Vec::new();
    let mut i = 0;
    while let Some(a) = args.get(i).map(String::as_str) {
        if allow_dash_dash && a == "--" {
            argv.extend_from_slice(args.get(i + 1..).unwrap_or_default());
            break;
        }
        if !parse_common_dial(args, &mut i, &mut opts)? {
            on_arg(a, args, &mut i)?;
        }
        i += 1;
    }
    Ok((opts, argv))
}

fn sh_argv(line: String) -> Vec<String> {
    vec!["/bin/sh".into(), "-c".into(), "--".into(), line]
}

fn finish_argv(sh_line: Option<String>, argv: Vec<String>, missing: &str) -> Result<Vec<String>> {
    match sh_line {
        Some(line) => Ok(sh_argv(line)),
        None if !argv.is_empty() => Ok(argv),
        None => Err(KohError::usage(missing)),
    }
}

async fn run_exec(
    server: &str,
    opts: &DialOptions,
    argv: Vec<String>,
    cwd: Option<String>,
) -> Result<Exit> {
    let client = Client::connect(server, opts).await?;
    let code = client.exec(argv, cwd).await;
    client.close().await;
    let code = code?;
    Ok(Exit(u8::try_from(code).unwrap_or(1)))
}

async fn cmd_exec(args: &[String]) -> Result<Exit> {
    let (mut server, mut cwd, mut sh_line) = (None, None, None);
    let (opts, argv) = parse_dial_args(args, true, |a, args, i| {
        match a {
            "-C" | "--cwd" => cwd = Some(take_opt(args, i, a)?),
            "--sh" => sh_line = Some(take_opt(args, i, a)?),
            _ if server.is_none() && !a.starts_with('-') => server = Some(a.to_string()),
            _ => return Err(KohError::usage(format!("unexpected exec argument {a:?}"))),
        }
        Ok(())
    })?;
    let server =
        server.ok_or_else(|| KohError::usage("usage: koh exec SERVER [-C DIR] -- PROG ARG..."))?;
    let argv = finish_argv(
        sh_line,
        argv,
        "missing command (use `-- PROG ...` or `--sh 'LINE'`)",
    )?;
    run_exec(&server, &opts, argv, cwd).await
}

/// `koh connect`.
async fn cmd_connect(args: &[String]) -> Result<Exit> {
    let mut server = None;
    let mut asks = ConnectOptions::default();
    let (opts, argv) = parse_dial_args(args, true, |a, args, i| {
        match a {
            "-C" | "--cwd" => asks.cwd = Some(take_opt(args, i, a)?),
            "--session" => asks.session = Some(take_opt(args, i, a)?),
            _ if server.is_none() && !a.starts_with('-') => server = Some(a.to_string()),
            _ => return Err(KohError::usage(format!("unexpected argument {a:?}"))),
        }
        Ok(())
    })?;
    asks.argv = argv;
    let usage = "usage: koh connect SERVER [--session NAME] [-C DIR] [-- PROG...]";
    let server = server.ok_or_else(|| KohError::usage(usage))?;
    let client = Client::connect_view(&server, &opts).await?;
    let code = client.connect_interactive(asks).await?;
    Ok(Exit(u8::try_from(code).unwrap_or(1)))
}

/// `koh sessions SERVER`, and `koh output SERVER --session NAME` (`output`).
async fn cmd_session(args: &[String], output: bool) -> Result<Exit> {
    let (mut server, mut session) = (None, None);
    let (opts, _) = parse_dial_args(args, false, |a, args, i| {
        match a {
            "--session" if output => session = Some(take_opt(args, i, a)?),
            _ if server.is_none() && !a.starts_with('-') => server = Some(a.to_string()),
            _ => return Err(KohError::usage(format!("unexpected argument {a:?}"))),
        }
        Ok(())
    })?;
    let req = match (server.is_some(), session) {
        (true, None) if !output => Request::Sessions,
        (true, Some(session)) => Request::Output { session },
        _ if output => return Err(KohError::usage("usage: koh output SERVER --session NAME")),
        _ => return Err(KohError::usage("usage: koh sessions SERVER")),
    };
    let client = Client::connect(server.as_deref().unwrap_or_default(), &opts).await?;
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
