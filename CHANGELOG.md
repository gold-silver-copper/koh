# Changelog

All notable changes to koh are documented here. The format is based on
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and koh aims to follow
[Semantic Versioning](https://semver.org/spec/v2.0.0.html) for the **binary's CLI, the on-disk
key format, and the wire protocol (its ALPN)**. The `koh` library is internal: it exists so the
binary, its tests and the fuzz targets share code, and any release may change it.

> **A note on versions.** [crates.io](https://crates.io/crates/koh) is the source of truth for what
> was actually released. Two git-tag-only gaps exist from koh's early, fast-moving security-review
> period: **v0.4.0–v0.4.3** were tagged during a rapid follow-up series but superseded by **0.4.4**
> before publishing, and **v0.6.0** (encrypted-at-rest keys, vt100 containment, per-node-id authz) was
> developed and folded into **0.7.0** rather than released on its own. Published versions:
> 0.1.0–0.3.2, 0.4.4, 0.5.0, 0.7.0–0.12.0, 0.13.0, 0.14.0, 0.15.0, 0.16.0, 0.17.0, 0.17.1, 0.17.2, 0.18.0, 0.18.1, 0.19.0, 0.19.1, 0.19.2, 0.19.3, 0.19.4, 0.20.0, 0.21.0 and 0.21.1 (0.12.1 is tag-only).

## [0.21.1] — 2026-12-04

### Fixed

- koh builds and runs on Android (Termux): `cargo install koh` failed there because fuxix (0.13.0) had no
  constants for Android; koh now needs fuxix 0.13.1. On Android koh takes Linux's paths: the terminal is written
  without waiting, a session's socket path may have 108 bytes, and a session is held by the running binary.
  Termux needs `pkg install rust clang` (a dependency of iroh compiles C).

## [0.21.0] — 2026-12-04

### Changed

- A session is drawn from its emulator's state, never passed through (README, *Your terminal
  is yours*): each terminal attached is sent what changed since it was sent last (`fux-vt`'s
  `Term::frame`), at its own size, on the alternate screen behind a keyboard-flags entry of
  koh's own; a slow one skips what it had no time for (no 1 MiB backlog). Your title, colours,
  tab stops, scroll region, autowrap, scrollback and the flags beneath koh's are never touched,
  nor your main screen while there is no link; the emulator answers the program. Leaving puts
  the terminal back before anything still to be written, but a program's last screen (ten
  seconds at most); `Ctrl-] .` is heard at once without a link. Sizes apply at most every 50 ms.
- **The protocol is `koh/24`**: clients and servers before this do not work with it. A session
  started by a koh before this one cannot be attached (it says so, and draws nothing); it ends
  with its program. A session whose program has ended gives each client attached ten seconds
  (was two) to be sent its last screen and code.
- Leaving no longer brings back a title the terminal had put aside (`CSI 23;2t`: koh puts none
  aside, so it popped one of the user's) nor resets the cursor's colour (OSC 112). With no
  session, the program may change your terminal's title, colours and keyboard flags as if run
  in it directly, as with ssh; the README now says so.
- `koh connect` with no `--session`: what is typed while there is no link is dropped when the
  program is run anew on reconnect, not typed into the fresh run. With `--session NAME` (the same
  program attached to again) it is still typed when the link is back.

### Removed

- `koh servers` and `koh clients` (list, `add`, `rm`, `rename`). The files stay as they were:
  edit `servers` (`NAME ID [direct=IP:PORT | relay=URL]` a line) and `clients` (`NAME ID` a line)
  in the config dir (`$KOH_CONFIG_DIR`, else `$XDG_CONFIG_HOME/koh`, else `~/.config/koh`) by hand,
  e.g. `echo "box ID direct=IP:PORT" >> "${KOH_CONFIG_DIR:-${XDG_CONFIG_HOME:-$HOME/.config}/koh}/servers"`,
  with the ID that `koh id server` prints on the server. In `servers` the first line of a name
  wins: edit its line, do not append a second. In `clients` every valid line allows its ID: to
  stop allowing a key, delete its line.

### Fixed

- A session no longer loses what its program wrote last as it ended (on Linux, under load): it
  reads the pty until it is closed. If what the program started keeps it open, the session stops
  reading at the first of: 1 MiB more read since the program's end; or, one second after the end
  (a fixed deadline, not reset by output), once the pty holds nothing more (what it holds then
  is read). What the kernel hands koh later than that, while something may still hold the pty,
  is lost: koh cannot tell a held pty from a late one. A program whose output never stops is
  still seen to end, and many clients connecting at once hold up neither the reading nor the
  deadline.
- A session serves 64 connections at once at most (past that, one is closed unanswered) and
  closes one that says nothing for five seconds: connections that come and go, or stay silent,
  no longer pile up in it.
- `koh connect` with no `--session` no longer loses what its program wrote last as it ended (on
  Linux, under load): it reads the pty as a session does, with the same bounds. From when koh
  sees the program's end, what is still to be sent, its code too, has ten seconds: a client
  that takes nothing more is not waited on for ever. What is typed then is dropped.
- A session's program is told a new size that changes only the pixels, not the cells (a font
  change): before, the size was dropped when the cells were the same.
- A `clients` file that is a FIFO whose writer is still open no longer fails every connection
  with `Resource temporarily unavailable`: what has been written so far is the list, up to its
  last whole line. Write each line whole, in one write of at most 4096 bytes (README).
- When koh cannot wait on a program it ran (`koh exec`, or `koh connect` with no session), the
  client gets code 1, with the reason on `koh exec`'s stderr or in `koh serve`'s log, instead of
  the program's group being hung up and `koh exec` saying no code came.

## [0.20.0] — 2026-11-29

The protocol is new (`koh/23`): clients and servers before this do not work with it.

### Changed

- `koh connect HOST [--session NAME] [-- PROG]`: a named session is a `koh hold` process of its own
  that keeps the program, its pty and an emulator of its screen (fux-vt), reached by `koh serve`
  through a private socket in `STATE/sessions/`. It outlives its clients and `koh serve`; every
  attach is drawn anew from the emulator (both screens, the saved cursors, the scroll region, the
  pen, a waiting wrap and the input modes); a client too far behind is drawn anew instead of fed its
  backlog. Without a name, connect runs the program on a plain pty, like ssh.
- `koh sessions` lists the sessions and whether a client is attached; `koh output --session` prints
  a session's screen.
- koh needs no fux on the server and carries none: it no longer reads fux's pane folders.

### Removed

- `koh rsh`, `koh run`, `jobs`, `logs`, `kill`, `wait`, `koh fux`, `koh view-session` and
  `--max-sessions`. Jobs are `koh exec host nohup …`; rsync and git go over ssh.
- Exit code 124: nothing gives it.

## [0.19.4] — 2026-11-28

The protocol is 0.19.0's (`koh/21`): clients and servers of 0.19.0 to 0.19.4 work together.

### Fixed

- `koh exec` and `koh rsh`: a `stdin` that is cut off (the link reset mid-transfer, or the client
  stopped by a signal, by its output closing, or before the server answered) is no longer taken
  for the end of the input: `koh serve` holds the command's `stdin` open until it has hung the
  command up. (The client also resets, not finishes, a stream it did not finish; a local `stdin`
  that cannot be read, such as a folder, is such a cut, and its command is hung up.)
- `koh output --last`, `koh wait --session` and the script in `koh help-agents` keep the blank
  lines at the end of a command's output up to its `end` mark, also before the next prompt is
  drawn; the script's `wait` gives up, with 1 and a line on stderr, after 50 tries that do not
  read the marks as of one moment.
- `koh serve` refuses a state directory (such as `$TMPDIR/koh-UID` when `XDG_RUNTIME_DIR` is
  unset), `fux` folder or workspace folder that is another user's or writable by group or others
  (a link is followed, and what it leads to is checked, with the folder that holds it).

### Changed

- koh carries fux 0.45.2: closing a pane with `Ctrl-b x y` is immediate, and a pane's holder
  answers from `colours` and `keyboard` only when they are the user's own.
- A session's name is fux's (`fux::is_name`), as it was in effect.

### Removed

- `koh::atomic_write` and the duplicated peer-list and connection code of the CLI (`koh servers`
  and `koh clients` share it; their lists are written with `fux::replace`, so they are 0600).
  In the library, `ServerEntry` and `ClientEntry` are one `PeerEntry`, and `save_servers` and
  `save_clients` are one `save_peers`.

## [0.19.3] — 2026-11-28

The protocol is 0.19.0's (`koh/21`): clients and servers of 0.19.0 to 0.19.3 work together.

### Fixed

- `koh wait --session`, and the script's `wait` in `koh help-agents`, on a session that ended
  with its last command could give the session's status and screen, not the command's code and
  output. Each now asks whether the session lives before it reads its marks, not after.

### Changed

- The tests run the script in `koh help-agents` also with dash and mawk, and with busybox's
  ash, awk and sleep, where they are found; CI's Linux job has them, and fails if one of the
  three was skipped. Nothing in the script had to change for them.

## [0.19.2] — 2026-11-28

The protocol is 0.19.0's (`koh/21`): clients and servers of 0.19.0, 0.19.1 and 0.19.2 work together.

### Fixed

- `koh connect` told to end with a terminal that takes nothing could stay there, on Linux and
  macOS (since 0.18.0), when a write to that terminal was in progress as it ended: it waited
  for that write. (One still waiting its turn was given up after a quarter of a second, and
  koh left.) Under a shell it is gone within a second, as 0.18.0 said.
- `koh connect` ending by itself (the session's end, `Ctrl-] .`, an error) waits for its
  terminal to take what puts it back, as long as that takes, or until it is told to end, when
  it gives the terminal a quarter of a second more and ends as it was told to (0 or 130, no
  error said to a terminal that takes nothing). 0.19.1 gave the terminal a quarter of a second,
  and then waited for a write in progress anyway.

## [0.19.1] — 2026-11-27

The protocol is 0.19.0's (`koh/21`): clients and servers of 0.19.0 and 0.19.1 work together.

### Changed

- koh carries `fux` 0.45.0. A job whose program is not found (127) is told from one that cannot
  be started (126) by the status `fux start` exits with, not by the words of its error; and
  `koh fux start` itself exits 127 or 126 there, where it exited 1.

### Removed

- `koh wait --session`'s refusal of a session with no `marks.dropped`, and the script's line in
  `koh help-agents` that did the same: no released koh started one. `koh wait --session` counts
  its marks from 0.
- The client's check that the server's answer to an attach is a session's name and the run it
  asked for: the server checks both on the next attach.
- The crate's keyword `mosh`, for `remote`: koh predicts no keys and does not roam.

### Fixed

- The script in `koh help-agents`: `last` cuts at the marks' bytes, as `koh output --last` does,
  so a command's last line with no line break is printed (it was left out), and so are one empty
  line on an otherwise blank screen and, where no output was marked, the screen; and
  `wait` prints the output of the command whose exit code it gives, of one read (of two that had
  ended, it printed the second's).

## [0.19.0] — 2026-11-26

koh 0.19.0 speaks `koh/21`, which 0.18 does not: upgrade clients and servers together. It needs no
`fux` installed: it carries `fux` 0.44.0 (`koh fux …`). Sessions that a 0.18.1 server started carry
over to it; jobs do not (below).

### Added

- **`koh rsh HOST WORD…`**, ssh's argument shape over `koh exec`, so `rsync`, `git` and `tar` run
  over koh with no wrapper:
  - `rsync -a --delete --exclude target -e 'koh rsh' src/ box:dst/` (and `box:dst/ dst/` to pull)
  - `GIT_SSH_COMMAND='koh rsh' git clone box:repo.git`
  - `tar -C src -cf - . | koh rsh box 'mkdir -p dst && tar -C dst -xf -'`

  Before `HOST` it takes only `--key-file`, `--direct`, `--relay-url` and `--`; ssh's own flags
  (`-l`, `-p`, `-o`) exit 2, so a git set to `ssh.variant = ssh` needs `git -c
  ssh.variant=simple`. The words after `HOST` are joined with spaces and run by `/bin/sh -c --`.

### Changed

- **`koh exec` and `koh rsh`:**
  - Once the remote output is drained and the command's status has come, koh exits without
    waiting for its own stdin to close. (A process the command left holding its output open
    keeps koh waiting, as with ssh.)
  - Input and output are pumped apart, so a remote stdin that is full no longer keeps koh from
    draining the output.
  - With `koh exec box -- yes | head -1`, koh exits 141 on its next failed write and closes the
    link. When the client goes while the command runs, the server sends its process group SIGHUP
    and, 2 s later, SIGKILL.
  - Exit statuses: the remote command's own is passed through. koh's own are 141 for a closed
    output pipe, 1 for another error writing its output, 128+N for signal N (INT, TERM, HUP,
    USR1) once connected, and 255 when the link fails or no status comes. 3 means the
    connection could not be made. After connecting, a transport failure that was 3 in 0.18.1,
    and an end with no status that was 0, are 255 now. (4 refused, 75 busy, 126 and 127 are as
    before.)
  - `exec --sh LINE` and `run --sh LINE` run `/bin/sh -c -- LINE`, so a line that begins with
    `-` is not read as one of sh's options.
  - A terminal's stdin is sent as end of input; any other stdin is forwarded (as before).
- **Jobs are `fux` panes, and `koh serve` keeps none in memory:**
  - They live in `STATE/fux/koh-jobs/NAME`, the log in `out`; 0.18 kept them in
    `STATE/jobs/NAME`, the log in `log`. 0.19.0 does not list jobs 0.18 started: remove
    `STATE/jobs`.
  - A job outlives a restart of `koh serve`, not a reboot.
  - When a job's program ends, whatever it left running in its process group is hung up (use
    `nohup` or `setsid` for what must stay).
  - `koh kill` reaches a job while its holder lives; once the holder is gone it cannot signal
    what the job left. A signal outside 1–31 exits 2 (0.18 sent TERM). On a job that is not
    running it says so on stderr and exits 0.
  - A name that is running still cannot be started again (exit 1). An ended name started anew
    replaces the old job and its log; a `koh wait` or `koh logs -f` on the old one then says
    `that job was started anew` and exits 1.
  - Job names are session names: ASCII letters and digits, `.`, `_`, `-`, at most 64, no dot first,
    and not `-`, `colours`, `keyboard` or `layout`. A job given no name is the first free number,
    `1`, `2`, … (it was `j1`, `j2`, …).
  - `koh jobs` lists the oldest first (it was by name). Its command column stops at 4,096
    characters, and for `run --sh LINE` it shows `/bin/sh -c -- LINE`, not `LINE` alone.
  - `koh logs`, with or without `-f`, exits 141 when its stdout is a closed pipe, 1 on another
    error writing it, and 255 if the stream closes before the server reports the end.
  - `koh wait --tail N` gives at most 8 MiB less 4 KiB, also if that cuts a line: use
    `koh logs --tail N` for the whole lines.
- **`koh jobs` and `koh sessions`** print a control character in any field as `?`.
- **`koh clients`** prints `NAME ID` only, and names each line it skips on stderr. A successful
  `add`, `rm` or `rename` writes the file anew from the lines it accepts; `rm` or `rename` of a name
  that is only on a skipped line exits 1 and leaves the file. `servers` and `clients` `rm` and
  `rename` refuse a word more.
- **`koh serve`, told to end, waits a few seconds for its connections to end** (their commands
  hung up) before it lets go of its key.
- **Errors are written to stderr**, as `koh: …`, and the exit status says which kind.

### Removed

- **`koh cp` and `--sync`/`--exclude` on `exec` and `run`:** use rsync over koh,
  `rsync -a --delete --exclude target -e 'koh rsh' src/ box:dst/`.
- **Scoped keys, `koh clients add NAME ID --cp DIR | --exec DIR`:** an allowed key can do what
  the server's user can. To keep a client to less, run its `koh serve` as another user or on
  another machine. An old scoped line in `clients` allows nothing: a key that is only on such
  lines is refused, exit 4 (a `NAME ID` line for that id, or `koh serve --allow`, still allows
  it), and 4 no longer means "out of scope".
- **`--json`, on every command:** `koh jobs` and `koh sessions` print a line a job or session,
  the fields separated by one tab and the last of them the rest of the line, as `koh --help`
  says: `koh jobs box | awk -F '\t' '$1 == "build" && $2 == "running"'`. `koh run` prints the
  job's name; `koh wait` prints the tail of the output on stdout and how it ended on stderr,
  and exits with its status.
- **QR codes** (`koh serve`'s and `koh id --qr`): copy the id that `koh id` or `koh serve`
  prints.
- **`koh wait --text TEXT`:** wait for the job's end, `koh wait box build`, or follow its log,
  `koh logs box build -f`.
- **The need for `kill(1)` and `id(1)`** on the server's `PATH`.

### Security

- **A `clients` line that is not `NAME ID` allows nothing.** 0.18.0 and 0.18.1 read
  `cp=DIR` and `exec=DIR` as scopes, but any other third word (`laptop ID # my laptop`,
  `copy=/srv`, `cp:/srv`) as a key with full access.

### Fixed

- **Several `koh` commands of one client at once no longer cut each other's links:** each
  process dials with a key of its own and proves the client key on every request.

### Not guarded

- An `exec` or `rsh` client killed with `-9`, or whose path goes down: its remote command can
  run on until the link times out, about 15–20 s.
- A job holder killed with `-9` leaves its program running: `koh jobs` lists the job as
  `ended`, and `koh wait` exits 1.
- Two `koh serve` of one user on one state directory share the jobs folder and do not
  coordinate starts: run one per state directory.
- A job's log grows without bound: remove ended jobs' folders, or start the name anew.

## [0.18.1] — 2026-11-25

The protocol is 0.18.0's (`koh/20`): only a server needs this one.

### Fixed

- **A bell is not written over the session's last row.** When a session's program rang the bell
  (vim, on Escape in normal mode), `NAME: bell` stood in the bottom right corner of the client's
  screen until the next key, over the program's own row; a notice's words (OSC 9) likewise. The
  bell and the notice are passed on to your terminal, as before, and nothing is drawn. This is
  fux 0.43.5, which koh now has in it.

## [0.18.0] — 2026-11-25

### Security

- **A scoped key is not a confinement.** A `--cp DIR` or `--exec DIR` key is held to `DIR` by
  the text of the path it names: the path begins with `DIR` (as `clients` has it, or as that
  resolves) and goes on with plain names (no `..`), and so does every name a copy sends. The
  path a client names is not resolved, so a symlink beneath `DIR` leads where it leads, in a
  copy and in a command's starting directory; and a `DIR` written as its resolved path refuses
  a path that reaches it by another name (`/home/u/d` for `/var/home/u/d`). 0.17.2 refused a
  scoped key's path through a symlink; koh now has no anti-symlink mechanics (a key file that
  is a symlink is read as the file it leads to) and trusts the machines it runs on
  (`SECURITY.md`, `docs/THREAT_MODEL.md`). A symlink in a tree that is read is not sent,
  `--delete` leaves it, one in the tree a copy lands in is followed, and a file that lands
  where one is replaces it.
- A file is written under a new name of its own beside where it lands (it was `.NAME.koh-tmp`,
  written over whatever had that name) and removed if the copy is cut short.
- A copy's receiver refuses a manifest of more than 100,000 entries and a file it did not ask
  for, and stops at a file longer than its sender said.
- What a peer says went wrong is never taken for success: its exit code is used only if it is
  one koh has for a failure, and is 1 otherwise. A server could make a failed `koh cp` exit 0.
- `koh serve` takes at most `--max-connections` connections (64), each counted from when the
  server takes it up (after its first packet has arrived; the time that packet waited is not
  counted), and closes one that has not finished its handshake and proved an allowed key
  within 10 s of then; it keeps at most `--max-sessions` sessions (64), an ended one making
  room for a new one once that has started. Each takes 1 to 65535. Past either a client
  exits 75, also when the server refuses it before it has connected. A connection let in only
  to be told "busy" is told within 2 s of being taken up if it has connected by then, and is
  dropped without being told if it has not. Nothing bounded these. A connection's place comes
  back when it is closed, or after it has been silent for its idle timeout (15 s for a command
  or a copy); so a `koh` command that fails now closes its connection as one that succeeds
  does.
- A connection is given no unidirectional streams (it had four, which nothing read).
- A session's picture listing is read in time that grows with its length: a server could fill
  a frame with picture names and keep a client busy for minutes.

### Fixed

- `koh serve` refuses to start on a key another `koh serve` holds, with exit 75. The marker
  beside the key was never locked, so a second server started, and whichever stopped first
  removed the other's marker.
- A copy that its other end stops says why and exits with that reason (a refusal: 4); it was a
  decode error, exit 1.
- `koh wait SERVER JOB --timeout N` with more seconds than the clock has (18446744073709551615,
  say) is a wait with no limit. It panicked the server's task for the request, and the client
  was told its connection had closed. Every limit a peer or a flag sets is made in one place:
  one that is out of range means no limit, and is refused nowhere.
- `koh logs -f` and `koh wait JOB` end on the server when their client's stream does. They
  went on reading the job's log until the job ended.
- A connection's place among `--max-connections` is given back when its requests have ended:
  5 s after the connection is gone those still going are ended, and then the place is given
  back. It was given back at once, and a command that hanging up does not end, or a copy still
  at its files, went on beside the client that had the place next.
- A copy of a large tree does not hold up the server's other clients while the tree is hashed.
  Beside a 3 GB tree, a key typed into another client's session waited up to 2.2 s, the whole
  time the hashing took (it grows with the tree, towards the 15 s and 30 s a silent connection
  is allowed). Nor is the folder of a session that goes for a new one removed while every
  attach waits, nor a job started on a thread that serves other requests.
- After a redial, `koh connect` gives the server five seconds to answer, as on the connection
  it had. A server that took the new connection and did not answer held it for as long as it
  lived.
- A FIFO where a key, `clients`, `servers` or a job's log is expected holds no reader. `koh
  serve` reads `clients` at every request, and one there held it for good.

### Changed

- **A session is a `fux` pane on the server, kept by `fux`'s holder and shown by a viewer
  there** (the README's "Sessions are `fux` panes", with its lines of don't and do). koh has
  `fux` 0.43.4 in it: `koh fux …` is `fux …`, and `koh hold …` is the holder. `koh serve` keeps no
  table of sessions: the folders are the sessions. Every break of it, in one place:
  - **`koh/20`.** A client and a server of before and after do not talk: the handshake fails.
    Both ends are to be this koh.
  - **The session's viewer runs on the server**, one for each `koh connect`, on a terminal of
    the client's size: what it draws is sent as it comes and written to your terminal, and
    what you type is sent to it. The client keeps nothing of a session. A first screen is a
    screen's worth of bytes, whatever history the session has.
  - **`koh mount` is removed.** Nothing of a session is a file on the client, and a local key
    script cannot act on a remote pane. `koh output`, `koh wait --session` and `koh sessions`
    read the session's files on the server.
  - **Nothing is asked of your terminal across the link**, where an answer may come late and
    be taken for typing. `koh connect` asks it itself, once, before its first attach: the
    kitty keyboard flags it takes and its foreground, background and cursor colours. The
    answers go with each attach, and a session's programs are answered from them. A terminal
    that answers nothing costs one second, once; answers that come later than that are
    typed into the session.
  - **Without a link** your terminal is put back at once (its own screen, no mouse reports)
    and says `koh: no link; reconnecting`; `Ctrl-] .` leaves then too. What is
    typed meanwhile is held, 64 KiB of it, and typed once on return; what was on its way when
    the link died may be lost. A silent link is known to be lost after 8 s (it was 30). A
    terminal resized meanwhile has its size taken on return, and a link that goes during
    the first attach is dialled again.
  - **Every end of `koh connect` but `kill -9` puts the terminal back**; after that one, type
    `reset`. Told to end (SIGTERM, SIGHUP, SIGINT) it is gone within a second, also when its
    terminal takes nothing, from before koh started or since.
  - **`koh serve` told to end (SIGTERM) closes as on Ctrl-C**: a service that is stopped or
    restarted tells its clients at once, and they say `no link` then and not ten seconds on.
  - **koh has one key, `Ctrl-] .`**, read by `koh connect` where it is typed (`Ctrl-] Ctrl-]`
    types one Ctrl-]). What was typed before it is typed before koh leaves: it has a second. **`C-b d` and `C-b C-b` are no keys of koh's any more**: `C-b` is the
    session's, so a `tmux` there has its prefix as it is typed.
  - **Sessions outlive `koh serve`.** They died with it. Stopped and started again it has them,
    and a client dials again and attaches to the run it had. (Under systemd that takes
    `KillMode=process`; on Linux a `koh` binary that was replaced starts no new session until `koh
    serve` is started anew.)
  - **Where they are:** `STATE/fux/koh-sessions/NAME`, which `koh serve` prints; it was
    `STATE/sessions/sN`. An ended session's folder stays: `--session NAME` shows how it ended, and
    ends the same, until the folder is removed. It counts against `--max-sessions`, where the
    oldest ended one that no client has makes room for a new one.
  - **`--session NAME` is a name:** letters, digits, `.`, `_` and `-`, 64 at the most, no dot
    first, and none of the four `fux` keeps for itself (`-`, `colours`, `keyboard`, `layout`).
    With none given a new session has fux's first free number, which is free again once its folder
    is removed; it was a number counted up and never used twice. **A name that is not there is
    started** (it was "no session", exit 127).
  - **Exit codes.** `koh connect` exits 1, not 0, where nothing says how the session ended (its
    holder was killed, the machine was restarted, its folder was moved). Left by its keys,
    hung up or told to end (SIGTERM), it exits 0 and the session runs on.
  - **Pictures** are sixel alone, as in `fux` 0.43, within fux's bounds on a pane: a program that
    draws with the Kitty graphics protocol alone shows nothing. Your terminal is taken to draw
    sixel: one that does not shows nothing where the picture is.
  - **A megabyte pasted into a session is typed whole**, as fast as its program reads.
  - **`koh serve` removes at its start** the folders of viewers that were killed with a
    server before it (`STATE/fux/.view.PID`).
  - **`koh sessions`:** `id`, a number, is `name`. The list is the oldest first, by when each
    pane's `status` was written (it was by number). `state` is what the pane's `state` says
    (`exited N`, `killed N`, `hungup`): `running` only while its holder lives, and `ended` where
    none does and nothing says how. A session is busy (`running_command`) while its shell's last
    mark is `output`; it was `command` or `output`, which said busy at an idle prompt. `age_secs`
    counts from when the pane's `status` was written. A list of any length comes, in pieces.
  - **`koh output --last`** is selected by the marks' lines and bytes, as fux's own key for it
    cuts, not by whole lines: a last line with no line break is there (a line break is added to
    it), and the prompt after it is not. An `end` that has no `output` since the `end` before it
    (an empty line entered) ends no command: it reached back to the output of the one before. A
    text of any length comes, in pieces (past 8 MiB it failed).
  - **`koh wait --session`** is for the first command that ends after it was asked: its code and
    what it printed, read together. It goes by the numbers `fux` 0.43.2 gives a pane's marks
    (`marks.dropped`): a command has ended when an `end` of a higher number than the last is
    there, whatever the screen did meanwhile (it counted `end` marks, of which a pane keeps a
    thousand, and so saw none once a session had some 250 commands). Where more marks came than a
    pane keeps, it gives the oldest `end` still listed and says that it is not known to be the
    first. A session whose holder is of an older `fux` has no numbers, and a wait for it is
    refused. It exits 1, not 0, for a session that ended without saying how, or whose folder is
    gone or another run's. It is no longer waited for once its client has left. `koh wait SERVER
    JOB --session NAME`, and `--text` or `--tail` with `--session`, are a usage error (exit 2).
  - **`koh help-agents`** prints the help and, after it, recipes: a session's files, and
    `sessions`, `output` and `wait --session` as a script over them for `koh exec`. `koh help` is
    as it was.
- An entry more than 128 directories beneath its tree is not copied: the end that reads the
  tree says so before anything is sent or removed (exit 1). With `--delete` that holds for
  what the destination already has, so something deeper there fails the whole copy, even
  where the copy would have removed it.
- A tree that cannot be looked through fails the copy (exit 1) before anything is sent or
  removed: an entry whose stat fails is not taken for absent. `koh cp --dry-run` fails as the
  copy would when its destination is there and is no directory (a symlink that leads nowhere
  is one such).
- `rustix` is no longer a dependency. A copy is `std::fs` on paths, and the lock on a server's
  key is opened with std. The directory of a key is no longer refused for being another user's
  (it is still refused if group or others may write to it). `koh cp -p` sets a file's
  modification time and leaves its access time alone.
- `koh serve` needs `kill(1)` on its `PATH`, and does not start without it (exit 1): the
  process group of a job, and of a `koh exec` command the server hangs up, is signalled with
  it. `koh kill` waits for it without holding up other requests, for 5 s at most, and fails
  (exit 1) if a group that is still there was not signalled, whether or not the job's first
  process has ended.
- Where `XDG_RUNTIME_DIR` is not set, `koh serve` needs `id(1)` on its `PATH` too: the number
  in the state directory's name (`TMPDIR/koh-UID`) is what `id -u` says, and a server that is
  not told does not start (exit 1).
- `SECURITY.md` names the files that exist, and `docs/THREAT_MODEL.md` is back, written against
  this code. `fuzz/` holds fuzz targets for what a peer sends; `cargo test` runs the same entry
  points under a fixed-seed mutation run.

## [0.17.2] — 2026-11-16

A server that stayed busy until restarted, and a copy that never ended. The protocol is 0.17.1's.

### Fixed

- `koh serve` gives a connection's place among `--max-connections` back once the connection is
  gone: closed by either end, or silent for its idle timeout (10 s for a command or a copy). A
  copy whose client was stopped or killed partway (`timeout 20 koh cp …`, a retry loop) left the
  server's end of it waiting for ever, holding its place; once as many had gone that way as the
  server has places (64), every client was told `server busy: too many connections at once` with
  nothing running, until the server was restarted. The copy's end now sees its stream gone and
  ends, and whatever a request still waits for, it is dropped 5 s after its connection is gone;
  the server's log says which request that was. A connection that stays open keeps its place, as
  before.
- `koh cp`, and the `--sync` of `koh exec` and `koh run`, fail once their connection is gone:
  the server closed it (busy, say, which they then say), or nothing came from it for the 10 s
  idle timeout (its machine froze, the link went); 5 s later at most they say the copy was cut
  short. They used to wait for ever. A server that keeps its connection alive and sends nothing
  is still waited for.
- `koh serve` refuses to start on a key another `koh serve` is already serving with. Two servers
  on one key share an endpoint id, so each client connection reached one or the other: a job
  started on one was "no such job" to a wait that reached the other.
- `koh wait` that saw its job end exits with the job's status even when the job's last lines,
  asked for afterwards on a new connection, cannot be shown; it says why on stderr. It used to
  exit 255 with that error ("no such job"), as if the wait itself had failed. A wait that timed
  out keeps its 124 the same way.

## [0.17.1] — 2026-10-22

fux-vt 0.13.0 and fuxix 0.6.3, with fux's review fixes.

### Fixed

- The terminal koh emulates: a pasted `\r\n` is one CR, not two; out-of-range DECSTBM/DECSLRM
  are clamped, as xterm does, instead of ignored; a scroll region at the top of the screen sends
  its lines to scrollback (irssi/weechat status lines); history no longer leaks room at each
  resize; a lone UTF-8 byte the user types becomes U+FFFD after the wait instead of holding the
  next key.

### Changed

- The check for keys the program has yet to read is fuxix's now (`Master::keys_unread`), the
  same poll-then-`FIONREAD` koh had its own copy of.

## [0.17.0] — 2026-10-21

A review of the week's rewrite: its bugs fixed, and a smaller, simpler koh.

### Fixed

- **`koh cp -r --delete NAME SERVER:` could delete the server's home.** A tree copied to a
  directory of its own name was merged into it, and `SERVER:` is the home, so a local directory
  named as the user was taken for the home's contents. That rule is gone: `X/.` copies into.
- A read-only source directory no longer makes its own files fail to land, and `-p` keeps
  directories' times: a directory gets its mode and time once its files have landed.
- `--exclude` patterns with a `/` match the same path at both ends, from the top of the tree
  copied, so `--delete` never removes what they exclude. The receiver refuses more than a window
  of files waiting for their bytes.
- Removing or rescoping a client hangs up its jobs, not just its sessions; a server's shutdown
  waits for every command and job it hung up.
- `koh wait --text` on a job searches only what came since it last looked, outside the log's lock.
- A resize during a reconnect reaches the program; a job that exits 124 is not taken for a timed
  out wait; a `koh wait` cut short closes its connection; exit 3 means only "not reached".
- The menu no longer replaces a saved name, which dropped a client's scope and a server's route.
- A right-side prompt (zsh `RPROMPT`, powerlevel10k, fish) no longer turns prediction off, and a
  line-editing key can no longer predict away part of the prompt.
- `koh output --last` of a command that printed nothing is empty; a redraw keeps soft wraps soft,
  and puts back where the program saved the cursor before its full screen.

### Removed

- `koh cp --atomic` (it was not atomic) and `--diff`; the "kept" count and the list of skipped
  names in the summary.
- `koh key info` (`koh id [client|server]` says a key's id); the key file's lock, which only kept
  `koh key reset` from running beside a koh; the menu's "last connected".
- Marks for bash older than 4.4 (macOS's 3.2): it runs unmarked.
- Predictions of the line editor's own keys (`Ctrl-W`, `Ctrl-U`, `Ctrl-A`, `Ctrl-E`, Home, End,
  `Alt-B`, `Alt-F`, `Alt-Backspace`): they wait one round trip.

### Changed

- The protocol is koh/17 (a colours message's palette is a fixed 16, a job's log can say a
  problem, a copy's items are leaner). Both ends need the new version.
- Commands and jobs wait for their exit instead of polling for it, and start off the async
  threads; the output filter passes plain text whole; a copy moves each chunk with one copy.
- `koh help-agents` and the commands' help are shorter.
- Updated `fux-vt` 0.12.0 → 0.12.1.

## [0.16.0] — 2026-10-21

### Fixed

- Several `koh` processes of one client at once (an agent's parallel `koh exec`, `koh wait` and
  `koh cp`, or a `koh connect` beside them) no longer knock each other's links down. They all
  dialed as the client's one endpoint id, so a relay kept only the newest and the server sent one's
  traffic down another's path; quiet commands were cut off after half a minute with `the link went
  quiet for 10s` (#68). Each process now dials from a key of its own and proves the client's key on
  the connection. The message for a link that timed out also says this machine may have stalled.

### Changed

- The protocol is koh/16: a connection opens with the client's key proof, its signature over what
  the connection's TLS session exports, before its request. Both ends need the new version: a
  koh/15 peer fails the handshake.

## [0.15.0] — 2026-10-20

### Added

- `koh exec` and `koh run` take `--sync LOCAL` (and `--exclude PATTERN`): the directory there,
  `-C`'s or else LOCAL's own path, is first brought into line with LOCAL as `koh cp -r LOCAL/.`
  does, said in a line on stderr (`koh: synced 2 files sent, …`, or `synced` in `--json`), and
  the command runs in it. An edit-here, build-there loop is one call.

### Changed

- The protocol is koh/15: a session's end says whether its program read every key written to it,
  and `koh connect` then writes `OSC 133 ; S ; activity=ended`, so a terminal driving it (fux)
  knows the last keys reached a program that ended without reading again. Both ends need 0.15:
  a koh/14 peer fails the handshake.
- Updated `fux-vt` 0.11.0 → 0.12.0.

## [0.14.0] — 2026-10-20

koh for scripts and agents, beside the shell: a rewrite (#56) and its follow-ups.

### Added

- **`koh exec SERVER -- PROG ARG...`**: a command with no terminal, its words passed as they are
  (`--sh LINE` for a shell line), stdin through, stdout and stderr apart, its exit status koh's.
  A command whose client goes is hung up.
- **Jobs**: `koh run` starts a command that outlives koh and the link; `koh jobs`, `koh logs
  [--follow]`, `koh kill`, and `koh wait SERVER JOB` (its end, `--text`, or `--file`).
- **`koh wait` on sessions** (`--session N`, its command's end or its program reading) and
  **`koh output SERVER --session N [--last]`**, a session's screen or last command's output.
- **`koh cp` is a sync**, both ways: whole-file hashes, merge into what's there, resume,
  `--delete`, `--exclude`, `--dry-run`, arrival times unless `-p`, and a one-line summary.
- **`--json`** on every command for scripts; **scoped client keys** (`--cp DIR`, `--exec DIR`);
  **several sessions per client** (`koh connect --new`, `--session N`, `koh sessions`);
  **saved servers remember their route** (`--direct`, `--relay-url`); `koh connect SERVER --
  PROG` and `-C DIR`.
- **The remote program's state reaches the terminal** (`OSC 133 ; S`), and `koh serve` marks its
  shells' commands (OSC 133), signed with a per-session nonce.

### Changed

- **The program's output reaches the user's terminal as it wrote it**: the server keeps a fux-vt
  screen for redraws and answers the program's questions, and the client filters what reaches
  the terminal; protocols koh/8 to koh/14 on the way.
- A connection opens with a request saying what it is for. Handshakes, connections and every
  queue are bounded; a burst of an agent's commands waits for room instead of being refused.
- Prediction runs only on the primary screen with the PTY's modes known.
- `koh clients rm` takes effect within 2 s and ends that client's sessions too.
- Updated `fux-vt` 0.3.4 → 0.11.0 and `fuxix` 0.1.7 → 0.6.2.

### Fixed

- Characters split across reads arrive whole; a resize goes before keys typed after it; a cut
  `koh cp` keeps what reached it; a reconnect as the session ended no longer waits for ever; a
  program hosted by a server started with signals ignored gets them at their defaults.

## [0.13.0] — 2026-10-08

koh is a remote shell again, not a transport for other programs: everything that existed only
for embedders or for fux is gone. **The wire protocol is new**: koh no longer runs mosh's State
Synchronization Protocol over QUIC datagrams, but its own stream protocol, ALPN `koh/3`. A 0.12
client and a 0.13 server (or the reverse) refuse each other at the TLS handshake with a clear
error.

### Added
- **Hyperlinks.** A program's OSC 8 links (`ls --hyperlink`, delta, compilers, claude) now reach
  your terminal as links, on by default; `koh connect --no-hyperlinks` paints them as plain text.
  Each is checked before it is painted, and a server's links are bounded on the wire (64 a row,
  fux-vt's URI and id limits, 1 MiB a frame). The koh/3 encoding gains each row's links and each
  cell's link.
- **Underline styles.** A curly, double, dotted or dashed underline (neovim's diagnostics, for
  one) now reaches your terminal as it was set, if your terminal draws them: `koh connect` asks it
  once at start-up (XTGETTCAP for `Smulx`, and DECRQSS of a curly pen), and paints a plain
  underline otherwise. The server answers DECRQSS, so neovim knows it may use them. The koh/3
  encoding gains the underline's style; a plain underline encodes as before.
- `koh serve --port <PORT>` binds that UDP port (IPv4, and IPv6 where the host has it) instead of
  an ephemeral one, in every profile, and the banner shows the port. A client dialing
  `--direct <ip:port>` redials the address it first dialed, so with a fixed port it finds a
  restarted server and reattaches, to a fresh session. A port already in use is a clear error.

### Changed
- **Clipboard writes are on by default.** A remote program's OSC 52 copy now sets your clipboard
  without `--clipboard`, which is gone; `koh connect --no-clipboard` turns it off. A hostile server
  can therefore replace what you copied, so pass `--no-clipboard` to a server you do not trust.
  Only base64 of at most 16 KiB is forwarded, and the clipboard is never read.
- The server's terminal re-wraps the screen and its history on a resize (reflow), answers the size
  query and in-band resize (mode 2048), keeps a program's colours (OSC 4, 10, 11) and draws them as
  RGB without changing your terminal's palette, and answers device attributes and XTVERSION as
  koh. A frame a program draws with synchronized output (DEC 2026) is no longer sent half drawn.
- Updated `fux-vt` 0.2.0 → 0.3.4. Bold and dim can now be on together (`SGR 1;2`), as in xterm,
  where before the later one replaced the earlier; CBT (`CSI Z`) and CHT (`CSI I`) now move between
  tab stops, as mosh's emulator does; 0.3.4 brings fux's second audit's fixes (cursor moves stop at
  the scroll margins, a resize without reflow keeps a pending wrap). The wire is unchanged.
- Updated `iroh` 1.2.0 → 1.3.0, `fuxix` 0.1.2 → 0.1.7 and `tokio` 1.53.1 → 1.53.2.
- **`koh serve` starts each session's program through `koh __launch`**, a hidden subcommand of
  its own binary that makes the program a session leader with the PTY as its controlling
  terminal, then becomes it. The program sees what it did before: argv verbatim, `TERM`, no
  `KOH_*` variables, default signal handling, and no descriptor beyond stdio. `portable-pty` and
  `nix` are no longer dependencies; fux's `fuxix` makes the system calls (Linux, Android and
  macOS, as before).
- **`RUST_LOG` takes `target=level` directives and bare levels only**, such as
  `RUST_LOG=koh::server=debug,iroh=warn` or `RUST_LOG=debug`. Span, field and regex filters
  are no longer understood; a `RUST_LOG` koh cannot read gives the default filter, as before. koh
  no longer depends on `rand`, `data-encoding` or tracing-subscriber's `env-filter` (8 fewer
  crates in a build).
- **Keys typed while `koh connect` starts are kept**, as with ssh and mosh: entering raw mode no
  longer discards pending input, so a command typed before the connection is up reaches the remote
  shell. The same holds when resuming after `Ctrl-^ Ctrl-Z`.
- **Breaking: identity keys are no longer encrypted at rest.** A key file is the key's 32 raw
  bytes, protected by its permissions (0600) like an SSH host key: anyone who can read it is that
  identity. koh never prompts for a passphrase; `koh key passwd`, `$KOH_KEY_PASSPHRASE` and
  `$KOH_KEY_NEW_PASSPHRASE` are gone. Existing key files are rejected. `argon2`, `aes-gcm` (as a direct dependency), `rpassword`, `secrecy`, `signal-hook`
  and `zeroize` are no longer dependencies.
- **Terminal emulation is `fux-vt`, and the client runs no parser.** The server's emulator is
  `fux_vt::Parser`, a bounded, panic-free emulator; `vt100` is no longer a dependency. The screen
  diff is now structured: the rows that only moved (a scroll, in or out of a scroll region, an
  inserted or deleted line) as row shifts, every other changed row whole, as run-length-encoded
  cells, plus the cursor and modes. It replaces vt100's escape-sequence patch, which the client used to replay through its
  own vt100 parser. The client validates every row and cell, a cell's text included (it may hold
  no control character, so it cannot carry an escape sequence to the user's terminal), and drops a
  malformed frame whole, so server bytes never reach a terminal parser on the client. The `catch_unwind` containment and the
  64 KiB control-string pre-filter are gone: fux-vt cannot panic, retains no DCS/APC/PM/SOS payload
  and caps OSC strings at 64 KiB.
- **Breaking: the koh/3 stream protocol replaces SSP over datagrams.** Keystrokes travel on one
  reliable QUIC stream; each screen update is a frame on its own stream, diffed against a frame the
  client acknowledged, and the server resets a frame's stream once a newer one supersedes it. QUIC
  does the loss recovery, retransmission and RTT estimation SSP did by hand, and each end keeps a
  fixed window of 16 recent screens instead of budgeting received states. An unacknowledged frame
  is resent after a round trip plus a frame interval, so heavy loss does not wait out QUIC's
  backed-off probe timeout, and the link recovers from an outage within a round trip. A program that stops
  reading its input now pushes back on the client: typing beyond 1 MiB queued is dropped with an
  "input paused" status line instead of piling up, and `Ctrl-^ .` still quits at once.
- Emulation follows fux-vt's documented sequence contract, which is vt100 0.16's plus two
  corrections: DECAWM (`CSI ? 7 l`, autowrap off) now works, and insert/delete-line outside the
  scroll region is ignored. Terminal replies: primary device attributes now answer as a VT100
  with advanced video (`CSI ? 1 ; 2 c`) instead of claiming VT220, and DECRQM reports the real
  state of every mode the emulator tracks (it used to know only bracketed paste).
- `--scrollback` is limited to 65,000 lines (was 1,000,000): fux-vt caps each buffer at 64 Mi
  cells, and the history must leave room for a 1000×1000 screen. Scrollback stays server-side.
- The minimum Rust version is 1.95 (was 1.91), from fux-vt.
- **Breaking (hidden API):** the `#[doc(hidden)]` test harnesses `koh::ssp::testkit` and
  `koh::sim` are now behind the new `test-support` feature. They panic by design and no longer
  ship in normal builds.
- The client's `Ctrl-^` escape keys are always on (only embedders could turn them off), and
  `run_client` takes the bell hook directly.
- Production code is now panic-free under `forbid`, not only `deny`. The SSP transport keeps its
  sent and received state lists in a structurally non-empty type, and the `koh` binary builds its
  Tokio runtime explicitly.
- `koh serve` takes far less CPU to read a burst of small client messages, such as a flood of
  resizes: it no longer moves the rest of a read after each message it decodes.
- Both ends need much less memory and CPU for the recent screens they keep: screens share the rows
  they have in common instead of each holding a full copy (about 32 MB at 1000×1000), so a new
  screen costs only the rows that changed, including rows that scrolled.
- Screen updates take less CPU at both ends: a frame's cell text is stored inline, so building and
  decoding a frame no longer allocates once per run of cells.
- `koh connect` writes far less to your terminal: a frame paints only the cells that changed, not
  the whole screen, so a keystroke's echo is a few bytes and the link-down banner no longer repaints
  every cell every 50 ms. What the terminal shows is unchanged; the whole screen is still repainted
  on the first frame, after a resize or `Ctrl-^ Ctrl-Z`, and when the status line appears or goes.
- Output that scrolls sends far less: rows that only moved are moved by the client, not sent again,
  so a line scrolling in costs that line, not the screen: `seq` at one line per frame sends under a
  third of the bytes it did at 80×24 and a sixth at 200×50, full-width lines at 200×50 a
  fourteenth. The server's diff and the client's apply take a fraction of the CPU they did, and its
  snapshots no longer compare the rows the program left alone (fux-vt versions each row): full-width
  lines scrolling a 1000×1000 screen cost the server 0.4 ms a frame instead of 69 ms.
  `koh connect` scrolls your terminal too, in a scroll region, instead of repainting the rows that
  moved, where that writes less: a third of the terminal output for `seq` at 80×24 and a scroll
  region at 200×50, a thirtieth for full-width lines at 200×50, with the client's paint taking about
  a thirtieth of the CPU there. What the terminal shows is unchanged.
- Typed CJK and emoji are predicted as the server then shows them: a predicted wide glyph covers the
  cell to its right instead of being cut by it, a typed character before a wide glyph moves it
  whole, and a prediction over half of a wide glyph blanks the other half, as the terminal does.
  Frames with predicted wide glyphs are no longer repainted whole, nor is the frame after them.
- Updated `iroh` 1.0.0 → 1.2.0 (with its QUIC backend `noq` 1.0.0 → 1.3.0), which clears Cargo's
  warning that iroh 1.0.0 contains code a future Rust will reject. Also `serde` 1.0.228 → 1.0.229
  and `miniz_oxide` 0.8 → 0.9; every other dependency's minimum version is now the release koh is
  tested against (for example `tokio` 1.53.1, `fux-vt` 0.1.3).
- Updated `fux-vt` 0.1.5 → 0.2.0. Each grapheme cluster (an emoji with its joiners or modifiers, a
  flag, a letter with its marks) is kept whole in one cell and shown as one glyph, where it was
  split across cells before, and a variation selector that makes a character wide now does. Cells
  also carry the underline colour (SGR 58), hidden, strikeout and slow or rapid blink, which
  `koh connect` draws. The koh/3 cell encoding changes with it: a cell's text may be up to 128
  bytes, its style is two bytes, and it carries an underline colour.
- Updated `fux-vt` 0.1.3 → 0.1.5, which changes a row's version only when an edit changes the row.
  A program that redraws lines it left as they were (each line's text, then erase to its end) no
  longer makes `koh serve` compare the whole screen: such a redraw costs the server 7 µs a frame
  instead of 30 µs at 200×50, and 0.1 ms instead of 2.4 ms at 1000×1000.
- Frames that change few rows cost far less at both ends on large screens: a screen's list of rows
  is shared until a row is replaced, a snapshot matches rows by their place before searching, and
  the memory the recent frames hold is counted from the rows that differ. At 1000×1000 a frame in
  which nothing changed takes the server 8 µs to snapshot instead of 82 µs, the client 6 µs to take
  instead of 222 µs and 10 µs to paint instead of 84 µs; a keystroke's frame takes 21, 51 and 32 µs
  instead of 80, 204 and 99 µs.

### Security
- Updated `rustls` 0.23.40 → 0.23.45 (and `rustls-webpki` 0.103.13 → 0.103.15 with it) for
  RUSTSEC-2026-0285: rustls accepted TLS 1.3 handshake messages sent at the wrong encryption
  level. koh reaches rustls through iroh's DNS resolver (hickory).
- Replaced three yanked transitive crates with their patch releases: `chacha20` 0.10.0 → 0.10.2,
  `der` 0.8.0 → 0.8.2 and `spin` 0.10.0 → 0.10.1.

### Fixed
- A skin-tone modifier or combining mark a program placed in a cell of its own (vim and micro
  place 👍 and 🏽 with a cursor move between) is painted there, not joined to the glyph before it:
  the client moves the cursor before a glyph that would continue the cluster printed just before.
- **A server could make `koh connect` hold about half a gigabyte**, enough to get it killed on a
  phone. The client keeps the screens of its last 16 frames as bases for the next ones, each a full
  copy: a server on a 1000×1000 terminal (about 32 MB a screen), or a hostile one, sending full
  repaints made it hold 16 of them. Screens now share their unchanged rows, and the older frames
  hold at most one screen of that size beyond the current one; a frame whose base was dropped asks
  for a resync, as before. The wire protocol is unchanged.
- **One client could make `koh serve` hold over half a gigabyte**, enough for Android to kill it
  and every session in it. A client that never acknowledged a frame was resent the screen every
  round trip, and the server kept a full copy of it for each of the 16 frames it remembers: at the
  largest size a client may ask for (1000×1000, about 32 MB a screen) that was about 680 MB, from
  one resize. Frames now share the screen they show, and the unacknowledged ones hold at most one
  screen of that size beyond the newest; the wire protocol is unchanged.
- A session at a large size whose program wrote a lot at once could make `koh serve` briefly take
  gigabytes of memory: the server took a whole new snapshot of the screen for every 8 KiB the
  program wrote. It now takes one per burst of output (up to 64 reads).
- `koh serve` could take over ten seconds to exit after SIGTERM or Ctrl-C, when a client had just
  vanished without closing its connection while iroh was still trying paths to the client's other
  addresses (common on a phone, which has several). Closing the endpoint now waits at most two
  seconds for peers to see it, as `koh connect` already did.
- **A session whose program stopped reading its input could keep `koh serve` from ever exiting**
  on Linux and Android. Input is written to the terminal from a dedicated thread; once the
  terminal's input queue was full that write blocked, and the kernel never woke it — not even once
  the program was dead — so tearing the session down waited on it for good. A large paste into a
  program that reads nothing (`sleep`, a wedged shell) was enough. The thread now waits in `poll`
  and gives up what the program never read as soon as the session is torn down.
- **koh could not create a key on Android** (since 0.12.1): `koh serve`, `connect` and `id` failed
  with "Permission denied" whenever the key file did not exist yet. A new key was published with a
  hard link, which Android's SELinux policy denies to the shell and to apps. It is now renamed into
  place with the key's directory locked, which keeps two first runs racing to one identity.
- On macOS, starting a session could fail with "Unknown error: -6", stall for up to about half a
  second, or, rarely, hang for good, while PTYs were being allocated concurrently anywhere on the
  machine. These are two races in the macOS kernel's PTY driver; fuxix 0.1.2 works around both
  ([fux#64](https://github.com/gold-silver-copper/fux/pull/64), which also has a report for Apple),
  and koh no longer serializes PTY allocation itself.
- A short-lived hosted program could lose **all** of its output on macOS (about 3 in 1000 spawns
  under load): the PTY reader started only after the child was spawned, and when a child wrote and
  exited before anything read the master, the queued output was discarded. The reader now runs
  before the child is spawned.
- Concurrent PTY spawns in one process intermittently failed in `openpty` on macOS, whose libc
  `openpty` is not thread-safe. PTY allocation is now serialized.
- `koh connect` truncated the remote exit status to 8 bits, so a server reporting 256 (or any
  multiple of 256) made the client exit 0, reporting a failed session as a success. A status that
  does not fit in 8 bits now exits 255.

### Removed
- **The local-service gateway**: `koh gateway serve|connect`, the `koh::gateway` module and the
  `gateway` feature. It forwarded fux's attach socket, and fux no longer uses koh.
- **The embedding API**: `koh::embed` (`Connection`, `Server`, `NetworkProfile`),
  `Identity::transfer`/`receive`, `identity::transfer_pair`/`receive_pair` and `IdentityStore`.
  `koh connect`'s own dial-and-run path is now private to the client.
- **The generic session host and client state (0.11)**: `SessionHost`, `HostProvider`, `PtyHosts`,
  `SharedHost`, `Hosts`, `serve_with`, `ClientId`, `AttachKind::Joined`, `ClientState`,
  `run_client_with`, `IrohConnector::with_alpn`, `TERMINAL_ALPN`, the `*_alpns` endpoint binders
  and the `TerminaTerminal` alias. The server hosts a PTY per peer; the client renders a
  `TerminalScreen`; `ClientTerminal` is no longer generic.
- **Host-side hooks only fux read**: `Pty::process_id` (now private),
  `Pty::terminate_process_group`/`shutdown_process_group`, `ServerTerminal::progress` and the
  OSC 9;4 `Progress` parser, the unhandled-OSC ring (`take_unhandled_oscs`, `UNHANDLED_OSC_*`)
  and `ServerTerminal::with_scrollback_screen`.
- **The `shell` and `cli` features.** The library and the binary are one crate again, and the
  binary always builds: its command line uses clap's builder API, so no feature is needed to keep
  clap's derive out of the library. The `*Args` types are gone; build the `*Config` structs
  (`ServeConfig`, `ConnectConfig`, `IdConfig`, `KeyConfig`) instead. `cargo install koh` and every
  flag, help text and error message are unchanged.
- **The SSP transport and its test harnesses**: `koh::ssp` (`SyncState`, `Transport`, `testkit`),
  `koh::wire` (`Instruction`, the fragmenter and reassembler, `PROTOCOL_VERSION`), `koh::input`,
  `koh::sim`, the `chaos` example, the `test-support` feature and `MonoClock`. koh/3 replaces them.
- **The terminal backend features**: `backend-termina`, `backend-crossterm` and `backend-qwertty`,
  with `TerminaBackend`, `CrosstermBackend` and `QwerttyBackend`. The client drives the tty itself
  through `fuxix::terminal` (`client::backend::Tty`); its output is byte-for-byte unchanged.
  `termina`, `crossterm`, `qwertty` and `rustix` are no longer dependencies.

## [0.12.1] — 2026-09-04

### Fixed
- Concurrent first-time identity creation now atomically elects one persistent key, and every
  contender loads that key using the documented new-key passphrase in headless environments.

## [0.12.0] — 2026-09-03

### Added
- Public cancellation-aware terminal input and resize producers for embedded clients.
- Documented `Pty::process_id` inspection and reaped-safe process-group teardown for lifecycle
  coordination by generic hosts.

### Fixed
- Embedded client teardown now cancels producers blocked by full input or resize channels.
- Terminal parsing bounds OSC, DCS, SOS, PM, and APC control strings at 64 KiB, discarding an
  oversized string through its terminator before resuming normal input.

## [0.11.0] — 2026-09-03

### Changed
- **The server hosts any `SyncState` producer, not only a PTY** (KH-01). `session::Session`,
  `SessionHandle`, `SessionStore`, `attach_with`, `detach`, `reap`, `run_reaper`, `ServerSession`,
  `run_attached` (now also taking a `ClientId`) and `run_session_with` are generic over a
  `SessionHost`; `PtyHost` is the previous PTY + emulator code behind that trait. The echo-ack
  debounce moved out of `ServerTerminal` into the per-connection loop (KS-02): a host only
  implements `stamp_echo_ack`, and `ServerTerminal::snapshot` leaves `echo_ack` at 0 for the loop
  to stamp (`TerminalScreen::set_echo_ack`). `SessionHandle::changed` is a `ChangeSignal` (a `watch`
  version counter) rather than a `Notify`, so one pulse wakes every attached viewer (KS-03);
  `SessionHost::attach_notify` receives it. The K-16 unwind guard releases a connection's attach through
  its `HostProvider`, so a shared host is never pinned by a panicking connection task (KS-04). `serve` is
  unchanged in behaviour and is `serve_with(config, Hosts::new().with(TERMINAL_ALPN, PtyHosts))`
  underneath. `serve` installs its tracing subscriber with `try_init`, so an embedding binary that
  already owns one no longer panics.
- **The client renders any `ClientState`** (KC-01). `ClientSession<S>`, `run_client`,
  `ClientTerminal<S>::render(state, overlay, status)` (the window state now comes from
  `ClientState::window`), and the input-mode mirroring go through `client::InputModes` (byte-identical
  to vt100's sequences). `connect` is unchanged and is `connect_with(config, TERMINAL_ALPN, …)`.
- **`predict` reads screens through `predict::ScreenView`** instead of `&vt100::Screen` directly
  (implemented for `vt100::Screen`; still no `crate::` imports).
- `ssp::NEVER`, `ssp::testkit` and `Transport::current` are public (the latter two `#[doc(hidden)]`).

### Added
- **`SessionHost`, `HostProvider`, `PtyHosts`, `SharedHost`, `serve_with`, `cli::Hosts`,
  `ClientId`** — the server seam, including shared sessions (KS-01): every authorized peer attaches
  to one host with its own connection loop and `ClientId`; the reaper collects it only once every
  viewer has left.
- **`ClientState`, `ClientTerminal<S>`, `connect_with`, `run_client_with`, `InputModes`** — the
  client seam.
- **The synced state type is selected by ALPN** (KH-02): `transport_iroh::TERMINAL_ALPN`
  (`koh/iroh/1`, the existing ALPN) for `TerminalScreen`; `bind_endpoint*_alpns` bind several;
  `IrohConnector::with_alpn` dials one. A client dialing an ALPN the server does not bind fails the
  TLS handshake before any SSP bytes flow, with an error naming the ALPN.
- **`ServerTerminal::progress()` and `take_unhandled_oscs()`** (KO-01): OSC 9;4 progress reports
  and a bounded ring (16 × 256 bytes) of unhandled OSC payloads, host-side only.
- **`--on-bell <CMD>` / `ConnectConfig::bell_command` / `client::BellHook`** (KB-01): run a shell
  command when the remote bell rings; detached, `KOH_*`-scrubbed except `KOH_BELL_COUNT` and
  `KOH_TITLE`, at most one spawn per second. Bells from before the attach do not fire it; bells
  during a reconnect do (KB-02).
- Test infrastructure: `ssp::testkit::GridState`, `sim::run_generic_session`, three new
  integration targets (`e2e_generic_host`, `shared_session`, `bell_hook`), a `server_process`
  fuzz target, and a KS-01 proptest over shared-session refcounting.

### Unchanged
- Wire protocol, `PROTOCOL_VERSION` (3), the terminal ALPN, `TerminalScreen`/`ScreenDiff` on the
  wire, the `koh-key-v1` key format, and every CLI flag and default. `cargo install koh` builds
  the same binary behaviour, plus `--on-bell`.

## [0.10.0] — 2026-09-03

### Changed
- **License: MIT** (was GPL-3.0-or-later). Releases before 0.10.0 remain available under their
  original license. Motivation: koh is now consumed as a library by an MIT-licensed downstream
  (`fux`), and a GPL library would force that crate's license.
- **`cli` Cargo feature (on by default) now owns clap.** The `koh` binary, the `*Args` clap adapter
  structs, the `chaos` example and the pty-binary e2e test are gated on it. `cargo install koh` is
  unchanged; library users build with `default-features = false` plus one `backend-*` feature and
  get a clap-free tree.
- **Plain config types are the stable library surface.** `serve`, `connect`, `run_id` and
  `keycmd::run` take `impl Into<…Config>`: `ServeConfig`, `ConnectConfig`, `IdConfig`, `KeyConfig`
  (all public fields; `From<…Args>` under `cli`). Their `Default`/`new` match the CLI defaults,
  and `serve` re-checks the ranges clap used to enforce so a library caller gets the same errors.
- `session::spawn_session`, `session::attach`, `server::run_session` and `pty::Pty::spawn` take
  the hosted program as an argv slice (`&[String]`) instead of `Option<&str>`; empty still means
  the login shell.

### Added
- **`ServeConfig::command`: host any program, with arguments.** `command[0]` is the program and the
  rest its argv, passed verbatim — no whitespace splitting, so a path with a space still works. On
  the CLI, `--shell` may now be repeated to build the argv (`--shell zellij --shell attach --shell
  -c --shell main`); a single `--shell` behaves exactly as before.

### Unchanged
- Wire protocol, `PROTOCOL_VERSION`/ALPN, the `koh-key-v1` key format, and every CLI flag and
  default.

### Added (carried from the unreleased 0.9.x line)
- **Pluggable terminal backends for the client renderer** (`client::backend::KohBackend`), so an
  alternate terminal crate can drive `koh connect` without touching the protocol, prediction, or
  session code. The render path now speaks only to the backend trait — its default methods emit the
  same standard ANSI/DEC koh always did (byte-for-byte with the previous `termina` output), so a
  backend only has to wire up raw-mode + size. The backend is chosen at build time by cargo feature:
  `backend-termina` (default — `cargo install koh` is unchanged), `backend-crossterm`, or
  `backend-qwertty` (e.g. `--no-default-features --features backend-crossterm`). The out-of-band mode ledger
  (forwarded-mode reset on drop/suspend) and the OSC-52 clipboard opt-in stay backend-independent, so
  every backend restores the terminal identically. Implements
  [#11](https://github.com/gold-silver-copper/koh/issues/11).

## [0.9.1] — 2026-06-29

### Changed
- Shortened the README into a concise install/usage + highlights landing page.

## [0.9.0] — 2026-06-25

### Changed
- **Local-echo prediction is always on.** Keystrokes now always render speculatively; the engine's
  epoch gate still suppresses the echo at non-echoing (password) prompts, and high-RTT links still
  underline-flag unconfirmed predictions. Previously the shipped default (`adaptive`) hid predictions
  entirely on low-latency links.
- **The "link down — resuming…" banner no longer flashes on a single lost keepalive.** Its grace
  was 3 s — exactly the keepalive interval — so one dropped or jittered keepalive on a lossy link
  briefly tripped it. The grace is now three keepalive intervals (~9 s), so transient packet loss is
  absorbed and the banner only appears on a genuine stall (`Ctrl-^ .` still quits immediately).

### Removed
- **`koh connect --predict <always|never|adaptive>`** — there is no prediction toggle; prediction is
  unconditionally on (see above).

## [0.8.0] — 2026-06-25

A large security/minimalism + release-maturity pass. **Breaking** (flags, env vars, and the default
key location changed).

### Removed
- **`--allow-any`** — there is no "accept any peer" mode; at least one `--allow <id>` is required, so a
  stray `koh serve` can never publish an open shell.
- **`--read-only`** — the observer mode is gone; the node-id allowlist is the sole access control.
- **`--allow-file` / per-peer authorization** and three low-value config knobs; the clipboard handling
  was consolidated.
- **`$KOH_STATE_DIR`** and the `directories` dependency.

### Changed
- **All koh-owned files now live under `~/.config/koh` only** (`$XDG_CONFIG_HOME/koh` is honored).
  Removed the platform-specific dir (macOS *Application Support*) and every `/tmp` / `/data/local/tmp`
  / CWD fallback; koh now errors rather than scattering a key when `~/.config` can't be located
  (`--key-file` remains the explicit override).
- **Identity-key hardening:** passphrase floor raised from 8 to **12 characters**, and Argon2id
  `t_cost` 3 → 4 (both apply to newly-written keys only; existing keys still decrypt).
- **Stricter builds:** `overflow-checks = true` in release, `dead_code = "deny"`.

### Added
- Property tests for the attacker-reachable parsers (`Transport::recv`, `FragmentAssembly::add`,
  `decrypt_key`); the terminal parser rebuild now runs through the vt100 panic-containment path.
- Release/maturity tooling: a `COPYING` (GPL-3.0) license file, this changelog, and CI that verifies
  the MSRV, builds on macOS, and treats clippy warnings as errors.

### Fixed
- Idle empty-ack flood (an idle side re-sent an empty ack every ~100 ms instead of settling onto the
  3 s keepalive); the prediction engine now resets its byte decoder on resize; redundant server-side
  re-snapshots on the input path.

## [0.7.0] — 2026-06-25
- **Removed the SPAKE2/PAKE passphrase second factor.** Identity keys are now **always encrypted at
  rest** (`koh-key-v1`: Argon2id + AES-256-GCM), and authorization is the node-id allowlist alone. Also
  ships the prior 0.6.0 work: vt100 panic containment on both sides and per-node-id authorization.

## [0.5.0] — 2026-06-24
- Architectural review follow-ups: a pure, I/O-free `ServerSession` core; required per-state DoS bounds
  (`RECV_DECODE_LIMIT` / `RECEIVE_BUDGET_UNITS`); RAII attach guards; a CI layering guard.

## [0.4.4] — 2026-06-24
- Engineering-quality pass: fuzz targets + property tests on the untrusted decoders, an idle-snapshot
  gate, CI + `cargo-deny`, and docs. Supersedes the unpublished 0.4.0–0.4.3 interim security fixes.

## [0.3.2] — 2026-06-23
- Security-audit hardening of the post-auth data plane (inflation / reassembly / accumulation caps) and
  a screen-off reconnect fix.

## [0.3.1] — 2026-06-23
- Hardening against hostile or compromised peers (transport-level fixes).

## [0.3.0] — 2026-06-23
- Detachable/reattachable sessions, terminal-reply synthesis (DSR/DA/DECRQM), remote exit-status
  propagation, and the opt-in Android-emulator test suite.

## [0.2.0] — 2026-06-23
- Early iteration of the transport + terminal core.

## [0.1.0] — 2026-06-23
- Initial release: the SSP protocol core, the terminal model, the PTY host, the local-echo predictor,
  and the iroh QUIC transport.

[Unreleased]: https://github.com/gold-silver-copper/koh/compare/v0.19.3...HEAD
[0.19.3]: https://github.com/gold-silver-copper/koh/compare/v0.19.2...v0.19.3
[0.19.2]: https://github.com/gold-silver-copper/koh/compare/v0.19.1...v0.19.2
[0.19.1]: https://github.com/gold-silver-copper/koh/compare/v0.19.0...v0.19.1
[0.19.0]: https://github.com/gold-silver-copper/koh/compare/v0.18.1...v0.19.0
[0.18.1]: https://github.com/gold-silver-copper/koh/compare/v0.18.0...v0.18.1
[0.18.0]: https://github.com/gold-silver-copper/koh/compare/v0.17.2...v0.18.0
[0.17.2]: https://github.com/gold-silver-copper/koh/compare/v0.17.1...v0.17.2
[0.17.1]: https://github.com/gold-silver-copper/koh/compare/v0.17.0...v0.17.1
[0.17.0]: https://github.com/gold-silver-copper/koh/compare/v0.16.0...v0.17.0
[0.16.0]: https://github.com/gold-silver-copper/koh/compare/v0.15.0...v0.16.0
[0.15.0]: https://github.com/gold-silver-copper/koh/compare/v0.14.0...v0.15.0
[0.14.0]: https://github.com/gold-silver-copper/koh/compare/v0.13.0...v0.14.0
[0.13.0]: https://github.com/gold-silver-copper/koh/compare/v0.12.1...v0.13.0
[0.9.1]: https://github.com/gold-silver-copper/koh/compare/v0.9.0...v0.9.1
[0.9.0]: https://github.com/gold-silver-copper/koh/releases/tag/v0.9.0
[0.8.0]: https://github.com/gold-silver-copper/koh/releases/tag/v0.8.0
[0.7.0]: https://github.com/gold-silver-copper/koh/releases/tag/v0.7.0
[0.5.0]: https://github.com/gold-silver-copper/koh/releases/tag/v0.5.0
[0.4.4]: https://github.com/gold-silver-copper/koh/releases/tag/v0.4.4
[0.3.2]: https://github.com/gold-silver-copper/koh/releases/tag/v0.3.2
[0.3.1]: https://github.com/gold-silver-copper/koh/releases/tag/v0.3.1
[0.3.0]: https://github.com/gold-silver-copper/koh/releases/tag/v0.3.0
[0.2.0]: https://github.com/gold-silver-copper/koh/releases/tag/v0.2.0
[0.1.0]: https://github.com/gold-silver-copper/koh/releases/tag/v0.1.0
