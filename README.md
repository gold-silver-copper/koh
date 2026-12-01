# koh

Ultra-minimal peer-to-peer remote shell over [iroh](https://iroh.computer) QUIC: ssh's exec
and terminal with no ports to open and no DNS, and mosh-like named sessions that outlive the
link, the client and restarts of `koh serve`. The server needs koh alone: no fux, tmux or
screen.

Rewritten from scratch on `fux` 0.45, `fux-vt` 0.20 and `fuxix` 0.13 (about 3,150 non-test Rust lines in `src/*.rs`, down from ~22,000):

- **Layer 1 — Transport & Auth:** iroh QUIC (`koh/23`) with TLS-bound Ed25519 client proofs,
  using `client.key`, `server.key`, `servers` and `clients` in its config dir (`$KOH_CONFIG_DIR`,
  else `$XDG_CONFIG_HOME/koh`, else `~/.config/koh`; the two lists are yours to edit; koh only
  reads them). An allowed key is the server's
  user; any `clients` line that is not `NAME ID` grants no access and is ignored (a non-UTF-8
  `clients` file is rejected whole).
- **Layer 2 — Raw Streams (no PTY):**
  - `koh exec`: raw separate stdout/stderr, binary-clean, stdin EOF, and process-group hangup
    (SIGHUP to the group, a 2 s wait, then SIGKILL to the group before reaping the leader, so
    every hangup takes 2 s and HUP-ignoring group members are killed too) whenever the client
    disconnects, loses its stdout/stderr pipe (EPIPE, exit 141), or receives INT/TERM/HUP/USR1
    (exit 128+N), or when `koh serve` stops cleanly—whether or not stdin has already ended. When
    the server cannot receive the close (a client killed with `-9`, a machine that vanishes, or a
    network path that is down), the remote command is noticed only when the link's idle timeout
    runs out (about 15–20 s). A child that leaves the command's process group is not signalled on
    hangup.
  - A job that outlives its client is a command that leaves the group:
    `koh exec box --sh 'nohup make >build.log 2>&1 &'`. For rsync and git, use ssh.
- **Layer 3 — A terminal: `koh connect`:**
  - `koh connect SERVER [-C DIR] [-- PROG…]` runs `PROG` (with none, the server's shell, as a
    login shell: `--shell`, else `$SHELL`, else `/bin/sh`) on a pty of the server's, of your
    terminal's size and with your `TERM`, and relays it, as ssh does: what it draws is written
    to your terminal as it comes, and what you type is typed into it. It ends with its program,
    with its status (128 + N if signal N ended it).
  - **Your terminal is the program's, as with ssh.** Its bytes reach your terminal unfiltered,
    so it can change what is your terminal's as if run in it directly: the window's title, the
    colours (palette, foreground, background, the cursor's), the keyboard's flags beneath its
    own (by popping more than it pushed), a full reset (RIS, which also takes your
    scrollback). koh puts back only what a program commonly turns on (see *Without a link*),
    not the title or the colours. Isolating your terminal from a session, by drawing it from
    the emulator's state instead of passing its bytes on, is planned.
  - Leave it with `Ctrl-] .` (`Ctrl-] Ctrl-]` types one Ctrl-]; any other key after it is
    typed after it). That is koh's one key, as `~.` is ssh's: `koh connect` reads it where you
    type it, in whatever form your terminal sends it, so it leaves with a link or without one,
    and also while the program reads nothing. What you typed before it is typed before koh
    leaves, where there is a link: it has a second for that. Every other key is the program's.
  - **Without a link** koh says so and dials again: `koh: no link; reconnecting`, on your
    terminal's own screen, which is put back the moment the link is lost (nothing of the
    program's stays on: not the mouse, not the alternate screen, not kitty keyboard flags it
    pushed). A link that is silent is known to be lost after eight seconds. What you typed
    while there was no link (64 KiB at most) is typed into the session when the link is back;
    what was on its way when the link died may be lost.
  - **With no session** the run has no name and is kept nowhere: leaving, a closed terminal,
    SIGTERM or a lost link hangs the program's process group up, as `koh exec` does, and
    after a reconnect **the command is run again**. What you typed while there was no link is
    dropped then, not typed into the new run.
  - **A session:** `koh connect SERVER --session NAME [-C DIR] [-- PROG…]` attaches to the
    session `NAME`, and starts it with `PROG` in `DIR` if none of that name lives (they are
    looked at only then). A session is a process of its
    own on the server, `koh hold NAME`, that owns the pty, the program and a terminal emulator
    (`fux-vt`) of its screen; `koh serve` reaches it through a socket in a private folder
    (`$XDG_RUNTIME_DIR/koh/sessions/NAME`). Leaving or losing the link leaves the program
    running. On every attach koh redraws the screen as the emulator has it (`fux-vt`'s
    `Term::replay`: its rows with their colours, the alternate screen, each screen's saved
    cursor and keyboard flags, the tab stops, the scroll region, the cursor and its pen, the
    modes the program set, and the colours and title it set), then passes the program's bytes
    through; a client that falls more than 1 MiB behind is redrawn so in place of what it
    missed. A redraw resets nothing of your terminal's whole (no RIS, no colours or title put
    back): what you had scrolled off stays in your scrollback. After a
    lost link koh attaches again by itself. Any number of terminals may show one session. The
    session ends when its program does, and its socket with it.
  - `koh sessions SERVER` lists the sessions that live (`NAME<TAB>attached|detached`), and
    `koh output SERVER --session NAME` prints the text of a session's screen.

## Quick start

```sh
# On each side, koh's config dir: $KOH_CONFIG_DIR, else $XDG_CONFIG_HOME/koh, else ~/.config/koh
cfg="${KOH_CONFIG_DIR:-${XDG_CONFIG_HOME:-$HOME/.config}/koh}"

# Server: print its id (`koh id` also makes the config dir, mode 700, on a fresh install)
koh id server

# Client: print the client id the server should allow
koh id

# Server: allow the client (a line `NAME ID` in `clients`) and start serving.
# Every valid line allows its ID: to stop allowing a key, delete its line.
echo "laptop <client-id>" >> "$cfg/clients"
koh serve

# Client: name the server (a line `NAME ID [direct=IP:PORT | relay=URL]` in `servers`) and use it
# The first line of a name wins: to change one, edit its line, do not append a second.
echo "box <server-id>" >> "$cfg/servers"
koh exec box -- uname -a
tar -C src -cf - . | koh exec box --sh 'mkdir -p dst && tar -C dst -xf -'
koh connect box                        # a shell, as ssh gives one
koh connect box --session work         # a shell that lives on: run it again to come back
koh sessions box
koh output box --session work
```

## `koh serve` under systemd

koh has no unit of its own and no word of systemd in its code: a unit is yours to write.

```ini
# ~/.config/systemd/user/koh.service
[Unit]
Description=koh serve
Wants=network-online.target
After=network-online.target

[Service]
ExecStart=%h/.cargo/bin/koh serve
Restart=always
RestartSec=5
# Stopping or restarting the service ends `koh serve` alone: its sessions live on.
KillMode=process

[Install]
WantedBy=default.target
```

```sh
systemctl --user daemon-reload
systemctl --user enable --now koh
loginctl enable-linger        # else logging out of the server ends the service and its sessions
```

Run `koh --help` for the complete command reference and exit-code contract; `koh help-agents`
is the same and, after it, recipes for scripts and agents.
