# koh

Ultra-minimal peer-to-peer remote shell and remote terminals over [iroh](https://iroh.computer)
QUIC. Persistent sessions and jobs are [`fux`](https://github.com/gold-silver-copper/fux)'s, on
the server: koh runs it like any other program.

Rewritten from scratch on `fux` 0.45 and `fuxix` 0.13 (about 2,750 non-test Rust lines in `src/*.rs`, 2,950 including unit tests, down from ~22,000):

- **Layer 1 — Transport & Auth:** iroh QUIC (`koh/22`) with TLS-bound Ed25519 client proofs,
  using `~/.config/koh/{client.key,server.key,servers,clients}`. An allowed key is the server's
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
  - `koh rsh HOST WORD…`: ssh's argument shape over `exec` (`WORD…` joined with spaces and run via
    `/bin/sh -c --` on the server; same streams and remote exit status), so `rsync -e 'koh rsh'`
    and `GIT_SSH_COMMAND='koh rsh'` work with no wrapper. Accepts only `--key-file`, `--direct`,
    `--relay-url`, and `--` before `HOST`; ssh options such as `-l`, `-p`, and `-o` exit 2. An
    address with a user (`git@box:repo.git`) is not understood; use the server's saved name as the
    host (`box:repo.git`). If your git configuration sets `ssh.variant = ssh`, pass
    `git -c ssh.variant=simple` so git does not add `-o`. A remote path containing non-UTF-8 bytes
    needs rsync's `-s` (push and pull; koh requires UTF-8 command-line arguments). When the server
    cannot receive the close (as above), an interrupted `rsync --partial` can outlive the client
    until the idle timeout and rename its piece over a later run.
- **Layer 3 — A terminal: `koh connect`:**
  - `koh connect SERVER [-C DIR] [-- PROG…]` runs `PROG` (with none, the server's shell, as a
    login shell: `--shell`, else `$SHELL`, else `/bin/sh`) on a pty of the server's, of your
    terminal's size and with your `TERM`, and relays it, as ssh does: what it draws is written
    to your terminal as it comes, and what you type is typed into it. It has no name and is
    kept nowhere: each `koh connect` is a run of its own, and it ends with its program, with
    its status (128 + N if signal N ended it).
  - Leave it with `Ctrl-] .` (`Ctrl-] Ctrl-]` types one Ctrl-]; any other key after it is
    typed after it). That is koh's one key, as `~.` is ssh's: `koh connect` reads it where you
    type it, in whatever form your terminal sends it, so it leaves with a link or without one,
    and also while the program reads nothing. What you typed before it is typed before koh
    leaves, where there is a link: it has a second for that. Leaving, a closed terminal, or
    SIGTERM ends koh with 0 and hangs the program's process group up, as `koh exec` does.
    Every other key is the program's.
  - **Without a link** koh says so and dials again: `koh: no link; reconnecting`, on your
    terminal's own screen, which is put back the moment the link is lost (nothing of the
    program's stays on: not the mouse, not the alternate screen, not kitty keyboard flags it
    pushed). A link that is silent is known to be lost after eight seconds. When the link is
    back, **the command is run again**: the old run was hung up with the link. What you typed
    while there was no link (64 KiB at most) is typed into the new run; what was on its way
    when the link died may be lost.
  - So for a session that outlives the link, run something that keeps one on the server:
    `koh connect box -- fux view` shows fux's panes there, and after a reconnect the new
    `fux view` draws them again as they are.

### Persistent jobs and sessions: `fux` on the server

koh has no jobs and no sessions of its own. Install `fux` on the server and drive it through
`koh exec`; a pane is a folder of plain files that a script there reads (fux's README, "A
pane's files"):

```sh
P=$(koh exec box -- fux start --out jobs/build -- make -j4)   # a job: prints its pane's folder
koh exec box -- fux wait "$P"                                 # until it ends: how it ended
koh exec box -- cat "$P/out"                                  # what it wrote, byte for byte
koh connect box -- fux view                                   # every pane, as tabs
```

## Quick start

```sh
# Client: print the client id the server should allow
koh id

# Server: allow client and start serving
koh clients add laptop <client-id>
koh serve

# Client: save server and use it
koh servers add box <server-id>
koh exec box -- uname -a
rsync -a --delete --exclude target -e 'koh rsh' src/ box:dst/
rsync -a -e 'koh rsh' box:dst/ dst/
koh rsh box git init -q --bare repo.git
GIT_SSH_COMMAND='koh rsh' git push box:repo.git HEAD:refs/heads/main
GIT_SSH_COMMAND='koh rsh' git clone -b main box:repo.git
tar -C src -cf - . | koh rsh box 'mkdir -p dst && tar -C dst -xf -'
koh connect box
koh connect box -- fux view            # fux's panes on the server, redrawn after a reconnect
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
# Stopping or restarting the service ends `koh serve` alone: fux panes it started live on.
KillMode=process

[Install]
WantedBy=default.target
```

```sh
systemctl --user daemon-reload
systemctl --user enable --now koh
loginctl enable-linger        # else logging out of the server ends the service and its panes
```

Run `koh --help` for the complete command reference and exit-code contract; `koh help-agents`
is the same and, after it, recipes: jobs and sessions as fux's, through `koh exec`.
