# Security Policy

koh is a young, single-maintainer project. It was rewritten from scratch in 0.18.0, and that
code has had internal reviews only: **no external or professional audit**. Please calibrate trust
accordingly (see the [threat model](docs/THREAT_MODEL.md)). `forbid(unsafe_code)` and the denied
panic lints shrink what needs auditing; they do not replace independent eyes.

## Reporting a vulnerability

Please report suspected security issues **privately**, not in a public issue or PR:

- **Preferred:** GitHub private vulnerability reporting — open a draft advisory at
  <https://github.com/gold-silver-copper/koh/security/advisories/new>.
- **Backup:** email the maintainer at `stephen.korzen@gmail.com` with `[koh security]` in the subject.

Helpful to include: a description and impact, the affected version (`koh --version`), and a
reproduction if you have one. We aim to **acknowledge within 7 days** and to coordinate a fix and
disclosure within **90 days** of a confirmed report (sooner for an actively-exploited issue). We'll
credit reporters who want it.

## Scope

**In scope** (code koh authors):

- The identity key on disk and its directory (`src/keys.rs`, `load_or_create_key`): the key file
  is the raw 32-byte secret, protected by its permissions (0600) like an SSH host key; and the
  lock that keeps two servers off one key (`hold_for_serving`).
- The proof of a client's key on each request (`src/net.rs`, `open_authed_stream` and
  `verify_client`), the allowlist (`src/server.rs`, `authorize`; `src/keys.rs`, `load_clients`),
  and what bounds a peer before and after that (`src/server.rs`, `start_server` and
  `handle_connection`).
- The wire decoders and their bounds (`src/proto.rs`), on both ends.
- Commands the server starts (`src/server.rs`, `handle_exec`; and `handle_connect`, the
  program on a pty that `koh connect` asks for, with the check of what it says of its terminal,
  and that it is hung up with its stream); and sessions (`src/session.rs`): the private folder
  of their sockets, and the bounds on what a session keeps for a client.
- What a server can do to a client: a terminal's output, and no more (`src/client.rs`:
  `attach`, `Console`, `reset`). koh writes the program's bytes to the
  terminal unread; the [threat model](docs/THREAT_MODEL.md) lists what a terminal lets output
  do. In scope is that nothing else of the client is reached (no file, no command), that the
  terminal is put back at every end of `koh connect` and when a link is lost, and that what is
  typed is never typed twice.

**Out of scope: report upstream** (dependencies koh does not author):

- Transport crypto, QUIC and TLS: **iroh** and its QUIC backend, **rustls**, **ring**.
- **`fux`**'s key reader, the terminal emulator **`fux-vt`** that keeps a session's screen, and
  the system-call layer **`fuxix`** (PTYs, sessions, signals), which koh links: a bug there
  belongs to the [fux](https://github.com/gold-silver-copper/fux) project.
- **The user's terminal emulator.** What it does with the bytes a program sends is its own:
  a server reaches its parser as `ssh` to that server would.

## What a key can do

- An allowed key is a shell as the server's user: commands, and programs on a pty. There is no
  narrower key; to separate trust, run `koh serve` under another user account or on another
  machine.
- A `clients` line must be `NAME ID`. Any line with an extra field (including an older `cp=…` or
  `exec=…` line) grants no access: its key is refused (exit 4) unless allowed by another valid
  line or by `koh serve --allow ID`, and `koh clients` names each skipped line on stderr. A
  `clients` file that is not UTF-8 is refused whole (no key from it is allowed, and `koh clients`
  exits 1 without naming a line).

## Past audits

The audits before 0.18.0 covered code the rewrite replaced; they are in the git history. An
internal audit of the rewrite in November 2026 found a server lock that locked nothing and no
bound on connections; the tests that guard those fixes are in `tests/e2e.rs`. It
also found a restricted key's copy writing through symlinks; file copy and restricted keys have
since been removed.

## Please do not

Run automated scanning that degrades a third party (relays, the public DNS discovery service), or test
against servers / keys you do not own.
