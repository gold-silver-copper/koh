# koh threat model

Who koh defends against, where the trust boundaries are, and what it does not try to do. It is
written against the code as it is (`src/`), for a reviewer to check; pair it with
[`SECURITY.md`](../SECURITY.md). koh is a single-operator tool for a few machines you control,
not a multi-user service.

## What koh is

A server (`koh serve`) is reached by its Ed25519 endpoint id over [iroh](https://iroh.computer)
QUIC, directly or through relays. Each client process dials from a fresh endpoint key of its
own, so parallel processes of one client do not collide on a relay or at the server. Every
request is one QUIC stream that begins with a proof of the client's key: a signature over keying
material exported from that TLS session, so a proof cannot be replayed on another connection
(`src/net.rs`). The server ignores the connection's own endpoint id, looks the proved key up in
its `clients` file, read anew for each request, or among `--allow` (`src/server.rs`,
`authorize`), and only then reads the request.

## 1. A peer that has proved nothing

Anyone who can reach the server's UDP port, or a relay that knows its endpoint id, can complete
a QUIC handshake: the transport does not know the allowlist.

- **What it gets:** nothing. No request is read before a key the server allows is proved.
- **What it can make the server hold:** a connection takes one of `--max-connections` places
  (64) from when the server takes it up until it is gone: closed by either end, or silent for
  its idle timeout (30 s at the most; a koh client asks for 15 s, and for 8 s for `koh connect`; a client that is killed
  goes that way), and its requests have ended, which those still going 5 s after it are made
  to. The server takes a connection up when it comes to it, after its first packet
  has arrived: the time the packet waited for that is not counted. A connection has 10 s from
  when it was taken up to finish its handshake and prove a key the server allows: one that has
  not by then is closed and its place given back, wherever it got to. With no place free, as
  many more are let connect only to be told "busy". One of those that has connected is told
  when it asks, and 2 s after it was taken up at the latest; one whose handshake is not
  finished by then is dropped without being told. Past those a peer is refused unheard (a koh
  client takes that for "busy" too, and exits 75). On a connection, at most 16 streams are
  open at once; on each the server reads one proof of at most 512 bytes, checks one signature
  and, unless the key is one given by `--allow` or the proof is bad, reads the `clients` file
  once.
- **Not defended:** peers that keep taking the places as they come free shut allowed clients
  out for as long as they keep at it. Each stream may also hold unread data up to the
  transport's window (about 1.25 MB) until its connection is closed.

## 2. A client with an allowed key

It is the server's user: it runs any command (`koh exec`), and any program on a pty of the
server's (`koh connect`). There is no narrower key, and there is nothing to escalate to; to
separate trust, run `koh serve` under another user account or on another machine. A program
`koh connect` runs with no `--session` is the client's for as long as its stream lasts: when the
stream ends (the client left, or the link went) its process group is hung up, as an exec's is.
With `--session NAME` it is a session's (`src/session.rs`): a process of its own, `koh hold
NAME`, keeps the pty, the program and an emulator of its screen, and lives on without a client
and across restarts of `koh serve` until the program ends. Any allowed key may attach to any
session, list them (`koh sessions`) and read a screen (`koh output`): they are the user's.

- **Bounds:** a message is refused before it is read past its length (`src/proto.rs`): 512
  bytes for a proof; 1 MiB for a request and the answer that it was taken; 256 KiB for a piece
  of input or of output; 16 KiB for every message of `koh connect`'s stream, either way. A
  `koh connect` says of the client's terminal its size and its `TERM` (printable, 64 bytes at
  most): what is anything else is refused before anything is started. The server takes 16 KiB a
  message of it, typed bytes or a size, and reads the next when the pty has taken the last:
  what the program does not take waits in QUIC's window and the pty's buffer, not in koh. What
  the program draws is sent 8 KiB a message as the link takes it, and nothing of it is kept. A
  message that is more than it should be, or one that has bytes after it, ends the stream.
  A session keeps its screen and no history, and for each client attached what it sent it last
  (a screen's cells, cursor and modes): it is sent what changed since, as it takes it. A
  session's name is one plain word of at most 64 bytes, and names its socket.
- **Not bounded:** what a command or a program it runs uses.
- **Allowlist (`clients`).** Every line must be `NAME ID` (plus blank lines and `#` comments).
  Any other line (including an older `cp=…` or `exec=…` line) grants no access: its key is
  refused (exit 4) unless independently allowed by another valid line or by `koh serve --allow
  ID`. koh never writes the file: its owner edits it. A `clients` file that is not UTF-8 is
  refused whole: no key from it is allowed. For every id not given by `--allow` (which holds for the life of that `koh serve`
  regardless of the file), `clients` is read anew on each request, so removing its last valid
  line takes effect on its next request: what it already started goes on, while a
  refused request closes its connection, hanging up any command still streaming on that same
  connection. A FIFO `clients` is read anew per request, and what its writer has written so
  far is the list (an unfinished last line is not read). Its writer must write each line whole
  in one write of at most `PIPE_BUF` (4096) bytes: a line torn across writes can be misread by
  the next request (a torn `# name ID` comment read as `name ID`). Not defended: torn writes.
- **No deadline once a key is proved.** The 10 s are for the proof alone: after it, the request
  itself may come as slowly as its sender likes, and a connection that has proved a key may
  stay, asking nothing, for as long as it is kept alive. So a client with any allowed key can
  hold places idle, up to all of them; a key taken out of `clients` keeps the connections it has
  until they ask for something again.

## 3. A server a client dials

A wrong endpoint id, or a host someone else now controls.

- **A terminal from it** (`koh connect`) is what a terminal's output is, and no more (a
  session's drawing is that too: the server makes it, and may make it what it likes). What
  the server sends as drawn is written to the user's terminal as it came, 16 KiB a message;
  with no session koh reads none of it but for whether it pushes keyboard flags (a session's
  it does not read at all: the one entry it pops there is its own), and nothing of it is a file,
  a folder, a script or a command on the client. Beside those bytes koh takes one thing from
  the server: the last word, a number, which is the exit code (what is no code of a process
  is 1).
  A message over its bound, or one that is none, ends the client.
- **What a terminal's output can do** is the terminal's to say, and differs from one to the
  next. A server a user connected to can, on most:
  - show any text, anywhere on the screen, in any colour: a prompt that is not the shell's, a
    line that looks like koh's own;
  - set the window's title, ring the bell, raise a notice;
  - write the clipboard (OSC 52), replacing what the user copied; and read it, on a terminal
    that allows that (few do unasked);
  - make a link of any text, to any address: a click opens it;
  - draw pixels (sixel);
  - turn on what a program may turn on: mouse reports, marked pastes, the alternate screen,
    keyboard flags, a hidden cursor, a scroll region, another character set;
  - ask the terminal a question. The answer is typed into the program, so it reaches the
    server (the terminal's kind, its colours, the cursor's place, the window's size; its
    title, on a terminal that tells it). An answer that comes after `koh connect` has ended
    is typed at whatever reads the terminal next, the user's shell: a terminal that reports
    back text a server chose (a title report, which terminals now refuse or strip) makes
    that a typed command. This is the oldest attack on a terminal, and is the same for
    `ssh` to that server or `cat` of a file from it;
  - reach any bug the terminal's parser has.

  That is what a run with no session can do. A session's program reaches none of it: its bytes
  go to the session's emulator, and what the user's terminal is sent is koh's drawing of that
  (`fux_vt::Term::frame`), whose every sequence is one of a few (cursor moves, SGR, erasing in
  a row, text, a link, the input modes, the cursor's shape and showing, keyboard flags assigned
  to koh's own entry, synchronized output), on the alternate screen. Its title, clipboard,
  images and notices are dropped; it can still show any text anywhere on that screen, ring the
  bell and make links. (That is what koh's server sends; the client does not check it, so a
  server that is not koh, or someone else's, can send what it likes, as above.)

  koh undoes what a program commonly turns on, in one string (`src/client.rs`,
  `write_terminal`), from what was written to the terminal (not what was handed to be): what was
  cut is ended (CAN, ST), then the frame, the scroll region (with no session: a session never
  sets one), the mouse, marked pastes, the focus reports, the keys' modes, the cursor's shape,
  the pen, a link left open and the alternate screen; and the keyboard flags the program pushed
  and did not pop, on each screen (where it pushed none, none is taken back: they would be the
  user's shell's), in a session koh's own entry only, before any drawing still to be written.
  It is written at every end of `koh connect` short of `kill -9` (a terminal that takes nothing
  then is given a second once koh is told to end), and with no session when the link is lost.
  What a server set beyond that list (the title, the colours, the cursor's colour, a character
  set, flags popped beneath its own, a full reset that takes the scrollback) stays, as it would
  after ssh, until the user's terminal is set again (`reset`); in a session it was never sent.
- **A command's output from it** (`koh exec`) is written to the client's stdout and stderr as
  it came, as ssh writes it: escape sequences included, if those are a terminal.
- **It learns** what is typed into `koh connect` and reaches it (what was typed while there
  was no link too, on return; not what was lost with a link), the terminal's size in cells
  and pixels, its `TERM`, and whatever the terminal answers to what the server asks it: a
  server's questions reach the terminal, as any program's output does.
- **Not defended:** a server can mislead a user who chose to connect to it. The endpoint id is
  all that ties a name to a server: check it out of band.

## Local users of the server's machine

Not defended against: koh trusts the machines it runs on. The key file is 0600 in a directory
that koh makes 0700 and refuses if group or others may write to it; whose directory it is, koh
does not check, and a key that is a symlink is read as the file it leads to (`src/keys.rs`).
`koh serve` keeps on disk its key and lists, and a session's socket while the session lives:
in `STATE/sessions` (`STATE` is `$XDG_RUNTIME_DIR/koh`, else `koh-UID` in the temporary
folder), which koh makes 0700 and refuses if it is another user's or others can enter it (and
`STATE` if they can write to it). A local process of the same user can reach a session's
socket, and so type into its program, as it could the program itself. A command `koh exec`
runs, and a program `koh connect` runs with no session, is a child of `koh serve` and is hung
up when its stream ends; a session is not, and ends with its program. On a client `koh
connect` leaves nothing.
