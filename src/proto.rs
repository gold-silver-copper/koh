//! Wire protocol for koh/23 over iroh QUIC bidirectional streams.
//! Every message is length-prefixed (`u32` big-endian) postcard with strict byte bounds.

use iroh::endpoint::{RecvStream, SendStream};
use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};

use crate::{Exit, KohError, Result};

/// ALPN for the `koh/23` wire protocol.
pub const ALPN: &[u8] = b"koh/23";

pub const MAX_PROOF: usize = 512;
pub const MAX_CTRL: usize = 1 << 20; // 1 MiB
pub const MAX_FRAME: usize = 8 << 20; // 8 MiB
pub const MAX_CHUNK: usize = 256 << 10; // 256 KiB
/// The most bytes of one message on a terminal's stream, either way: a piece of what the program
/// drew, or of what was typed.
pub const VIEW_FRAME: usize = 16 << 10;

/// TLS-bound client authentication proof sent first on every connection's first stream.
#[derive(Debug, Serialize, Deserialize)]
pub struct KeyProof {
    pub key: [u8; 32],
    pub signature: Vec<u8>,
}

/// Application-level QUIC close codes.
#[repr(u32)]
pub enum CloseCode {
    Refused = 1,
    Busy = 2,
    Protocol = 3,
}

/// Top-level RPC request sent at the start of a QUIC bidirectional stream.
#[derive(Debug, Serialize, Deserialize)]
pub enum Request {
    Exec {
        argv: Vec<String>,
        cwd: Option<String>,
    },
    Connect(Connect),
    /// The sessions that live: answered `Ok`, then a `Vec<SessionInfo>`.
    Sessions,
    /// A session's screen as text: answered `Ok`, then a `String`.
    Output {
        session: String,
    },
}

/// A session that lives, and how many clients are attached to it.
#[derive(Debug, Serialize, Deserialize)]
pub struct SessionInfo {
    pub name: String,
    pub attached: u32,
}

/// Asks for a program on a pty of the server's: answered `Ok`, then what the program draws
/// (`ViewOutput`) against what is typed (`ViewInput`). With no session each is a new run; with
/// one it is that session's program, started if `create` and none of that name lives.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Connect {
    /// The client's terminal: its size now, and its `TERM`.
    pub size: ViewSize,
    pub term: String,
    /// The program; none is the server's shell.
    pub argv: Vec<String>,
    pub cwd: Option<String>,
    pub session: Option<String>,
    pub create: bool,
}

/// Initial server status reply to any `Request`.
#[derive(Debug, Serialize, Deserialize)]
pub enum Reply {
    Ok,
    Err { code: u8, message: String },
}

impl Reply {
    pub fn from_err(err: &KohError) -> Self {
        Self::Err {
            code: err.code.0,
            message: err.message.clone(),
        }
    }

    pub fn into_result(self) -> Result<()> {
        match self {
            Self::Ok => Ok(()),
            Self::Err { code, message } => Err(KohError::new(exit_of(code), message)),
        }
    }
}

/// Streaming messages during `Exec`.
#[derive(Debug, Serialize, Deserialize)]
pub enum ExecServerMsg {
    Stdout(Vec<u8>),
    Stderr(Vec<u8>),
    Exit(i32),
}

/// The exit code a peer gave for what went wrong, as one of koh's own for a failure: a peer cannot
/// make a failure exit 0, or with a code koh does not have.
fn exit_of(code: u8) -> Exit {
    let known = [
        Exit::USAGE,
        Exit::UNREACHABLE,
        Exit::REFUSED,
        Exit::BUSY,
        Exit::CANNOT_START,
        Exit::NOT_FOUND,
        Exit::INTERNAL,
    ];
    if known.contains(&Exit(code)) {
        Exit(code)
    } else {
        Exit::FAILED
    }
}

/// A terminal's size: in cells, and in pixels where the terminal says (pictures are scaled by
/// the cell's size; 0 is not said).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ViewSize {
    pub cols: u16,
    pub rows: u16,
    pub xpixel: u16,
    pub ypixel: u16,
}

impl ViewSize {
    /// As a pty takes it: a size fux would refuse is the nearest it takes (1 to 500 each way).
    pub fn tty(self) -> fuxix::Winsize {
        fuxix::Winsize {
            cols: self.cols.clamp(1, 500),
            rows: self.rows.clamp(1, 500),
            xpixel: self.xpixel,
            ypixel: self.ypixel,
        }
    }
}

/// What a client sends on a terminal's stream: what was typed at its terminal, as it was typed;
/// and its terminal's size when that changes.
#[derive(Debug, Serialize, Deserialize)]
pub enum ViewInput {
    Bytes(Vec<u8>),
    Resize(ViewSize),
}

/// What a server sends on a terminal's stream: what the program wrote to its pty, as it wrote
/// it (a session's: koh's drawing of its screen, `fux_vt::Term::frame`); and at the end the
/// program's exit code. A stream that ends without `Exit` was cut: the
/// client comes again, and runs the program anew.
#[derive(Debug, Serialize, Deserialize)]
pub enum ViewOutput {
    Bytes(Vec<u8>),
    Exit(i32),
}

/// A message as it is sent, without its length: refused when it is longer than `max`.
pub fn encode<T: Serialize>(value: &T, max: usize) -> Result<Vec<u8>> {
    let bytes =
        postcard::to_allocvec(value).map_err(|e| KohError::internal(format!("encode: {e}")))?;
    if bytes.len() > max {
        return Err(KohError::internal(format!(
            "message exceeds bound ({} > {max})",
            bytes.len()
        )));
    }
    Ok(bytes)
}

/// The message `bytes` are, and are all of: nothing may follow it, and it is no longer than `max`.
pub fn decode<T: DeserializeOwned>(bytes: &[u8], max: usize) -> Result<T> {
    if bytes.len() > max {
        return Err(KohError::failed(format!(
            "incoming message exceeds bound ({} > {max})",
            bytes.len()
        )));
    }
    match postcard::take_from_bytes(bytes) {
        Ok((value, [])) => Ok(value),
        Ok(_) => Err(KohError::failed("more in a message than it is")),
        Err(e) => Err(KohError::failed(format!("decode message: {e}"))),
    }
}

/// Write one length-prefixed frame whose body is already encoded.
pub async fn send_frame(stream: &mut SendStream, bytes: &[u8]) -> Result<()> {
    let len = u32::try_from(bytes.len()).map_err(|_| KohError::internal("message too large"))?;
    stream
        .write_all(&len.to_be_bytes())
        .await
        .map_err(|e| KohError::unreachable(format!("write length: {e}")))?;
    stream
        .write_all(bytes)
        .await
        .map_err(|e| KohError::unreachable(format!("write body: {e}")))?;
    Ok(())
}

/// Encode and write one length-prefixed postcard frame.
pub async fn send_msg<T: Serialize>(stream: &mut SendStream, value: &T, max: usize) -> Result<()> {
    send_frame(stream, &encode(value, max)?).await
}

/// Read and decode one length-prefixed postcard frame, returning `Ok(None)` on clean EOF.
pub async fn recv_msg_opt<T: DeserializeOwned>(
    stream: &mut RecvStream,
    max: usize,
) -> Result<Option<T>> {
    let mut prefix = [0u8; 4];
    let mut read = 0usize;
    while read < 4 {
        let Some(slice) = prefix.get_mut(read..) else {
            break;
        };
        match stream.read(slice).await {
            Ok(Some(0)) | Ok(None) => {
                if read == 0 {
                    return Ok(None);
                }
                return Err(KohError::unreachable("unexpected EOF reading frame length"));
            }
            Ok(Some(n)) => read += n,
            Err(e) => return Err(KohError::unreachable(format!("read length: {e}"))),
        }
    }
    let len = u32::from_be_bytes(prefix) as usize;
    if len > max {
        return Err(KohError::failed(format!(
            "incoming message exceeds bound ({len} > {max})"
        )));
    }
    let mut buf = vec![0u8; len];
    stream
        .read_exact(&mut buf)
        .await
        .map_err(|e| KohError::unreachable(format!("read body: {e}")))?;
    decode(&buf, max).map(Some)
}

/// Read and decode one required frame.
pub async fn recv_msg<T: DeserializeOwned>(stream: &mut RecvStream, max: usize) -> Result<T> {
    recv_msg_opt(stream, max)
        .await?
        .ok_or_else(|| KohError::unreachable("connection closed before response"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_failure_a_peer_tells_of_is_one_of_kohs_and_never_success() {
        // What a peer says went wrong becomes this process's exit code. It is one of the codes koh
        // has for a failure; anything else a peer may say, 0 first of all, is a plain failure.
        let told = [0, 1, 2, 3, 4, 5, 75, 124, 126, 127, 200, 255];
        let taken = [1, 1, 2, 3, 4, 1, 75, 1, 126, 127, 1, 255];
        for (said, code) in told.into_iter().zip(taken) {
            let answer = Reply::Err {
                code: said,
                message: "it stopped".to_string(),
            };
            assert_eq!(answer.into_result().unwrap_err().code, Exit(code), "{said}");
        }
    }
}
