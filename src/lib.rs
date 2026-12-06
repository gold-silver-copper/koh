//! koh: ultra-minimal peer-to-peer remote shell and mosh-like sessions over iroh QUIC.
#![forbid(unsafe_code)]

pub mod client;
pub mod keys;
pub mod net;
pub mod proto;
mod pty;
pub mod server;
pub mod session;

use std::fmt;

/// Strict CLI exit codes for scripts and agents.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Exit(pub u8);

impl Exit {
    pub const OK: Self = Self(0);
    pub const FAILED: Self = Self(1);
    pub const USAGE: Self = Self(2);
    pub const UNREACHABLE: Self = Self(3);
    pub const REFUSED: Self = Self(4);
    pub const BUSY: Self = Self(75);
    pub const CANNOT_START: Self = Self(126);
    pub const NOT_FOUND: Self = Self(127);
    pub const INTERNAL: Self = Self(255);
}

/// What went wrong: the exit code it gives, and the line koh prints on stderr.
#[derive(Debug)]
pub struct KohError {
    pub code: Exit,
    pub message: String,
}

impl KohError {
    pub fn new(code: Exit, message: impl Into<String>) -> Self {
        let message = message.into();
        Self { code, message }
    }

    pub fn usage(msg: impl Into<String>) -> Self {
        Self::new(Exit::USAGE, msg)
    }

    pub fn unreachable(msg: impl Into<String>) -> Self {
        Self::new(Exit::UNREACHABLE, msg)
    }

    pub fn refused(msg: impl Into<String>) -> Self {
        Self::new(Exit::REFUSED, msg)
    }

    pub fn failed(msg: impl Into<String>) -> Self {
        Self::new(Exit::FAILED, msg)
    }

    pub fn internal(msg: impl Into<String>) -> Self {
        Self::new(Exit::INTERNAL, msg)
    }
}

impl fmt::Display for KohError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.message)
    }
}

impl std::error::Error for KohError {}

pub type Result<T> = std::result::Result<T, KohError>;

/// The time `long` after `from`: what every limit somebody else chose is made with (a peer's
/// seconds, a flag's). One that is out of range means no limit, and is refused nowhere: more
/// than thirty years is thirty years, the timer's own "never", and a time the clock cannot
/// say (`Duration::MAX` is one) would panic where it is added. (And were the clock itself that
/// near its end, the time is `from`: a deadline that has come.)
pub(crate) fn after(from: tokio::time::Instant, long: std::time::Duration) -> tokio::time::Instant {
    const NEVER: std::time::Duration = std::time::Duration::from_secs(30 * 365 * 86_400);
    from.checked_add(long.min(NEVER)).unwrap_or(from)
}

pub(crate) fn env_var(name: &str) -> Option<String> {
    std::env::var(name).ok().filter(|v| !v.is_empty())
}

/// Valid single path component (no slashes, no `.` or `..`, printable ASCII/UTF-8 without controls).
pub fn is_safe_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 64
        && name != "."
        && name != ".."
        && !name.contains('/')
        && !name.contains('\\')
        && !name.chars().any(|c| c.is_control() || c.is_whitespace())
}
