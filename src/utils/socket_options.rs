//! Socket options on connections the peer may already have torn down.
//!
//! BSD kernels (macOS, FreeBSD) refuse `setsockopt` with `EINVAL` once both
//! directions of a socket are shut, which is what a peer's RST (or its close
//! with unread data) does to the connection. A server that answers and then
//! resets would otherwise surface as a local "failed to set the read timeout"
//! error, a CipherRun fault in place of the server's answer. Such a socket can
//! no longer block: its next read returns what the server sent before the
//! reset, then the reset or end of stream, and its next write fails at once.
//! These helpers therefore skip the option on a connection that is confirmed
//! gone and let the caller's read or write observe the close; every other
//! failure is returned unchanged.

use std::io;
use std::net::{SocketAddr, TcpStream as StdTcpStream};
use std::time::Duration;

/// `TcpStream::set_read_timeout`, skipped on a connection the peer has
/// already closed (see the module documentation).
pub fn set_read_timeout(stream: &StdTcpStream, timeout: Option<Duration>) -> io::Result<()> {
    let result = stream.set_read_timeout(timeout);
    tolerate_peer_shutdown(result, "SO_RCVTIMEO", &|| stream.peer_addr())
}

/// `TcpStream::set_write_timeout`, skipped on a connection the peer has
/// already closed (see the module documentation).
pub fn set_write_timeout(stream: &StdTcpStream, timeout: Option<Duration>) -> io::Result<()> {
    let result = stream.set_write_timeout(timeout);
    tolerate_peer_shutdown(result, "SO_SNDTIMEO", &|| stream.peer_addr())
}

/// Tokio's `TcpStream::set_nodelay`, skipped on a connection the peer has
/// already closed (see the module documentation).
pub fn set_nodelay(stream: &tokio::net::TcpStream, nodelay: bool) -> io::Result<()> {
    let result = stream.set_nodelay(nodelay);
    tolerate_peer_shutdown(result, "TCP_NODELAY", &|| stream.peer_addr())
}

/// `Ok` when `result` is the OS's `EINVAL` for a socket that is no longer
/// connected (its peer address is gone); `result` otherwise. Library-level
/// argument errors (such as a zero timeout) carry no OS error code and are
/// returned unchanged, as is `EINVAL` on a socket that is still connected.
fn tolerate_peer_shutdown(
    result: io::Result<()>,
    option: &'static str,
    peer_addr: &dyn Fn() -> io::Result<SocketAddr>,
) -> io::Result<()> {
    let Err(error) = result else {
        return Ok(());
    };
    let os_invalid_argument =
        error.kind() == io::ErrorKind::InvalidInput && error.raw_os_error().is_some();
    if !os_invalid_argument {
        return Err(error);
    }
    if let Err(peer_error) = peer_addr() {
        tracing::debug!(event_name = "network.socket_option.peer_closed", option, error = %error, peer_error = %peer_error, "Socket option skipped: the peer already closed the connection");
        return Ok(());
    }
    Err(error)
}

#[cfg_attr(coverage_nightly, coverage(off))]
#[cfg(test)]
#[path = "socket_options_tests.rs"]
mod tests;
