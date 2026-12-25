use super::*;
use crate::utils::test_support::connection_reset_after;
use std::io::Read;
use std::net::{TcpListener, TcpStream};

fn read_until_closed(stream: &mut TcpStream) -> Vec<u8> {
    let mut received = Vec::new();
    let mut buffer = [0u8; 64];
    loop {
        match stream.read(&mut buffer) {
            Ok(0) => return received,
            Ok(n) => received.extend_from_slice(&buffer[..n]),
            Err(error) => {
                assert_eq!(error.kind(), io::ErrorKind::ConnectionReset, "{error}");
                return received;
            }
        }
    }
}

#[cfg(target_os = "macos")]
#[test]
fn the_kernel_refuses_socket_options_on_a_reset_connection() {
    // The condition the helpers handle: std's own setter fails with EINVAL.
    let stream = connection_reset_after(b"");
    let error = stream
        .set_read_timeout(Some(Duration::from_secs(1)))
        .expect_err("macOS refuses SO_RCVTIMEO on a reset socket");
    assert_eq!(error.kind(), io::ErrorKind::InvalidInput);
    assert!(error.raw_os_error().is_some());
}

#[test]
fn timeouts_on_a_reset_connection_leave_the_close_to_the_read() {
    let (logs, guard) = crate::test_tracing::capture_json_logs();
    let mut stream = connection_reset_after(b"alert");
    set_read_timeout(&stream, Some(Duration::from_secs(1))).expect("read timeout");
    set_write_timeout(&stream, Some(Duration::from_secs(1))).expect("write timeout");
    drop(guard);
    // What the server sent before the reset is still the server's answer.
    let received = read_until_closed(&mut stream);
    assert!(received.is_empty() || received == b"alert", "{received:?}");
    let logs = String::from_utf8(logs.lock().expect("logs").clone()).expect("UTF-8 logs");
    let options: Vec<String> = logs
        .lines()
        .map(|line| serde_json::from_str::<serde_json::Value>(line).expect("JSON log"))
        .filter(|event| event["fields"]["event_name"] == "network.socket_option.peer_closed")
        .map(|event| {
            assert_eq!(event["level"], "DEBUG");
            event["fields"]["option"]
                .as_str()
                .expect("option")
                .to_string()
        })
        .collect();
    // Kernels that still accept the options (Linux) log nothing.
    assert!(
        options.is_empty() || options == ["SO_RCVTIMEO", "SO_SNDTIMEO"],
        "{logs}"
    );
}

#[tokio::test]
async fn nodelay_on_a_reset_connection_leaves_the_close_to_the_write() {
    let stream = tokio::net::TcpStream::from_std({
        let stream = connection_reset_after(b"");
        stream.set_nonblocking(true).expect("non-blocking");
        stream
    })
    .expect("tokio stream");
    set_nodelay(&stream, true).expect("nodelay");
}

#[test]
fn options_on_an_open_connection_are_applied() {
    let listener = TcpListener::bind("127.0.0.1:0").expect("listener");
    let stream = TcpStream::connect(listener.local_addr().expect("address")).expect("connect");
    set_read_timeout(&stream, Some(Duration::from_millis(1500))).expect("read timeout");
    set_write_timeout(&stream, Some(Duration::from_millis(2500))).expect("write timeout");
    assert_eq!(
        stream.read_timeout().expect("read timeout"),
        Some(Duration::from_millis(1500))
    );
    assert_eq!(
        stream.write_timeout().expect("write timeout"),
        Some(Duration::from_millis(2500))
    );
}

#[test]
fn a_zero_timeout_is_still_an_error() {
    let stream = connection_reset_after(b"");
    let error = set_read_timeout(&stream, Some(Duration::ZERO)).expect_err("zero timeout");
    assert_eq!(error.kind(), io::ErrorKind::InvalidInput);
    assert!(error.raw_os_error().is_none());
}

#[test]
fn einval_on_a_connected_socket_is_still_an_error() {
    let listener = TcpListener::bind("127.0.0.1:0").expect("listener");
    let stream = TcpStream::connect(listener.local_addr().expect("address")).expect("connect");
    // EINVAL, which Winsock numbers WSAEINVAL.
    let einval_code = if cfg!(windows) { 10022 } else { 22 };
    let einval = io::Error::from_raw_os_error(einval_code);
    assert_eq!(einval.kind(), io::ErrorKind::InvalidInput);
    let error = tolerate_peer_shutdown(Err(einval), "SO_RCVTIMEO", &|| stream.peer_addr())
        .expect_err("a connected socket's EINVAL is a real failure");
    assert_eq!(error.raw_os_error(), Some(einval_code));
}

#[test]
fn other_os_errors_are_still_errors() {
    let stream = connection_reset_after(b"");
    let refused = io::Error::from(io::ErrorKind::PermissionDenied);
    let error = tolerate_peer_shutdown(Err(refused), "SO_RCVTIMEO", &|| stream.peer_addr())
        .expect_err("not a closed-peer EINVAL");
    assert_eq!(error.kind(), io::ErrorKind::PermissionDenied);
}
