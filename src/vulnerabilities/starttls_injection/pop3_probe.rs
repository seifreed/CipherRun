use super::response_analysis;
use super::result_analysis::StarttlsInjectionStatus;
use crate::Result;
use crate::starttls::response;
use crate::utils::backend_pacer::is_connection_reset;
use tokio::io::{AsyncWriteExt, BufReader};
use tokio::net::TcpStream;
use tokio::time::{Duration, timeout};

pub(super) async fn test_command_injection(
    mut stream: TcpStream,
    server_name: &super::tls_stage::TlsServerName,
    upgraded: &mut bool,
) -> Result<StarttlsInjectionStatus> {
    let mut reader = BufReader::new(&mut stream);
    let response = match timeout(Duration::from_secs(2), response::read_line(&mut reader)).await {
        Ok(Ok(line)) if !line.is_empty() => line,
        Ok(Err(error)) if is_connection_reset(&error) => return Err(error),
        _ => return Ok(StarttlsInjectionStatus::SessionUnanswered),
    };

    if !response.starts_with("+OK") {
        return Ok(StarttlsInjectionStatus::SessionRefused);
    }

    reader.get_mut().write_all(b"CAPA\r\n").await?;
    let mut response = String::new();
    for _ in 0..8 {
        let line = match timeout(Duration::from_secs(2), response::read_line(&mut reader)).await {
            Ok(Ok(line)) => line,
            // A reset cuts the reply short: no verdict from what was read.
            Ok(Err(error)) if is_connection_reset(&error) => return Err(error),
            Ok(Err(_)) | Err(_) if response.is_empty() => {
                return Ok(StarttlsInjectionStatus::SessionUnanswered);
            }
            Ok(Err(_)) | Err(_) => break,
        };
        response.push_str(&line);
        if line.trim() == "." {
            break;
        }
    }

    if !response_analysis::has_ascii_token(&response, "STLS") {
        return Ok(StarttlsInjectionStatus::NotVulnerable);
    }

    reader
        .get_mut()
        .write_all(b"STLS\r\nUSER injection\r\n")
        .await?;

    let mut response = String::new();
    for _ in 0..4 {
        let line = match timeout(Duration::from_secs(2), response::read_line(&mut reader)).await {
            Ok(Ok(line)) => line,
            // A reset cuts the reply short: no verdict from what was read.
            Ok(Err(error)) if is_connection_reset(&error) => return Err(error),
            Ok(Err(_)) | Err(_) if response.is_empty() => {
                return Ok(StarttlsInjectionStatus::SessionUnanswered);
            }
            Ok(Err(_)) | Err(_) => break,
        };
        response.push_str(&line);
    }

    // The injected USER answered in plaintext.
    if response_analysis::has_multiple_pop3_ok_lines(&response) {
        return Ok(StarttlsInjectionStatus::Vulnerable);
    }
    if !response.starts_with("+OK") {
        // STLS refused: nothing was upgraded, nothing can be injected.
        return Ok(StarttlsInjectionStatus::SessionRefused);
    }
    // The server took the session: whatever the TLS stage meets, it was
    // not turned away.
    *upgraded = true;
    super::tls_stage::verdict(super::tls_stage::unsolicited_reply(stream, server_name).await)
}
