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

    let (code, _greeting) = match timeout(
        Duration::from_secs(2),
        response::read_multiline_status(&mut reader, "SMTP", 100),
    )
    .await
    {
        Ok(Ok(result)) => result,
        Ok(Err(error)) if is_connection_reset(&error) => return Err(error),
        // No greeting in time (or a close): the session was turned away.
        _ => return Ok(StarttlsInjectionStatus::SessionUnanswered),
    };

    if code != 220 {
        // A 421/554 greeting turns the session away.
        return Ok(StarttlsInjectionStatus::SessionRefused);
    }

    reader.get_mut().write_all(b"EHLO test.local\r\n").await?;
    match timeout(
        Duration::from_secs(2),
        response::read_multiline_status(&mut reader, "SMTP", 100),
    )
    .await
    {
        Ok(Ok(_)) => {}
        Ok(Err(error)) if is_connection_reset(&error) => return Err(error),
        _ => return Ok(StarttlsInjectionStatus::SessionUnanswered),
    }

    reader
        .get_mut()
        .write_all(b"STARTTLS\r\nMAIL FROM:<injection@test.com>\r\n")
        .await?;

    let mut response = String::new();
    for _ in 0..8 {
        match timeout(
            Duration::from_secs(2),
            response::read_status_line(&mut reader, "SMTP"),
        )
        .await
        {
            Ok(Ok((_code, line))) => response.push_str(&line),
            // A reset cuts the reply short: no verdict from what was read.
            Ok(Err(error)) if is_connection_reset(&error) => return Err(error),
            // No reply to STARTTLS in time: the session was turned away.
            Ok(Err(_)) | Err(_) if response.is_empty() => {
                return Ok(StarttlsInjectionStatus::SessionUnanswered);
            }
            Ok(Err(_)) | Err(_) => break,
        }
    }

    let Some(pos_220) = response_analysis::find_code_at_line_start(&response, "220") else {
        // STARTTLS refused: nothing was upgraded, nothing can be injected.
        return Ok(StarttlsInjectionStatus::SessionRefused);
    };
    // The injected command answered in plaintext after "220 Ready".
    if response_analysis::find_code_at_line_start(&response, "250").is_some_and(|pos| pos > pos_220)
    {
        return Ok(StarttlsInjectionStatus::Vulnerable);
    }
    // The server took the session: whatever the TLS stage meets, it was
    // not turned away.
    *upgraded = true;
    super::tls_stage::verdict(super::tls_stage::unsolicited_reply(stream, server_name).await)
}
