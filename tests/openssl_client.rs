#![cfg(unix)]

use cipherrun::external::openssl_client::{OpenSslClient, OpenSslClientOptions};
use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::time::Duration;

#[test]
fn run_parses_negotiated_cipher_from_ssl_session_output() {
    let directory = tempfile::tempdir().expect("temporary directory should be created");
    let executable = directory.path().join("openssl-fixture");
    fs::write(
        &executable,
        "#!/bin/sh\nprintf '%s\\n' 'SSL-Session:' '    Cipher    : TLS_TEST_CIPHER'\n",
    )
    .expect("OpenSSL fixture should be written");
    let mut permissions = fs::metadata(&executable)
        .expect("OpenSSL fixture metadata should be readable")
        .permissions();
    permissions.set_mode(0o755);
    fs::set_permissions(&executable, permissions).expect("OpenSSL fixture should be executable");

    let result = OpenSslClient::with_path(executable)
        .run(&OpenSslClientOptions {
            host: "example.com".to_string(),
            port: 443,
            timeout: Some(Duration::from_secs(2)),
            ..OpenSslClientOptions::default()
        })
        .expect("simulated OpenSSL invocation should succeed");

    assert!(result.success);
    assert_eq!(
        result
            .connection_info
            .expect("non-empty stdout should be parsed")
            .cipher,
        "TLS_TEST_CIPHER"
    );
}
