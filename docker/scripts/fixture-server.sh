#!/bin/bash
set -euo pipefail

profile=${1:?usage: fixture-server.sh legacy|legacy11|weak|modern|breach|sweet32|crime|crime-patched|heartbleed|heartbleed-patched|ccs|ccs-patched|ticketbleed|ticketbleed-patched|robot|robot-patched|fallback|fallback-patched|renegotiation-insecure|renegotiation-secure|starttls-injection|starttls-injection-patched|poodle|poodle-patched|poodle-variant-vulnerable|poodle-variant-patched|grease-intolerant|grease-tolerant|early-data|early-data-patched|weak-ciphers}
workdir=/tmp/cipherrun-fixture
mkdir -p "$workdir"

openssl req -x509 -newkey rsa:2048 -nodes -days 2 -sha256 \
    -subj "/CN=${profile}-tls" \
    -keyout "$workdir/key.pem" -out "$workdir/cert.pem" >/dev/null 2>&1

case "$profile" in
    legacy)
        exec openssl s_server -quiet -www -accept 443 \
            -cert "$workdir/cert.pem" -key "$workdir/key.pem" \
            -tls1 -cipher 'AES128-SHA:@SECLEVEL=0'
        ;;
    legacy11)
        exec openssl s_server -quiet -www -accept 443 \
            -cert "$workdir/cert.pem" -key "$workdir/key.pem" \
            -tls1_1 -cipher 'AES128-SHA:@SECLEVEL=0'
        ;;
    weak)
        exec openssl s_server -quiet -www -accept 443 \
            -cert "$workdir/cert.pem" -key "$workdir/key.pem" \
            -tls1_2 -cipher 'AES128-SHA:@SECLEVEL=0'
        ;;
    modern)
        exec openssl s_server -quiet -www -accept 443 \
            -cert "$workdir/cert.pem" -key "$workdir/key.pem" -tls1_3
        ;;
    early-data|early-data-patched)
        if [[ "$profile" == "early-data" ]]; then
            exec openssl s_server -quiet -accept 14455 \
                -cert "$workdir/cert.pem" -key "$workdir/key.pem" \
                -tls1_3 -early_data -max_early_data 16384
        fi
        exec openssl s_server -quiet -www -accept 14455 \
            -cert "$workdir/cert.pem" -key "$workdir/key.pem" \
            -tls1_3 -max_early_data 0
        ;;
    breach)
        exec python3 - "$workdir/cert.pem" "$workdir/key.pem" <<'PY'
import gzip
import ssl
import sys
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit

cert_file, key_file = sys.argv[1:]

class BreachHandler(BaseHTTPRequestHandler):
    def do_GET(self):
        marker = parse_qs(urlsplit(self.path).query).get("test", [""])[0]
        body = (
            "<html><body>sessionid=test123; csrftoken=abc456 "
            f"reflection={marker}</body></html>"
        ).encode()
        # The fixture intentionally exposes the BREACH prerequisites. The
        # scanner reports potential exposure; it does not claim exploitation.
        compressed = gzip.compress(body)
        self.send_response(200)
        self.send_header("Content-Type", "text/html")
        self.send_header("Content-Encoding", "gzip")
        self.send_header("Content-Length", str(len(compressed)))
        self.send_header("Set-Cookie", "sessionid=test123")
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *_args):
        pass

server = HTTPServer(("0.0.0.0", 443), BreachHandler)
context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
context.load_cert_chain(cert_file, key_file)
server.socket = context.wrap_socket(server.socket, server_side=True)
server.serve_forever()
PY
        ;;
    sweet32)
        exec python3 - <<'PY'
import socket

# Synthetic wire-level fixture: accept only the 3DES suite IDs probed by the
# SWEET32 detector, then return the smallest structurally valid ServerHello.
THREEDES = tuple(bytes.fromhex(value) for value in (
    "000a", "0016", "0013", "001b", "c012", "c008", "c00d", "c003",
    "c017", "008b", "001f", "0023",
))

ALERT = b"\x15\x03\x03\x00\x02\x02\x28"

def response(client_hello):
    if not any(cipher in client_hello for cipher in THREEDES):
        return ALERT
    body = b"\x03\x03" + (b"\x00" * 32) + b"\x00" + b"\x00\x0a" + b"\x00"
    handshake = b"\x02" + len(body).to_bytes(3, "big") + body
    return b"\x16\x03\x03" + len(handshake).to_bytes(2, "big") + handshake

with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as server:
    server.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    server.bind(("0.0.0.0", 443))
    server.listen()
    while True:
        connection, _ = server.accept()
        with connection:
            connection.settimeout(3)
            try:
                client_hello = connection.recv(16384)
                connection.sendall(response(client_hello))
            except OSError:
                pass
PY
        ;;
    crime|crime-patched)
        exec python3 - "${profile}" <<'PY'
import socket
import sys

compression = 0x01 if sys.argv[1] == "crime" else 0x00

def response():
    body = b"\x03\x03" + (b"\x00" * 32) + b"\x00" + b"\x00\x2f" + bytes([compression]) + b"\x00\x00"
    handshake = b"\x02" + len(body).to_bytes(3, "big") + body
    return b"\x16\x03\x03" + len(handshake).to_bytes(2, "big") + handshake

with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as server:
    server.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    server.bind(("0.0.0.0", 443))
    server.listen()
    while True:
        connection, _ = server.accept()
        with connection:
            connection.settimeout(3)
            try:
                connection.recv(16384)
                connection.sendall(response())
            except (OSError, TimeoutError):
                pass
PY
        ;;
    heartbleed|heartbleed-patched)
        exec python3 - "${profile}" <<'PY'
import socket
import sys

vulnerable = sys.argv[1] == "heartbleed"

def server_hello():
    body = b"\x03\x03" + (b"\xaa" * 32) + b"\x00" + b"\x13\x01" + b"\x00"
    if vulnerable:
        body += b"\x00\x05\x00\x0f\x00\x01\x01"
    handshake = b"\x02" + len(body).to_bytes(3, "big") + body
    return b"\x16\x03\x03" + len(handshake).to_bytes(2, "big") + handshake

def heartbeat_response():
    payload = b"\x00" * 253
    body = b"\x02" + len(payload).to_bytes(2, "big") + payload
    return b"\x18\x03\x03" + len(body).to_bytes(2, "big") + body

with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as server:
    server.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    server.bind(("0.0.0.0", 443))
    server.listen()
    while True:
        connection, _ = server.accept()
        with connection:
            connection.settimeout(3)
            try:
                connection.recv(16384)
                connection.sendall(server_hello())
                if vulnerable:
                    connection.recv(16384)
                    connection.sendall(heartbeat_response())
            except (OSError, TimeoutError):
                pass
PY
        ;;
    ccs|ccs-patched)
        exec python3 - "${profile}" <<'PY'
import socket
import sys

vulnerable = sys.argv[1] == "ccs"

def server_hello():
    body = b"\x03\x01" + (b"\xaa" * 32) + b"\x00" + b"\x00\x2f" + b"\x00"
    handshake = b"\x02" + len(body).to_bytes(3, "big") + body
    return b"\x16\x03\x01" + len(handshake).to_bytes(2, "big") + handshake

with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as server:
    server.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    server.bind(("0.0.0.0", 443))
    server.listen()
    while True:
        connection, _ = server.accept()
        with connection:
            connection.settimeout(5)
            try:
                connection.recv(16384)
                connection.sendall(server_hello())
                connection.recv(16384)
                if vulnerable:
                    # OpenSSL < 1.0.1h accepts the premature CCS silently and
                    # fails to decrypt the next record: bad_record_mac.
                    connection.recv(16384)
                    connection.sendall(b"\x15\x03\x01\x00\x02\x02\x14")
                else:
                    connection.sendall(b"\x15\x03\x01\x00\x02\x02\x0a")
            except (OSError, TimeoutError):
                pass
PY
        ;;
    ticketbleed|ticketbleed-patched)
        exec python3 - "${profile}" "$workdir/cert.pem" "$workdir/key.pem" <<'PY'
import socket
import ssl
import sys

vulnerable = sys.argv[1] == "ticketbleed"
marker = bytes.fromhex("cafebabedeadbeef0123456789abcdef")

# Full TLS 1.2 handshakes get a real RFC 5077 ticket from OpenSSL.
context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
context.maximum_version = ssl.TLSVersion.TLSv1_2
context.load_cert_chain(sys.argv[2], sys.argv[3])

def handshake_record(message):
    return b"\x16\x03\x03" + len(message).to_bytes(2, "big") + message

def server_hello():
    # A vulnerable F5 BIG-IP echoes 32 bytes: the marker plus 16 bytes of memory.
    session_id = marker + (b"\x77" * 16 if vulnerable else b"")
    body = b"\x03\x03" + (b"\x00" * 32) + bytes([len(session_id)]) + session_id + b"\xc0\x2f\x00"
    message = b"\x02" + len(body).to_bytes(3, "big") + body
    return handshake_record(message)

with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as server:
    server.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    server.bind(("0.0.0.0", 443))
    server.listen()
    while True:
        connection, _ = server.accept()
        with connection:
            connection.settimeout(3)
            try:
                hello = connection.recv(16384, socket.MSG_PEEK)
                if marker in hello:
                    # The resumption ClientHello carrying the ticket.
                    connection.recv(16384)
                    connection.sendall(server_hello())
                else:
                    with context.wrap_socket(connection, server_side=True) as tls:
                        tls.recv(1)
            except (OSError, TimeoutError, ssl.SSLError):
                pass
PY
        ;;
    robot|robot-patched)
        openssl x509 -in "$workdir/cert.pem" -outform DER -out "$workdir/cert.der"
        exec python3 - "$workdir/cert.der" "$workdir/key.pem" "${profile}" <<'PY'
import socket
import subprocess
import sys

cert = open(sys.argv[1], "rb").read()
key = sys.argv[2]
vulnerable = sys.argv[3] == "robot"

def handshake(kind, body=b""):
    return bytes([kind]) + len(body).to_bytes(3, "big") + body

def handshake_record(messages):
    payload = b"".join(messages)
    return b"\x16\x03\x01" + len(payload).to_bytes(2, "big") + payload

def server_messages():
    hello_body = b"\x03\x01" + (b"\xaa" * 32) + b"\x00\x00\x2f\x00"
    cert_body = (3 + len(cert)).to_bytes(3, "big") + len(cert).to_bytes(3, "big") + cert
    return handshake_record((handshake(0x02, hello_body), handshake(0x0b, cert_body), handshake(0x0e)))

def read_record(connection):
    data = b""
    while len(data) < 5 or len(data) < 5 + int.from_bytes(data[3:5], "big"):
        chunk = connection.recv(16384)
        if not chunk:
            break
        data += chunk
    return data

def decrypt(ciphertext):
    # Raw RSA decryption: the fixture inspects the PKCS#1 block like a TLS
    # server before it derives the premaster secret.
    result = subprocess.run(
        ["openssl", "pkeyutl", "-decrypt", "-inkey", key, "-pkeyopt", "rsa_padding_mode:none"],
        input=ciphertext, capture_output=True, check=False,
    )
    return result.stdout

def alert_code(client_data):
    # A patched server answers every ClientKeyExchange identically.
    if not vulnerable:
        return 0x28
    ciphertext = client_data[11:11 + int.from_bytes(client_data[9:11], "big")]
    block = decrypt(ciphertext)
    # A Bleichenbacher oracle: the alert reveals how far PKCS#1 checks got.
    if block[:2] != b"\x00\x02":
        return 0x33
    if 0 not in block[2:]:
        return 0x32
    separator = block.index(0, 2)
    if separator < 10 or len(block) - separator - 1 != 48:
        return 0x2f
    return 0x14

with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as server:
    server.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    server.bind(("0.0.0.0", 443))
    server.listen()
    while True:
        connection, _ = server.accept()
        with connection:
            connection.settimeout(4)
            try:
                read_record(connection)
                connection.sendall(server_messages())
                code = alert_code(read_record(connection))
                connection.sendall(bytes.fromhex(f"150301000202{code:02x}"))
            except (OSError, TimeoutError):
                pass
PY
        ;;
    fallback|fallback-patched)
        exec python3 - "${profile}" <<'PY'
import socket
import sys

patched = sys.argv[1] == "fallback-patched"

def server_hello(client_data):
    # Minimal TLS 1.2 ServerHello accepted by the raw protocol probes.
    version = client_data[9:11] if len(client_data) >= 11 else b"\x03\x03"
    body = version + (b"\xaa" * 32) + b"\x00\xc0\x2f\x00\x00\x00"
    message = b"\x02" + len(body).to_bytes(3, "big") + body
    return b"\x16\x03\x03" + len(message).to_bytes(2, "big") + message

def response(client_data):
    has_scsv = b"\x56\x00" in client_data
    if patched and has_scsv:
        return b"\x15\x03\x03\x00\x02\x02\x56"
    return server_hello(client_data)

with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as server:
    server.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    server.bind(("0.0.0.0", 443))
    server.listen()
    while True:
        connection, _ = server.accept()
        with connection:
            connection.settimeout(3)
            try:
                client_data = connection.recv(16384)
                connection.sendall(response(client_data))
            except (OSError, TimeoutError):
                pass
PY
        ;;
    renegotiation-insecure|renegotiation-secure)
        exec python3 - "${profile}" <<'PY'
import socket
import sys

secure = sys.argv[1] == "renegotiation-secure"

def server_hello(with_extension):
    extensions = b"\xff\x01\x00\x01\x00" if with_extension else b""
    body = b"\x03\x03" + (b"\xbb" * 32) + b"\x00\xc0\x2f\x00" + len(extensions).to_bytes(2, "big") + extensions
    message = b"\x02" + len(body).to_bytes(3, "big") + body
    return b"\x16\x03\x03" + len(message).to_bytes(2, "big") + message

with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as server:
    server.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    server.bind(("0.0.0.0", 14456))
    server.listen()
    while True:
        connection, _ = server.accept()
        with connection:
            connection.settimeout(3)
            try:
                client_data = connection.recv(16384)
                has_extension = b"\xff\x01" in client_data
                if secure and not has_extension:
                    connection.sendall(b"\x15\x03\x03\x00\x02\x02\x28")
                else:
                    connection.sendall(server_hello(secure))
            except (OSError, TimeoutError):
                pass
PY
        ;;
    starttls-injection|starttls-injection-patched)
        exec python3 - "${profile}" "$workdir/cert.pem" "$workdir/key.pem" <<'PY'
import socket
import ssl
import sys
import threading

patched = sys.argv[1] == "starttls-injection-patched"
context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
context.load_cert_chain(sys.argv[2], sys.argv[3])

def serve(port, greeting, capability, starttls_ok, injected_reply):
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as server:
        server.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        server.bind(("0.0.0.0", port))
        server.listen()
        while True:
            connection, _ = server.accept()
            with connection:
                connection.settimeout(3)
                try:
                    connection.sendall(greeting)
                    connection.recv(4096)
                    connection.sendall(capability)
                    # STARTTLS and the command pipelined behind it, in one read.
                    connection.recv(4096)
                    connection.sendall(starttls_ok)
                    with context.wrap_socket(connection, server_side=True) as tls:
                        # CVE-2011-0411: the vulnerable server kept the
                        # plaintext command and answers it inside TLS.
                        if not patched:
                            tls.sendall(injected_reply)
                        tls.recv(1)
                except (OSError, TimeoutError, ssl.SSLError):
                    pass

threads = [
    (25252, b"220 fixture ESMTP\r\n", b"250-fixture\r\n250 STARTTLS\r\n", b"220 Ready\r\n", b"250 OK\r\n"),
    (21432, b"* OK IMAP4rev1 fixture\r\n", b"* CAPABILITY IMAP4rev1 STARTTLS\r\na001 OK\r\n", b"a002 OK Begin TLS\r\n", b"a003 OK LOGIN\r\n"),
    (21110, b"+OK POP3 fixture\r\n", b"+OK CAPA\r\nSTLS\r\n.\r\n", b"+OK Begin TLS\r\n", b"+OK USER\r\n"),
]

for args in threads:
    threading.Thread(target=serve, args=args, daemon=True).start()
threading.Event().wait()
PY
        ;;
    poodle|poodle-patched)
        exec python3 - "${profile}" <<'PY'
import socket
import sys

patched = sys.argv[1] == "poodle-patched"

def response():
    if patched:
        return b"\x15\x03\x03\x00\x02\x02\x46"
    body = b"\x03\x00" + (b"\xaa" * 32) + b"\x00\x00\x2f\x00\x00\x00"
    message = b"\x02" + len(body).to_bytes(3, "big") + body
    return b"\x16\x03\x00" + len(message).to_bytes(2, "big") + message

with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as server:
    server.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    server.bind(("0.0.0.0", 14443))
    server.listen()
    while True:
        connection, _ = server.accept()
        with connection:
            connection.settimeout(3)
            try:
                connection.recv(16384)
                connection.sendall(response())
            except (OSError, TimeoutError):
                pass
PY
        ;;
    poodle-variant-vulnerable|poodle-variant-patched)
        exec python3 - "${profile}" "$workdir/cert.pem" "$workdir/key.pem" <<'PY'
import select
import socket
import subprocess
import sys
import time

profile, cert_file, key_file = sys.argv[1:]
patched = profile == "poodle-variant-patched"
backend = subprocess.Popen(
    [
        "openssl", "s_server", "-quiet", "-www", "-accept", "14458",
        "-cert", cert_file, "-key", key_file, "-tls1_2",
        "-cipher", "AES128-SHA:@SECLEVEL=0",
    ],
    stdout=subprocess.DEVNULL,
    stderr=subprocess.DEVNULL,
)

ALERT = b"\x15\x03\x03\x00\x02\x02\x15"

def should_alert(payload):
    # The scanner's crafted records use a 16-byte MAC at offsets 32..48.
    # Zombie uses the zero-MAC record; Golden uses valid 0x06 padding.
    return payload[32:48] == b"\x00" * 16 or payload[-7:] == b"\x06" * 7

def handle(client):
    upstream = None
    try:
        upstream = socket.create_connection(("127.0.0.1", 14458), 3)
        client.settimeout(3)
        upstream.settimeout(3)
        pending = b""
        sockets = [client, upstream]
        while sockets:
            readable, _, _ = select.select(sockets, [], [], 3)
            if not readable:
                return
            for source in readable:
                data = source.recv(16384)
                if not data:
                    return
                if source is upstream:
                    client.sendall(data)
                    continue
                pending += data
                while len(pending) >= 5:
                    length = int.from_bytes(pending[3:5], "big")
                    if len(pending) < 5 + length:
                        break
                    record, pending = pending[:5 + length], pending[5 + length:]
                    if record[0] != 0x17:
                        upstream.sendall(record)
                        continue
                    if patched or should_alert(record[5:]):
                        client.sendall(ALERT)
                    return
    except OSError:
        return
    finally:
        for connection in (client, upstream):
            if connection is not None:
                try:
                    connection.close()
                except OSError:
                    pass

try:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as server:
        server.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        server.bind(("0.0.0.0", 14457))
        server.listen()
        while True:
            client, _ = server.accept()
            handle(client)
finally:
    backend.terminate()
    try:
        backend.wait(timeout=2)
    except subprocess.TimeoutExpired:
        backend.kill()
PY
        ;;
    grease-intolerant|grease-tolerant)
        openssl s_server -quiet -www -accept 14454 \
            -cert "$workdir/cert.pem" -key "$workdir/key.pem" \
            -tls1_2 -cipher 'DEFAULT:@SECLEVEL=0' >/dev/null 2>&1 &
        backend_pid=$!
        trap 'kill "$backend_pid" 2>/dev/null || true' EXIT
        exec python3 - "${profile}" <<'PY'
import socket
import sys
import threading

intolerant = sys.argv[1] == "grease-intolerant"
GREASE = tuple(bytes.fromhex(f"{value:04x}") for value in (
    0x0A0A, 0x1A1A, 0x2A2A, 0x3A3A, 0x4A4A, 0x5A5A, 0x6A6A, 0x7A7A,
    0x8A8A, 0x9A9A, 0xAAAA, 0xBABA, 0xCACA, 0xDADA, 0xEAEA, 0xFAFA,
))
ALERT = b"\x15\x03\x03\x00\x02\x02\x46"  # illegal_parameter

def synthetic_server_hello():
    body = b"\x03\x03" + (b"\xaa" * 32) + b"\x00\xc0\x2f\x00\x00\x00"
    message = b"\x02" + len(body).to_bytes(3, "big") + body
    return b"\x16\x03\x03" + len(message).to_bytes(2, "big") + message

def recv_exact(connection, size):
    data = b""
    while len(data) < size:
        chunk = connection.recv(size - len(data))
        if not chunk:
            return None
        data += chunk
    return data

def relay(source, destination):
    try:
        while True:
            data = source.recv(16384)
            if not data:
                break
            destination.sendall(data)
    except OSError:
        pass
    finally:
        try:
            destination.shutdown(socket.SHUT_WR)
        except OSError:
            pass

def handle(client):
    with client:
        client.settimeout(5)
        try:
            header = recv_exact(client, 5)
            if header is None:
                return
            length = int.from_bytes(header[3:5], "big")
            body = recv_exact(client, length)
            if body is None:
                return
            first_record = header + body
            if intolerant and any(marker in first_record for marker in GREASE):
                client.sendall(ALERT)
                return
            if not intolerant and any(marker in first_record for marker in GREASE):
                # OpenSSL's TLS 1.2 parser rejects the combined synthetic
                # extension probe. Keep this control honest: the fixture
                # answers with the smallest valid ServerHello instead of
                # attributing GREASE tolerance to the OpenSSL backend.
                client.sendall(synthetic_server_hello())
                return

            backend = socket.create_connection(("127.0.0.1", 14454), 5)
            with backend:
                backend.sendall(first_record)
                upstream = threading.Thread(target=relay, args=(client, backend), daemon=True)
                downstream = threading.Thread(target=relay, args=(backend, client), daemon=True)
                upstream.start()
                downstream.start()
                upstream.join()
                downstream.join()
        except (OSError, TimeoutError):
            return

with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as server:
    server.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    server.bind(("0.0.0.0", 14453))
    server.listen()
    while True:
        connection, _ = server.accept()
        threading.Thread(target=handle, args=(connection,), daemon=True).start()
PY
        ;;
    weak-ciphers)
        exec python3 - <<'PY'
import socket

# Synthetic wire-level fixture for legacy cipher detectors. It accepts only
# the registered RC4, NULL, RSA_EXPORT, and DH_EXPORT IDs; every other probe
# receives an alert. No certificate or application handshake is attempted.
WEAK = tuple(bytes.fromhex(value) for value in (
    # RC4
    "0005", "0004", "c011", "c007", "c00c", "c002", "c016", "0018",
    # NULL
    "0001", "0002", "003b", "c006", "c010", "c001", "c00b", "c015",
    # FREAK RSA_EXPORT
    "0003", "0006", "0008", "0062", "0064", "0060", "0061",
    # LOGJAM DH_EXPORT
    "0014", "0011", "0063", "0065",
))

ALERT = b"\x15\x03\x03\x00\x02\x02\x28"

def response(client_hello):
    if not any(cipher in client_hello for cipher in WEAK):
        return ALERT
    body = b"\x03\x03" + (b"\x00" * 32) + b"\x00" + b"\x00\x0a" + b"\x00"
    handshake = b"\x02" + len(body).to_bytes(3, "big") + body
    return b"\x16\x03\x03" + len(handshake).to_bytes(2, "big") + handshake

with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as server:
    server.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    server.bind(("0.0.0.0", 443))
    server.listen()
    while True:
        connection, _ = server.accept()
        with connection:
            connection.settimeout(3)
            try:
                client_hello = connection.recv(16384)
                connection.sendall(response(client_hello))
            except OSError:
                pass
PY
        ;;
    *)
        echo "unknown fixture profile: $profile" >&2
        exit 2
        ;;
esac
