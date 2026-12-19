"""A stand-in hub for scripts/agent-smoke.sh: answers every request with 418 over TLS.

    python3 -I scripts/agent-smoke-hub.py <port> <certificate> <key>
"""

import socket
import ssl
import sys


def read_request(tls):
    data = b""
    while b"\r\n\r\n" not in data:
        chunk = tls.recv(65536)
        if not chunk:
            return
        data += chunk
    head, _, body = data.partition(b"\r\n\r\n")
    length = 0
    for line in head.split(b"\r\n")[1:]:
        name, _, value = line.partition(b":")
        if name.strip().lower() == b"content-length":
            length = int(value)
    # Read the whole body: closing with unread bytes resets the connection.
    while len(body) < length:
        chunk = tls.recv(65536)
        if not chunk:
            return
        body += chunk


def main():
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.load_cert_chain(sys.argv[2], sys.argv[3])
    server = socket.create_server(("127.0.0.1", int(sys.argv[1])))
    while True:
        connection, _ = server.accept()
        try:
            with context.wrap_socket(connection, server_side=True) as tls:
                read_request(tls)
                body = b'{"error":"smoke"}'
                tls.sendall(
                    b"HTTP/1.1 418 I'm a teapot\r\nContent-Type: application/json\r\n"
                    b"Content-Length: %d\r\nConnection: close\r\n\r\n%s" % (len(body), body)
                )
        except (OSError, ssl.SSLError) as error:
            print(f"hub: {error}", file=sys.stderr)


main()
