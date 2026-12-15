import socket
import struct
from .errors import ProtocolError

def send_frame(sock: socket.socket, payload: bytes) -> None:
    """
    Send a length-prefixed frame over a TCP socket.

    Frame format:
        4-byte big-endian payload length
        payload bytes
    """
    if not isinstance(payload, bytes):
        raise TypeError("Payload must be bytes")

    if len(payload) > 0xFFFFFFFF:
        raise ValueError("Payload is too large")

    header = struct.pack("!I", len(payload))

    sock.sendall(header + payload)


def _recv_exact(sock: socket.socket, num_bytes: int) -> bytes:
    """
    Receive exactly num_bytes from a socket.

    Raises ConnectionError if the connection closes
    before all requested bytes are received.
    """
    data = bytearray()

    while len(data) < num_bytes:
        chunk = sock.recv(num_bytes - len(data))

        if not chunk:
            raise ProtocolError("Connection closed before frame was complete")

        data.extend(chunk)

    return bytes(data)


def recv_frame(sock: socket.socket) -> bytes:
    """
    Receive a length-prefixed frame.

    Frame format:
        4-byte big-endian payload length
        payload bytes
    """
    header = _recv_exact(sock, 4)

    payload_length = struct.unpack("!I", header)[0]

    payload = _recv_exact(sock, payload_length)

    return payload
class SecureServer:
    """TCP server for the Secure Communication Suite."""

    def __init__(self, host: str, port: int, user_store, keystore) -> None:
        """Initialize the server configuration and dependencies."""
        self.host = host
        self.port = port
        self.user_store = user_store
        self.keystore = keystore
        self.server_socket = None

    def serve_forever(self) -> None:
        """Start the TCP server and accept incoming client connections."""

        self.server_socket = socket.socket(
        socket.AF_INET,
        socket.SOCK_STREAM
        )

        self.server_socket.setsockopt(
        socket.SOL_SOCKET,
        socket.SO_REUSEADDR,
        1
        )

        self.server_socket.bind((self.host, self.port))
        self.server_socket.listen()

        try:
            while True:
                client_socket, client_address = self.server_socket.accept()

                try:
                    self._handle_client(client_socket)
                except Exception:
                    client_socket.close()
                    raise

        finally:
            self.server_socket.close()

    def _handle_client(self, client_socket: socket.socket) -> None:
        """Handle one connected client."""

        try:
            # Step 1: Receive client's public key
            client_public_key = recv_frame(client_socket)

            # Step 2: Send server's public key
            server_public_key = self.keystore.export_public_key("server")
            send_frame(client_socket, server_public_key)

            # Handshake continuation will be implemented next.

        finally:
            client_socket.close()