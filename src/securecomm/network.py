import socket
import struct
import hashlib
import hmac
import json
from .block_cipher import encrypt, decrypt, generate_key
from .public_key import sign, verify, wrap_key, unwrap_key
from .errors import ProtocolError, AuthenticationError
from Crypto.PublicKey import RSA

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
def _get_fingerprint(public_pem: bytes) -> str:
    """Return the SHA-256 fingerprint of an RSA public key."""
    public_key = RSA.import_key(public_pem)

    if public_key.has_private():
        raise ProtocolError("Expected a public key, received a private key")

    public_der = public_key.public_key().export_key(format="DER")
    digest = hashlib.sha256(public_der).hexdigest().upper()

    return ":".join(
        digest[i:i + 2] for i in range(0, len(digest), 2)
    )


def _verify_trusted_peer(keystore, peer: str, received_public_pem: bytes) -> bytes:
    """
    Verify that a received public key matches an already trusted peer.

    Returns the trusted public key only after verification.
    """
    try:
        if not keystore.is_peer_trusted(peer):
            raise ProtocolError(f"Peer '{peer}' is not trusted")

        received_fingerprint = _get_fingerprint(received_public_pem)
        trusted_fingerprint = keystore.get_peer_fingerprint(peer)

        if not hmac.compare_digest(
            received_fingerprint,
            trusted_fingerprint.upper()
        ):
            raise ProtocolError(
                f"Public key fingerprint mismatch for peer '{peer}'"
            )

        return keystore.get_peer_public_key(peer)

    except ProtocolError:
        raise
    except Exception as error:
        raise ProtocolError(
            f"Could not verify peer '{peer}': {error}"
        ) from error
class SecureServer:
    def __init__(self, host, port, user_store, keystore):
        self.host = host
        self.port = port
        self.user_store = user_store
        self.keystore = keystore
        self.server_socket = None

    def serve_forever(self):
        self.server_socket = socket.socket(
            socket.AF_INET, socket.SOCK_STREAM
        )
        self.server_socket.setsockopt(
            socket.SOL_SOCKET, socket.SO_REUSEADDR, 1
        )
        self.server_socket.bind((self.host, self.port))
        self.server_socket.listen()

        try:
            while True:
                client_socket, _ = self.server_socket.accept()
                try:
                    self._handle_client(client_socket)
                except Exception:
                    pass
                finally:
                    client_socket.close()
        finally:
            self.server_socket.close()

    def _handle_client(self, client_socket):
        # 1. Receive the client's username and public key.
        hello = json.loads(recv_frame(client_socket).decode("utf-8"))
        username = hello["username"]
        client_public_pem = hello["public_key"].encode("utf-8")

        # 2. Verify the client's previously trusted public key.
        trusted_client_key = _verify_trusted_peer(
            self.keystore, username, client_public_pem
        )

        # 3. Send the server public key.
        server_public_pem = self.keystore.export_public_key("server")
        send_frame(client_socket, server_public_pem)

        # 4. Receive wrapped session key and client signature.
        handshake = json.loads(
            recv_frame(client_socket).decode("utf-8")
        )
        wrapped_key = bytes.fromhex(handshake["wrapped_key"])
        signature = bytes.fromhex(handshake["signature"])

        if not verify(trusted_client_key, wrapped_key, signature):
            raise ProtocolError("Client signature verification failed")

        # 5. Unwrap the session key using the server private key.
        server_private_key = self.keystore.load_key("server")
        session_key = unwrap_key(server_private_key, wrapped_key)

        # 6. Confirm possession of the session key.
        send_frame(client_socket, encrypt(session_key, b"OK"))

        # 7. Receive encrypted login credentials.
        credentials = json.loads(
            decrypt(session_key, recv_frame(client_socket)).decode("utf-8")
        )
        if credentials["username"] != username:
            raise AuthenticationError("Username mismatch")

        token = self.user_store.login(
            credentials["username"],
            credentials["password"]
        )

        send_frame(
            client_socket,
            encrypt(session_key, token.encode("utf-8"))
        )

        # 8. Process authenticated messages.
        while True:
            try:
                request = json.loads(
                    decrypt(session_key, recv_frame(client_socket))
                    .decode("utf-8")
                )
            except ProtocolError:
                break

            action = request.get("action")

            if action == "message":
                response = {"message": request["text"]}

            elif action == "logout":
                self.user_store.logout(token)
                break

            else:
                response = {"error": "Unknown action"}

            send_frame(
                client_socket,
                encrypt(
                    session_key,
                    json.dumps(response).encode("utf-8")
                )
            )

class SecureClient:
    def __init__(self, host, port, keystore):
        self.host = host
        self.port = port
        self.keystore = keystore
        self.sock = None
        self.session_key = None
        self.token = None
        self.username = None

    def connect(self, username, password):
        self.username = username
        self.sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self.sock.connect((self.host, self.port))

        try:
            # 1. Send username and client public key.
            client_public_pem = self.keystore.export_public_key(username)

            hello = {
                "username": username,
                "public_key": client_public_pem.decode("utf-8")
            }
            send_frame(
                self.sock,
                json.dumps(hello).encode("utf-8")
            )

            # 2. Receive and verify server public key.
            server_public_pem = recv_frame(self.sock)
            trusted_server_key = _verify_trusted_peer(
                self.keystore, "server", server_public_pem
            )

            # 3. Generate session key and wrap it for the server.
            self.session_key = generate_key()
            wrapped_key = wrap_key(
            trusted_server_key, self.session_key
            )

            signature = sign(
                self.keystore.load_key(username),
                wrapped_key
            )

            handshake = {
                "wrapped_key": wrapped_key.hex(),
                "signature": signature.hex()
            }
            send_frame(
                self.sock,
                json.dumps(handshake).encode("utf-8")
            )

            # 4. Verify server has the session key.
            response = decrypt(
                self.session_key,
                recv_frame(self.sock)
            )

            if response != b"OK":
                raise ProtocolError("Server handshake failed")

            # 5. Send encrypted login credentials.
            credentials = {
                "username": username,
                "password": password
            }
            send_frame(
                self.sock,
                encrypt(
                    self.session_key,
                    json.dumps(credentials).encode("utf-8")
                )
            )

            # 6. Receive authentication token.
            self.token = decrypt(
                self.session_key,
                recv_frame(self.sock)
            ).decode("utf-8")

            return self.token

        except Exception:
            self.close()
            raise

    def send_message(self, text):
        if not self.session_key or not self.token:
            raise ProtocolError("Client is not authenticated")

        request = {
            "action": "message",
            "text": text
        }

        send_frame(
            self.sock,
            encrypt(
                self.session_key,
                json.dumps(request).encode("utf-8")
            )
        )

        response = json.loads(
            decrypt(
                self.session_key,
                recv_frame(self.sock)
            ).decode("utf-8")
        )

        return response

    def recv_message(self):
        if not self.session_key:
            raise ProtocolError("Client is not connected")

        return json.loads(
            decrypt(
                self.session_key,
                recv_frame(self.sock)
            ).decode("utf-8")
        )

    def send_file(self, path):
        raise NotImplementedError(
            "File transfer will be implemented in the next step."
        )

    def close(self):
        if self.sock:
            try:
                if self.session_key and self.token:
                    request = {"action": "logout"}
                    send_frame(
                        self.sock,
                        encrypt(
                            self.session_key,
                            json.dumps(request).encode("utf-8")
                        )
                    )
            except Exception:
                pass
            finally:
                self.sock.close()
                self.sock = None

        self.session_key = None
        self.token = None
