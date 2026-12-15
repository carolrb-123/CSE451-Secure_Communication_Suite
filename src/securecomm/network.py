"""Secure TCP communication for Secure Communication Suite."""

import hmac
import json
import os
import socket
import struct
import threading
from pathlib import Path

from Crypto.PublicKey import RSA

from .block_cipher import decrypt, encrypt, generate_key
from .errors import AuthenticationError, ProtocolError
from .hashing import sha256, sha256_file
from .public_key import sign, verify, wrap_key, unwrap_key


MAX_FRAME = 100 * 1024 * 1024
CHUNK_SIZE = 64 * 1024


def send_frame(sock: socket.socket, payload: bytes) -> None:
    """Send a 4-byte big-endian length-prefixed TCP frame."""
    if not isinstance(payload, bytes):
        raise TypeError("Payload must be bytes")

    if len(payload) > 0xFFFFFFFF:
        raise ValueError("Payload is too large")

    sock.sendall(struct.pack("!I", len(payload)) + payload)


def _recv_exact(sock, size):
    """Receive exactly the requested number of bytes."""
    data = bytearray()

    while len(data) < size:
        part = sock.recv(size - len(data))

        if not part:
            raise ProtocolError(
                "Connection closed before frame was complete"
            )

        data.extend(part)

    return bytes(data)


def recv_frame(sock):
    """Receive one length-prefixed TCP frame."""
    size = struct.unpack("!I", _recv_exact(sock, 4))[0]

    if size > MAX_FRAME:
        raise ProtocolError("Frame exceeds maximum size")

    return _recv_exact(sock, size)


def _fingerprint(pem: bytes) -> str:
    """Calculate the SHA-256 fingerprint of an RSA public key."""
    key = RSA.import_key(pem)

    if key.has_private():
        raise ProtocolError(
            "Expected public key, received private key"
        )

    digest = sha256(
        key.public_key().export_key(format="DER")
    ).hex().upper()

    return ":".join(
        digest[i:i + 2]
        for i in range(0, len(digest), 2)
    )


def _verify_trusted_peer(keystore, peer, received_pem):
    """Verify received public key against a previously trusted key."""
    try:
        if not keystore.is_peer_trusted(peer):
            raise ProtocolError(
                f"Peer {peer!r} is not trusted"
            )

        received = _fingerprint(received_pem)
        expected = keystore.get_peer_fingerprint(peer).upper()

        if not hmac.compare_digest(received, expected):
            raise ProtocolError(
                f"Fingerprint mismatch for peer {peer!r}"
            )

        return keystore.get_peer_public_key(peer)

    except ProtocolError:
        raise

    except Exception as exc:
        raise ProtocolError(
            f"Could not verify peer {peer!r}: {exc}"
        ) from exc


def _pack(obj):
    return json.dumps(
        obj,
        separators=(",", ":")
    ).encode("utf-8")


class SecureServer:
    """Server for authenticated and encrypted communication."""

    def __init__(
        self,
        host,
        port,
        user_store,
        keystore,
        receive_dir="received_files"
    ):
        self.host = host
        self.port = port
        self.user_store = user_store
        self.keystore = keystore
        self.receive_dir = Path(receive_dir)
        self.server_socket = None
        self._running = False
        self._client_lock = threading.Lock()
        self._client_connections: set[socket.socket] = set()
        self._client_threads: set[threading.Thread] = set()

    def serve_forever(self):
        """Start accepting client connections."""

        if "server" not in self.keystore.list_keys():
            self.keystore.generate_and_store_keypair("server")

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
        self._running = True

        print(
            f"SecureComm listening on {self.host}:{self.port}"
        )

        try:
            while self._running:
                try:
                    conn, address = self.server_socket.accept()
                except OSError:
                    if not self._running:
                        break
                    raise

                if not self._running:
                    conn.close()
                    break

                client_thread = threading.Thread(
                    target=self._handle_connection,
                    args=(conn, address),
                    daemon=True,
                )
                try:
                    with self._client_lock:
                        self._client_connections.add(conn)
                        self._client_threads.add(client_thread)
                        client_thread.start()
                except Exception:
                    with self._client_lock:
                        self._client_connections.discard(conn)
                        self._client_threads.discard(client_thread)
                    conn.close()
                    raise

        finally:
            self._running = False
            if self.server_socket is not None:
                self.server_socket.close()
            self.server_socket = None
            self._close_client_connections()
            with self._client_lock:
                client_threads = tuple(self._client_threads)
            for client_thread in client_threads:
                client_thread.join()

    def stop(self):
        """Stop the listening server."""
        self._running = False

        if self.server_socket:
            self.server_socket.close()

        self._close_client_connections()

    def _close_client_connections(self):
        with self._client_lock:
            connections = tuple(self._client_connections)

        for conn in connections:
            try:
                conn.shutdown(socket.SHUT_RDWR)
            except OSError:
                pass

    def _handle_connection(self, conn, address):
        try:
            self._handle_client(conn)
        except Exception as exc:
            print(f"Rejected connection from {address}: {exc}")
        finally:
            try:
                conn.close()
            finally:
                with self._client_lock:
                    self._client_connections.discard(conn)
                    self._client_threads.discard(
                        threading.current_thread()
                    )

    def _handle_client(self, conn):
        """Perform handshake, authentication and session handling."""

        # 1. Receive client identity and public key.
        hello = json.loads(
            recv_frame(conn).decode("utf-8")
        )

        username = hello["username"]
        client_pem = hello["public_key"].encode("utf-8")

        # 2. Verify the client's trusted public key.
        trusted_client = _verify_trusted_peer(
            self.keystore,
            username,
            client_pem
        )

        # 3. Send server public key.
        server_pem = self.keystore.export_public_key("server")
        send_frame(conn, server_pem)

        # 4. Receive session key and client signature.
        handshake = json.loads(
            recv_frame(conn).decode("utf-8")
        )

        wrapped = bytes.fromhex(handshake["wrapped_key"])
        signature = bytes.fromhex(handshake["signature"])

        if not verify(trusted_client, wrapped, signature):
            raise ProtocolError(
                "Client signature verification failed"
            )

        # 5. Unwrap session key.
        server_private = self.keystore.load_key("server")
        session_key = unwrap_key(server_private, wrapped)

        # 6. Confirm possession of session key.
        send_frame(
            conn,
            encrypt(session_key, b"OK")
        )

        # 7. Receive encrypted login credentials.
        credentials = json.loads(
            decrypt(
                session_key,
                recv_frame(conn)
            ).decode("utf-8")
        )

        if credentials.get("username") != username:
            raise AuthenticationError("Username mismatch")

        token = self.user_store.login(
            username,
            credentials["password"]
        )

        send_frame(
            conn,
            encrypt(session_key, token.encode("utf-8"))
        )

        # 8. Start authenticated session.
        self._session_loop(
            conn,
            username,
            token,
            session_key
        )

    def _session_loop(self, conn, username, token, key):
        """Handle encrypted messages and file transfers."""

        self.receive_dir.mkdir(
            parents=True,
            exist_ok=True
        )

        while True:
            try:
                request = json.loads(
                    decrypt(
                        key,
                        recv_frame(conn)
                    ).decode("utf-8")
                )

            except (
                ProtocolError,
                ValueError,
                UnicodeDecodeError
            ):
                break

            if self.user_store.validate_token(token) != username:
                raise AuthenticationError(
                    "Session expired or invalid"
                )

            action = request.get("action")

            if action == "message":
                response = {
                    "message": request.get("text", "")
                }

            elif action == "file_start":
                response = self._receive_file(
                    conn,
                    key,
                    request
                )

            elif action == "logout":
                self.user_store.logout(token)
                break

            else:
                response = {
                    "error": "Unknown action"
                }

            send_frame(
                conn,
                encrypt(key, _pack(response))
            )

    def _receive_file(self, conn, key, request):
        """Receive a file and verify its SHA-256 digest."""

        filename = Path(
            request.get("filename", "")
        ).name

        if not filename or filename in {".", ".."}:
            raise ProtocolError("Invalid filename")

        target = self.receive_dir / filename

        temporary = target.with_name(
            target.name + ".part"
        )

        total = 0

        try:
            with temporary.open("wb") as output:

                while True:
                    block = decrypt(
                        key,
                        recv_frame(conn)
                    )

                    if block.startswith(b"CHUNK:"):
                        data = block[6:]
                        total += len(data)

                        if total > 1024 * 1024 * 1024:
                            raise ProtocolError(
                                "File exceeds 1 GB limit"
                            )

                        output.write(data)

                    elif block.startswith(b"END:"):
                        expected = block[4:].decode("ascii")
                        break

                    else:
                        raise ProtocolError(
                            "Invalid file-transfer frame"
                        )

            actual = sha256_file(str(temporary)).hex()

            if not hmac.compare_digest(actual, expected):
                raise ProtocolError(
                    "File integrity verification failed"
                )

            os.replace(temporary, target)

            return {
                "status": "ok",
                "filename": filename,
                "size": total,
                "sha256": actual
            }

        except Exception:
            temporary.unlink(missing_ok=True)
            raise


class SecureClient:
    """Client for authenticated encrypted communication."""

    def __init__(self, host, port, keystore):
        self.host = host
        self.port = port
        self.keystore = keystore

        self.sock = None
        self.session_key = None
        self.token = None
        self.username = None

    def connect(self, username, password):
        """Connect, perform handshake and authenticate."""

        if self.sock is not None:
            raise ProtocolError("Already connected")

        self.username = username

        self.sock = socket.socket(
            socket.AF_INET,
            socket.SOCK_STREAM
        )

        try:
            self.sock.connect((self.host, self.port))

            # 1. Send client identity and public key.
            client_pem = self.keystore.export_public_key(username)

            send_frame(
                self.sock,
                _pack({
                    "username": username,
                    "public_key": client_pem.decode("utf-8")
                })
            )

            # 2. Receive and verify server public key.
            server_pem = recv_frame(self.sock)

            trusted_server = _verify_trusted_peer(
                self.keystore,
                "server",
                server_pem
            )

            # 3. Generate session key and wrap it.
            self.session_key = generate_key()

            wrapped = wrap_key(
                trusted_server,
                self.session_key
            )

            signature = sign(
                self.keystore.load_key(username),
                wrapped
            )

            send_frame(
                self.sock,
                _pack({
                    "wrapped_key": wrapped.hex(),
                    "signature": signature.hex()
                })
            )

            # 4. Verify server's possession of session key.
            response = decrypt(
                self.session_key,
                recv_frame(self.sock)
            )

            if response != b"OK":
                raise ProtocolError(
                    "Server handshake failed"
                )

            # 5. Send encrypted credentials.
            send_frame(
                self.sock,
                encrypt(
                    self.session_key,
                    _pack({
                        "username": username,
                        "password": password
                    })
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

    def _require_auth(self):
        if (
            self.sock is None
            or self.session_key is None
            or self.token is None
        ):
            raise ProtocolError(
                "Client is not authenticated"
            )

    def send_message(self, text):
        """Send an encrypted message and receive its response."""

        self._require_auth()

        send_frame(
            self.sock,
            encrypt(
                self.session_key,
                _pack({
                    "action": "message",
                    "text": str(text)
                })
            )
        )

        return json.loads(
            decrypt(
                self.session_key,
                recv_frame(self.sock)
            ).decode("utf-8")
        )

    def recv_message(self):
        """Receive an encrypted server message."""

        self._require_auth()

        return json.loads(
            decrypt(
                self.session_key,
                recv_frame(self.sock)
            ).decode("utf-8")
        )

    def send_file(self, path):
        """Send a file encrypted in chunks with SHA-256 verification."""

        self._require_auth()

        source = Path(path)

        if not source.is_file():
            raise FileNotFoundError(source)

        hexdigest = sha256_file(str(source)).hex()
        size = 0

        send_frame(
            self.sock,
            encrypt(
                self.session_key,
                _pack({
                    "action": "file_start",
                    "filename": source.name
                })
            )
        )

        with source.open("rb") as file:

            while True:
                chunk = file.read(CHUNK_SIZE)

                if not chunk:
                    break

                size += len(chunk)

                send_frame(
                    self.sock,
                    encrypt(
                        self.session_key,
                        b"CHUNK:" + chunk
                    )
                )

        send_frame(
            self.sock,
            encrypt(
                self.session_key,
                b"END:" + hexdigest.encode("ascii")
            )
        )

        result = json.loads(
            decrypt(
                self.session_key,
                recv_frame(self.sock)
            ).decode("utf-8")
        )

        if (
            result.get("status") != "ok"
            or result.get("sha256") != hexdigest
        ):
            raise ProtocolError(
                result.get("error", "File transfer failed")
            )

        return result

    def close(self):
        """Logout and close the connection."""

        if self.sock is not None:

            try:
                if (
                    self.session_key is not None
                    and self.token is not None
                ):
                    send_frame(
                        self.sock,
                        encrypt(
                            self.session_key,
                            _pack({"action": "logout"})
                        )
                    )

            except Exception:
                pass

            try:
                self.sock.shutdown(socket.SHUT_RDWR)
            except OSError:
                pass

            self.sock.close()

        self.sock = None
        self.session_key = None
        self.token = None
        self.username = None

    def __enter__(self):
        return self

    def __exit__(self, exc_type, exc, tb):
        self.close()