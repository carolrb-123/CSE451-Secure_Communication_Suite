"""End-to-end tests for the authenticated secure communication flow."""

import hashlib
import threading
import time

import pytest

from securecomm import network as network_module
from securecomm.authentication import UserStore
from securecomm.errors import ProtocolError
from securecomm.key_management import KeyStore
from securecomm.network import SecureClient, SecureServer
from securecomm.public_key import generate_keypair


@pytest.fixture
def secure_connection(tmp_path):
    """Start a trusted local server and prepare an authenticated test client."""
    server_store = KeyStore(
        str(tmp_path / "server-keystore.json"),
        "ServerMasterPassword123!",
    )
    client_store = KeyStore(
        str(tmp_path / "client-keystore.json"),
        "ClientMasterPassword123!",
    )

    server_public_key = server_store.generate_and_store_keypair("server")
    client_public_key = client_store.generate_and_store_keypair("alice")

    server_store.import_peer_public_key("alice", client_public_key)
    server_store.trust_peer(
        "alice",
        server_store.get_peer_fingerprint("alice"),
    )
    client_store.import_peer_public_key("server", server_public_key)
    client_store.trust_peer(
        "server",
        client_store.get_peer_fingerprint("server"),
    )

    user_store = UserStore(str(tmp_path / "users.json"))
    user_store.register("alice", "StrongPassword123!")

    server = SecureServer(
        "127.0.0.1",
        0,
        user_store,
        server_store,
        str(tmp_path / "received"),
    )
    server_errors = []

    def run_server():
        try:
            server.serve_forever()
        except Exception as exc:
            server_errors.append(exc)

    server_thread = threading.Thread(target=run_server, daemon=True)
    server_thread.start()

    deadline = time.monotonic() + 5
    port = None
    while time.monotonic() < deadline:
        if server_errors:
            break
        if server.server_socket is not None:
            try:
                port = server.server_socket.getsockname()[1]
            except OSError:
                pass
            if port:
                break
        time.sleep(0.01)

    if not port:
        server.stop()
        server_thread.join(timeout=5)
        pytest.fail(f"Secure server did not start: {server_errors!r}")

    client = SecureClient("127.0.0.1", port, client_store)
    try:
        yield client, user_store, server_store
    finally:
        client.close()
        server.stop()
        server_thread.join(timeout=5)
        assert not server_thread.is_alive(), "Secure server did not stop"
        assert not server_errors, f"Secure server failed: {server_errors!r}"


def test_authenticated_client_exchanges_encrypted_message(secure_connection):
    client, user_store, _ = secure_connection

    token = client.connect("alice", "StrongPassword123!")

    assert token
    assert user_store.validate_token(token) == "alice"
    assert client.send_message("Integration test message") == {
        "message": "Integration test message"
    }
    assert user_store.validate_token(token) == "alice"


def test_rsa_authenticated_handshake_establishes_aes_session(secure_connection):
    client, user_store, _ = secure_connection

    token = client.connect("alice", "StrongPassword123!")

    assert client.session_key is not None
    assert len(client.session_key) == 32
    assert client.token == token
    assert user_store.validate_token(token) == "alice"


def test_server_handles_multiple_authenticated_clients_concurrently(
    secure_connection,
):
    first_client, _, _ = secure_connection
    first_client.connect("alice", "StrongPassword123!")

    second_client = SecureClient(
        first_client.host,
        first_client.port,
        first_client.keystore,
    )
    second_connected = threading.Event()
    connection_errors = []

    def connect_second_client():
        try:
            second_client.connect("alice", "StrongPassword123!")
        except Exception as exc:
            connection_errors.append(exc)
        finally:
            second_connected.set()

    connection_thread = threading.Thread(
        target=connect_second_client,
        daemon=True,
    )
    connection_thread.start()

    try:
        if not second_connected.wait(timeout=5):
            pytest.fail("Second client could not connect while first was active")
        if connection_errors:
            raise connection_errors[0]

        assert first_client.send_message("Message from first client") == {
            "message": "Message from first client"
        }
        assert second_client.send_message("Message from second client") == {
            "message": "Message from second client"
        }
    finally:
        first_client.close()
        second_connected.wait(timeout=5)
        second_client.close()
        connection_thread.join(timeout=5)
        assert not connection_thread.is_alive()


def test_authenticated_client_transfers_file_with_sha256(secure_connection, tmp_path):
    client, _, _ = secure_connection
    client.connect("alice", "StrongPassword123!")

    content = bytes(range(256)) * 513
    source = tmp_path / "payload.bin"
    source.write_bytes(content)

    result = client.send_file(str(source))
    received = tmp_path / "received" / source.name

    assert result == {
        "status": "ok",
        "filename": source.name,
        "size": len(content),
        "sha256": hashlib.sha256(content).hexdigest(),
    }
    assert received.read_bytes() == content


def test_corrupted_encrypted_file_chunk_is_rejected(secure_connection, tmp_path, monkeypatch):
    client, _, _ = secure_connection
    client.connect("alice", "StrongPassword123!")
    source = tmp_path / "corrupted.bin"
    source.write_bytes(b"file content that must remain authenticated")

    original_send_frame = network_module.send_frame
    client_socket = client.sock
    client_frame_count = 0

    def corrupt_first_chunk(sock, payload):
        nonlocal client_frame_count
        if sock is client_socket:
            client_frame_count += 1
            if client_frame_count == 2:
                damaged_payload = bytearray(payload)
                damaged_payload[-1] ^= 1
                payload = bytes(damaged_payload)
        original_send_frame(sock, payload)

    monkeypatch.setattr(network_module, "send_frame", corrupt_first_chunk)

    with pytest.raises((ProtocolError, OSError)):
        client.send_file(str(source))

    assert not (tmp_path / "received" / source.name).exists()
    assert not (tmp_path / "received" / f"{source.name}.part").exists()


def test_reordered_encrypted_file_chunks_are_rejected(secure_connection, tmp_path, monkeypatch):
    client, _, _ = secure_connection
    client.connect("alice", "StrongPassword123!")
    source = tmp_path / "reordered.bin"
    source.write_bytes(b"A" * 65536 + b"B" * 1024)

    original_send_frame = network_module.send_frame
    client_socket = client.sock
    client_frame_count = 0
    first_chunk = []

    def reverse_first_two_chunks(sock, payload):
        nonlocal client_frame_count
        if sock is not client_socket:
            original_send_frame(sock, payload)
            return

        client_frame_count += 1
        if client_frame_count == 2:
            first_chunk.append(payload)
            return
        if client_frame_count == 3:
            original_send_frame(sock, payload)
            original_send_frame(sock, first_chunk.pop())
            return

        original_send_frame(sock, payload)

    monkeypatch.setattr(network_module, "send_frame", reverse_first_two_chunks)

    with pytest.raises(ProtocolError, match="Connection closed"):
        client.send_file(str(source))

    assert not (tmp_path / "received" / source.name).exists()
    assert not (tmp_path / "received" / f"{source.name}.part").exists()


def test_client_logout_invalidates_server_session(secure_connection):
    client, user_store, _ = secure_connection
    token = client.connect("alice", "StrongPassword123!")

    assert user_store.validate_token(token) == "alice"

    client.close()

    deadline = time.monotonic() + 2
    while user_store.validate_token(token) is not None:
        if time.monotonic() >= deadline:
            pytest.fail("Server did not invalidate the logged-out session")
        time.sleep(0.01)


def test_server_rejects_wrong_password_without_creating_session(secure_connection):
    client, user_store, _ = secure_connection

    with pytest.raises(ProtocolError, match="Connection closed"):
        client.connect("alice", "WrongPassword123!")

    assert client.token is None
    assert user_store._sessions == {}


@pytest.mark.parametrize(
    ("expired_field", "elapsed"),
    [
        ("last_activity", 16 * 60),
        ("created_at", 9 * 60 * 60),
    ],
)
def test_server_rejects_expired_session(secure_connection, expired_field, elapsed):
    client, user_store, _ = secure_connection
    token = client.connect("alice", "StrongPassword123!")
    token_hash = hashlib.sha256(token.encode("utf-8")).hexdigest()
    user_store._sessions[token_hash][expired_field] -= elapsed

    with pytest.raises(ProtocolError, match="Connection closed"):
        client.send_message("This session should have expired")

    assert user_store.validate_token(token) is None


def test_client_rejects_replaced_server_key(secure_connection):
    client, _, _ = secure_connection
    _, replacement_public_key = generate_keypair()
    client.keystore.import_peer_public_key("server", replacement_public_key)

    assert not client.keystore.is_peer_trusted("server")

    with pytest.raises(ProtocolError, match="not trusted"):
        client.connect("alice", "StrongPassword123!")


def test_server_rejects_replaced_client_key(secure_connection):
    client, _, server_store = secure_connection
    _, replacement_public_key = generate_keypair()
    server_store.import_peer_public_key("alice", replacement_public_key)

    assert not server_store.is_peer_trusted("alice")

    with pytest.raises(ProtocolError, match="Connection closed"):
        client.connect("alice", "StrongPassword123!")
