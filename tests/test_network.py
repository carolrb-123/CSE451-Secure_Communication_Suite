import socket
import threading
import struct
import pytest

from securecomm.network import send_frame, recv_frame
from securecomm.errors import ProtocolError

def test_send_and_receive_frame():
    sender, receiver = socket.socketpair()

    try:
        message = b"Hello Secure Communication!"

        send_frame(sender, message)
        received = recv_frame(receiver)

        assert received == message

    finally:
        sender.close()
        receiver.close()

def test_empty_frame():
    sender, receiver = socket.socketpair()

    try:
        send_frame(sender, b"")

        assert recv_frame(receiver) == b""

    finally:
        sender.close()
        receiver.close()


def test_multiple_frames():
    sender, receiver = socket.socketpair()

    try:
        messages = [b"First", b"Second", b"Third"]

        for message in messages:
            send_frame(sender, message)

        for message in messages:
            assert recv_frame(receiver) == message

    finally:
        sender.close()
        receiver.close()


def test_fragmented_frame():
    """Verify that recv_frame handles data arriving in small chunks."""

    class ChunkedSocket:
        def __init__(self, data):
            self.data = data

        def recv(self, num_bytes):
            chunk = self.data[:min(num_bytes, 2)]
            self.data = self.data[len(chunk):]
            return chunk

    message = b"Fragmented TCP message"
    frame = struct.pack("!I", len(message)) + message

    fake_socket = ChunkedSocket(frame)

    received = recv_frame(fake_socket)

    assert received == message


def test_connection_closed_mid_frame():
    """Verify that incomplete frames raise ProtocolError."""

    sender, receiver = socket.socketpair()

    try:
        sender.sendall(struct.pack("!I", 5) + b"Hi")
        sender.shutdown(socket.SHUT_WR)

        with pytest.raises(ProtocolError):
            recv_frame(receiver)

    finally:
        sender.close()
        receiver.close()
