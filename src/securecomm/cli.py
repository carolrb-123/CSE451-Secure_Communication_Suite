"""Command-line interface for Secure Communication Suite."""

import argparse
from getpass import getpass
from pathlib import Path

from .block_cipher import (
    decrypt_file,
    encrypt_file,
    generate_key
)
from .errors import SecureCommError
from .hashing import sha256_file


KEYSTORE_DIR = Path("keystore")
KEYSTORE_PATH = KEYSTORE_DIR / "keystore.db"
USER_DB_PATH = Path("users.json")


def open_keystore():
    """Open or create the encrypted local key store."""

    from .key_management import KeyStore

    KEYSTORE_DIR.mkdir(
        parents=True,
        exist_ok=True
    )

    password = getpass(
        "Keystore master password: "
    )

    return KeyStore(
        str(KEYSTORE_PATH),
        password
    )


def create_parser():
    """Create CLI argument parser."""

    parser = argparse.ArgumentParser(
        prog="securecomm",
        description="Secure Communication Suite"
    )

    sub = parser.add_subparsers(
        dest="command",
        required=True
    )

    # Key generation
    p = sub.add_parser(
        "keygen",
        help="Generate an AES key"
    )
    p.add_argument("--name", required=True)

    # Encryption and decryption
    for name in ("encrypt", "decrypt"):
        p = sub.add_parser(name)

        p.add_argument(
            "--key-name",
            required=True
        )

        p.add_argument(
            "--in",
            dest="in_path",
            required=True
        )

        p.add_argument(
            "--out",
            dest="out_path",
            required=True
        )

    # Hashing
    p = sub.add_parser(
        "hash",
        help="Calculate file SHA-256 digest"
    )

    p.add_argument(
        "--in",
        dest="in_path",
        required=True
    )

    # Registration
    p = sub.add_parser(
        "register",
        help="Register a user and create RSA keys"
    )

    p.add_argument(
        "--user",
        required=True
    )

    # Peer trust
    p = sub.add_parser(
        "trust",
        help="Import and verify a peer key (prompts for missing values)"
    )

    p.add_argument("--peer")
    p.add_argument("--public-key")
    p.add_argument(
        "--fingerprint",
        help="Expected fingerprint verified with the peer over a separate channel",
    )

    # Server
    p = sub.add_parser(
        "serve",
        help="Start secure server"
    )

    p.add_argument(
        "--host",
        default="0.0.0.0"
    )

    p.add_argument(
        "--port",
        type=int,
        required=True
    )

    # Client
    p = sub.add_parser(
        "connect",
        help="Connect to secure server"
    )

    p.add_argument("--host", required=True)
    p.add_argument("--port", type=int, required=True)
    p.add_argument("--user", required=True)

    return parser


def _register(username, keystore):
    """Register user and generate RSA key pair."""

    from .authentication import UserStore

    password = getpass(
        "Choose password (at least 15 characters): "
    )

    confirmation = getpass(
        "Confirm password: "
    )

    if password != confirmation:
        raise ValueError("Passwords do not match")

    users = UserStore(str(USER_DB_PATH))
    users.register(username, password)

    public_pem = keystore.generate_and_store_keypair(
        username
    )

    public_file = KEYSTORE_DIR / f"{username}.public.pem"
    public_file.write_bytes(public_pem)

    print(f"Registered user: {username}")
    print(f"Public key saved to: {public_file}")


def _trust(args, keystore):
    """Import and trust a peer public key."""

    peer = args.peer or input("Peer name: ").strip()
    if not peer:
        raise ValueError("Peer name cannot be empty")

    public_key_path = args.public_key or input(
        "Path to peer public key PEM: "
    ).strip()
    if not public_key_path:
        raise ValueError("Public key path cannot be empty")

    public_pem = Path(public_key_path).read_bytes()

    keystore.import_peer_public_key(
        peer,
        public_pem
    )

    actual = keystore.get_peer_fingerprint(
        peer
    )

    print("Imported fingerprint:", actual)
    expected_fingerprint = args.fingerprint
    if expected_fingerprint is None:
        print(
            "Verify this fingerprint with the peer over a separate trusted channel."
        )
        expected_fingerprint = input(
            "Verified SHA-256 fingerprint: "
        ).strip()
    if not expected_fingerprint:
        raise ValueError("Fingerprint cannot be empty")

    keystore.trust_peer(
        peer,
        expected_fingerprint
    )

    print(f"Peer {peer!r} trusted successfully.")


def _serve(args, keystore):
    """Start the secure server."""

    from .authentication import UserStore
    from .network import SecureServer

    if "server" not in keystore.list_keys():

        public_pem = keystore.generate_and_store_keypair(
            "server"
        )

        public_file = KEYSTORE_DIR / "server.public.pem"
        public_file.write_bytes(public_pem)

        print(
            f"Server public key saved to: {public_file}"
        )

        print(
            "Distribute this public key securely."
        )

    users = UserStore(str(USER_DB_PATH))

    server = SecureServer(
        args.host,
        args.port,
        users,
        keystore
    )

    server.serve_forever()


def _connect(args, keystore):
    """Connect to server and provide interactive messaging."""

    from .network import SecureClient

    client = SecureClient(
        args.host,
        args.port,
        keystore
    )

    password = getpass(
        f"Password for {args.user}: "
    )

    try:
        client.connect(
            args.user,
            password
        )

        print("Authenticated successfully.")
        print("Enter messages to send.")
        print("Use /file PATH to send a file.")
        print("Use /quit to disconnect.")

        while True:

            try:
                line = input("> ").strip()

            except (EOFError, KeyboardInterrupt):
                print()
                break

            if not line:
                continue

            if line == "/quit":
                break

            if line.startswith("/file "):

                path = line[6:].strip().strip('"')

                result = client.send_file(path)

                print(
                    f"Sent {result['filename']} "
                    f"({result['size']} bytes)."
                )

                print("SHA-256 integrity verified.")

            else:
                response = client.send_message(line)

                print(
                    response.get("message", response)
                )

    finally:
        client.close()


def main():
    """Execute selected CLI command."""

    parser = create_parser()
    args = parser.parse_args()

    try:

        # Hash does not require a keystore.
        if args.command == "hash":
            digest = sha256_file(args.in_path)
            print(digest.hex())
            return

        keystore = open_keystore()

        if args.command == "keygen":

            keystore.store_key(
                args.name,
                generate_key()
            )

            print(
                f"AES key {args.name!r} generated and stored."
            )

        elif args.command == "encrypt":

            key = keystore.load_key(args.key_name)

            encrypt_file(
                key,
                args.in_path,
                args.out_path
            )

            print("File encrypted successfully.")

        elif args.command == "decrypt":

            key = keystore.load_key(args.key_name)

            decrypt_file(
                key,
                args.in_path,
                args.out_path
            )

            print("File decrypted successfully.")

        elif args.command == "register":
            _register(args.user, keystore)

        elif args.command == "trust":
            _trust(args, keystore)

        elif args.command == "serve":
            _serve(args, keystore)

        elif args.command == "connect":
            _connect(args, keystore)

    except (
        SecureCommError,
        OSError,
        ValueError,
        KeyError
    ) as exc:

        parser.error(str(exc))


if __name__ == "__main__":
    main()