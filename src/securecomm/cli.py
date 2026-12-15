import argparse

from .hashing import sha256_file
from .block_cipher import generate_key, encrypt_file, decrypt_file
from getpass import getpass
from pathlib import Path
from .errors import SecureCommError


def open_keystore():
    """Open or create the encrypted key store."""
    from .key_management import KeyStore

    store_dir = Path("keystore")
    store_dir.mkdir(exist_ok=True)

    password = getpass("Enter keystore master password: ")

    return KeyStore(
        str(store_dir / "keystore.db"),
        password
    )

def create_parser() -> argparse.ArgumentParser:
    """Create the command-line argument parser."""

    parser = argparse.ArgumentParser(
        prog="securecomm",
        description="Secure Communication Suite"
    )

    subparsers = parser.add_subparsers(
        dest="command",
        required=True
    )

    # 1. Key generation
    keygen = subparsers.add_parser("keygen")
    keygen.add_argument("--name", required=True)

    # 2. File encryption
    encrypt = subparsers.add_parser("encrypt")
    encrypt.add_argument("--key-name", required=True)
    encrypt.add_argument("--in", dest="in_path", required=True)
    encrypt.add_argument("--out", dest="out_path", required=True)

    # 3. File decryption
    decrypt = subparsers.add_parser("decrypt")
    decrypt.add_argument("--key-name", required=True)
    decrypt.add_argument("--in", dest="in_path", required=True)
    decrypt.add_argument("--out", dest="out_path", required=True)

    # 4. File hashing
    hash_parser = subparsers.add_parser("hash")
    hash_parser.add_argument("--in", dest="in_path", required=True)

    # 5. User registration
    register = subparsers.add_parser("register")
    register.add_argument("--user", required=True)

    # 6. Start server
    serve = subparsers.add_parser("serve")
    serve.add_argument("--port", type=int, required=True)

    # 7. Connect to server
    connect = subparsers.add_parser("connect")
    connect.add_argument("--host", required=True)
    connect.add_argument("--port", type=int, required=True)
    connect.add_argument("--user", required=True)

    return parser



def main() -> None:
    """Execute the selected CLI command."""
    parser = create_parser()
    args = parser.parse_args()

    try:
        if args.command == "keygen":
            keystore = open_keystore()
            key = generate_key()

            keystore.store_key(args.name, key)

            print(f"Key '{args.name}' generated and stored successfully.")

        elif args.command == "encrypt":
            keystore = open_keystore()
            key = keystore.load_key(args.key_name)

            encrypt_file(
                key,
                args.in_path,
                args.out_path
            )

            print("File encrypted successfully.")

        elif args.command == "decrypt":
            keystore = open_keystore()
            key = keystore.load_key(args.key_name)

            decrypt_file(
                key,
                args.in_path,
                args.out_path
            )

            print("File decrypted successfully.")

        elif args.command == "hash":
            digest = sha256_file(args.in_path)
            print(digest.hex())

        else:
            parser.error(
                f"Command '{args.command}' is not implemented yet."
            )

    except (SecureCommError, OSError, ValueError) as exc:
        parser.error(str(exc))


if __name__ == "__main__":
    main()
