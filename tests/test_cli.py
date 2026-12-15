import sys

from securecomm import cli
from securecomm.key_management import KeyStore
from securecomm.public_key import generate_keypair


def test_trust_command_prompts_for_peer_key_and_fingerprint(
    tmp_path,
    monkeypatch,
    capsys,
):
    keystore = KeyStore(
        str(tmp_path / "keystore.json"),
        "MasterPassword123!",
    )
    _, public_pem = generate_keypair()
    public_key_path = tmp_path / "bob.public.pem"
    public_key_path.write_bytes(public_pem)
    fingerprint = KeyStore._fingerprint_from_pem(public_pem)
    displayed_fingerprint = ":".join(
        fingerprint[index:index + 2]
        for index in range(0, len(fingerprint), 2)
    )

    answers = iter(
        [
            "bob",
            str(public_key_path),
            displayed_fingerprint,
        ]
    )
    monkeypatch.setattr(cli, "open_keystore", lambda: keystore)
    monkeypatch.setattr(
        sys,
        "argv",
        ["securecomm", "trust"],
    )
    monkeypatch.setattr(
        "builtins.input",
        lambda prompt: next(answers),
    )

    cli.main()

    output = capsys.readouterr().out
    assert displayed_fingerprint in output
    assert "separate trusted channel" in output
    assert keystore.is_peer_trusted("bob")


def test_trust_command_keeps_explicit_arguments_supported():
    args = cli.create_parser().parse_args(
        [
            "trust",
            "--peer",
            "bob",
            "--public-key",
            "bob.public.pem",
            "--fingerprint",
            "00" * 32,
        ]
    )

    assert args.peer == "bob"
    assert args.public_key == "bob.public.pem"
    assert args.fingerprint == "00" * 32
