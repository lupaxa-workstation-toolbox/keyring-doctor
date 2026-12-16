"""GPG colon parsing and key judgements."""

from __future__ import annotations

import os
from pathlib import Path

from lupaxa.keyring_doctor.gpg import gpg_checks, list_export_argv, list_secret_argv, parse_secret_keys


def test_secret_listing_does_not_disable_keyboxd() -> None:
    argv = list_secret_argv("gpg", Path("gnupg"))
    assert "--no-autostart" not in argv
    assert "--lock-never" in argv
    assert "--no-auto-check-trustdb" in argv
    export = list_export_argv("gpg", Path("gnupg"))
    assert "--armor" in export
    assert "--export" in export


NOW = 1_798_185_600
COLON = """
sec:u:255:22:AABBCCDDEEFF0011:1700000000:1800000000::u:::sc:::::ed25519:
fpr:::::::::AAAAAAAABBBBBBBBCCCCCCCCDDDDDDDDEEEEEEEE:
grp:::::::::GRIPPRIMARY:
uid:u::::1700000000::AABBCCDDEEFF0011::Alice <alice@example.com>::sc::::::::
ssb:e:255:18:1122334455667788:1700000000:1600000000:::::e:::::cv25519:
fpr:::::::::FFFFEEEEDDDDCCCCBBBBAAAA9999888877776666:
grp:::::::::GRIPSUB:
"""


def test_expiring_signing_key_and_expired_encryption_subkey(tmp_path: Path) -> None:
    gnupg = _home(tmp_path)
    checks = gpg_checks(parse_secret_keys(COLON), gnupg, now=NOW, expiry_days=30)
    messages = [item.message for item in checks]
    assert "Signing key expires in 21 days" in messages
    expiring = next(item for item in checks if item.message == "Signing key expires in 21 days")
    assert expiring.subject == "DDDDDDDDEEEEEEEE — Alice <alice@example.com>, ed25519, created 2023-11-14"
    expired = next(item for item in checks if item.message == "Expired encryption subkey")
    assert expired.subject == "9999888877776666 subkey of DDDDDDDDEEEEEEEE — Alice <alice@example.com>, cv25519, created 2023-11-14"
    assert "Expired encryption subkey" in messages
    assert "Missing revocation certificate" in messages
    assert "No weak key algorithms detected" in messages
    assert "Keyring directory permissions (0700)" in messages


def test_weak_rsa_duplicate_identity_and_loose_private_key(tmp_path: Path) -> None:
    gnupg = _home(tmp_path)
    private = gnupg / "private-keys-v1.d"
    private.mkdir()
    os.chmod(private, 0o700)
    leaked = private / "DEADBEEF.key"
    leaked.write_text("not-a-key\n", encoding="utf-8")
    # codeql[py/overly-permissive-file]: the test requires a world-readable private key
    os.chmod(leaked, 0o644)
    text = """
sec:m:1024:1:0011223344556677:1700000000:1900000000::m:::sc:
fpr:::::::::001122334455667700112233445566778899AABB:
uid:m::::1700000000::0011223344556677::Ada <ada@example.com>::
sec:u:3072:1:8899AABBCCDDEEFF:1700000000:1900000000::u:::sc:
fpr:::::::::BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB:
uid:u::::1700000000::8899AABBCCDDEEFF::Ada <ada@example.com>::
"""
    checks = gpg_checks(parse_secret_keys(text), gnupg, now=NOW, expiry_days=30)
    messages = [item.message for item in checks]
    assert "RSA key is 1024 bits" in messages
    assert "RSA key is 3072 bits" not in messages
    assert "Duplicate identity" in messages
    duplicate = next(item for item in checks if item.message == "Duplicate identity")
    assert duplicate.subject == "ada@example.com — 445566778899AABB (RSA 1024), BBBBBBBBBBBBBBBB (RSA 3072)"
    assert "Ownertrust is not ultimate" in messages
    assert "Private key permissions (0644)" in messages
    assert "Orphaned private key material" in messages


def _home(tmp_path: Path) -> Path:
    gnupg = tmp_path / ".gnupg"
    gnupg.mkdir()
    os.chmod(gnupg, 0o700)
    return gnupg


def test_public_key_ultimate_trust_and_sha1_preference(tmp_path: Path) -> None:
    gnupg = _home(tmp_path)
    public = """
pub:u:255:22:CCDDEEFF00112233:1700000000:1900000000::u:::sc::ed25519:
fpr:::::::::CCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCC:
uid:u::::1700000000::CCDDEEFF00112233::Bea <bea@example.com>::
"""
    preferences = {"CCDDEEFF00112233": (frozenset({2, 8}), frozenset({2, 9}))}
    checks = gpg_checks([], gnupg, now=NOW, expiry_days=30, public=parse_secret_keys(public), preferences=preferences)
    messages = [item.message for item in checks]
    assert "Ownertrust is ultimate on a public key" in messages
    assert "SHA-1 is a preferred hash" in messages
    assert "3DES is a preferred cipher" in messages
    assert "Signing key does not expire" not in messages
    assert "Missing revocation certificate" not in messages


def test_signing_key_without_expiry_and_offline_revocation(tmp_path: Path) -> None:
    gnupg = _home(tmp_path)
    text = """
sec:u:255:22:AABBCCDDEEFF0011:1700000000:::u:::sc::ed25519:
fpr:::::::::AAAAAAAABBBBBBBBCCCCCCCCDDDDDDDDEEEEEEEE:
uid:u::::1700000000::AABBCCDDEEFF0011::Alice <alice@example.com>::
"""
    offline = tmp_path / "offline.rev"
    offline.write_text("revocation\n", encoding="utf-8")
    checks = gpg_checks(parse_secret_keys(text), gnupg, now=NOW, expiry_days=30, revocation_paths=(offline,))
    messages = [item.message for item in checks]
    assert "Signing key does not expire" in messages
    assert "Missing revocation certificate" not in messages
    assert "Revocation certificates are present" in messages
