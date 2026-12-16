"""Parse GnuPG colon output and judge secret keys."""

from __future__ import annotations

import re
import stat
from dataclasses import dataclass, field
from datetime import UTC, datetime
from pathlib import Path

from .access import path_has_extra_acl
from .model import Check, Status

_RSA = 1
_ELGAMAL = 16
_DSA = 17
_KNOWN_MODERN = {18, 19, 22}
_ALGO_NAMES = {_RSA: "RSA", _ELGAMAL: "ElGamal", _DSA: "DSA", 18: "ECDH", 19: "ECDSA", 22: "EdDSA"}
_KNOWN_FILES = {
    "pubring.kbx",
    "pubring.gpg",
    "trustdb.gpg",
    "secring.gpg",
    "tofu.db",
    "random_seed",
    "gpg.conf",
    "gpg-agent.conf",
    "dirmngr.conf",
    "common.conf",
    "gpg-v21-migrated",
}
_KNOWN_DIRS = {"private-keys-v1.d", "openpgp-revocs.d", "crls.d", "public-keys.d"}
_HASH_NAMES = {1: "MD5", 2: "SHA-1"}
_CIPHER_NAMES = {1: "IDEA", 2: "3DES", 3: "CAST5", 4: "Blowfish"}
_HASH_LINE = re.compile(r"pref-hash-algos:\s*([0-9 ]+)")
_CIPHER_LINE = re.compile(r"pref-sym-algos:\s*([0-9 ]+)")
_KEYID_LINE = re.compile(r"^\s*keyid:\s*([0-9A-Fa-f]+)")


@dataclass
class Component:
    """One primary key or subkey from colon output."""

    kind: str
    validity: str
    length: int
    algo: int
    keyid: str
    created: int | None
    expires: int | None
    ownertrust: str
    capabilities: str
    curve: str
    fingerprint: str = ""
    keygrip: str = ""


@dataclass
class Primary:
    """A secret primary key and the records that belong to it."""

    record: Component
    uids: list[str] = field(default_factory=list)
    subkeys: list[Component] = field(default_factory=list)


def parse_secret_keys(text: str) -> list[Primary]:
    """Build secret keys from ``gpg --list-secret-keys --with-colons`` output."""
    keys: list[Primary] = []
    current: Primary | None = None
    current_component: Component | None = None
    for raw in text.splitlines():
        parts = raw.split(":")
        kind = parts[0] if parts else ""
        if kind in {"sec", "pub"}:
            component = _component(parts)
            current = Primary(record=component)
            current_component = component
            keys.append(current)
        elif kind in {"ssb", "sub"} and current is not None:
            component = _component(parts)
            current.subkeys.append(component)
            current_component = component
        elif kind == "uid" and current is not None:
            uid = _field(parts, 9)
            if uid:
                current.uids.append(uid)
        elif kind == "fpr" and current_component is not None:
            current_component.fingerprint = _field(parts, 9)
        elif kind == "grp" and current_component is not None:
            current_component.keygrip = _field(parts, 9)
    return keys


def gpg_checks(
    keys: list[Primary],
    gnupg_home: Path,
    *,
    now: int,
    expiry_days: int,
    public: list[Primary] | None = None,
    preferences: dict[str, tuple[frozenset[int], frozenset[int]]] | None = None,
    revocation_paths: tuple[Path, ...] = (),
) -> list[Check]:
    """Return GPG findings for parsed keys and the keyring directory."""
    others = _public_only(keys, public or [])
    checks: list[Check] = []
    checks.extend(_directory_checks(gnupg_home))
    checks.extend(_permission_checks(gnupg_home))
    checks.extend(_orphaned_checks(gnupg_home, keys))
    if not keys and not others:
        checks.append(_check("gpg.empty", Status.PASS, "No secret keys in the keyring", "The keyring has no secret keys to judge.", "Create a key only when you need one."))
        return checks
    if not keys:
        checks.append(_check("gpg.empty", Status.PASS, "No secret keys in the keyring", "The keyring has no secret keys to judge.", "Public keys are still inspected."))
    combined = [*keys, *others]
    checks.extend(_algorithm_checks(combined, preferences or {}))
    checks.extend(_lifetime_checks(keys, now=now, expiry_days=expiry_days, open_ended=True))
    checks.extend(_lifetime_checks(others, now=now, expiry_days=expiry_days, open_ended=False))
    checks.extend(_trust_checks(keys, owned=True))
    checks.extend(_trust_checks(others, owned=False))
    checks.extend(_revocation_checks(keys, gnupg_home, revocation_paths))
    checks.extend(_duplicate_checks(combined))
    return checks


def parse_preference_packets(text: str) -> dict[str, tuple[frozenset[int], frozenset[int]]]:
    """Map a key id to the hash and cipher ids advertised on its signatures."""
    current = ""
    hashes: set[int] = set()
    ciphers: set[int] = set()
    found: dict[str, tuple[frozenset[int], frozenset[int]]] = {}

    def store() -> None:
        """Save the preference set for the key currently being read."""
        if current:
            found[current] = (frozenset(hashes), frozenset(ciphers))

    for line in text.splitlines():
        keyid = _KEYID_LINE.match(line)
        if keyid:
            store()
            current = keyid.group(1).upper()
            hashes = set()
            ciphers = set()
            continue
        hashed = _HASH_LINE.search(line)
        if hashed and current:
            hashes.update(int(part) for part in hashed.group(1).split())
        ciphered = _CIPHER_LINE.search(line)
        if ciphered and current:
            ciphers.update(int(part) for part in ciphered.group(1).split())
    store()
    return found


def list_secret_argv(gpg: str, gnupg_home: Path) -> list[str]:
    """Build a read-only secret-key listing command."""
    return [
        gpg,
        "--batch",
        "--no-tty",
        "--no-options",
        "--no-auto-check-trustdb",
        "--lock-never",
        "--homedir",
        str(gnupg_home),
        "--with-colons",
        "--with-subkey-fingerprint",
        "--with-keygrip",
        "--list-secret-keys",
    ]


def list_public_argv(gpg: str, gnupg_home: Path) -> list[str]:
    """Build a read-only public-key listing command."""
    argv = list_secret_argv(gpg, gnupg_home)
    argv[-1] = "--list-keys"
    return argv


def list_export_argv(gpg: str, gnupg_home: Path) -> list[str]:
    """Build a read-only ASCII-armored public-key export command."""
    return [
        gpg,
        "--batch",
        "--no-tty",
        "--no-options",
        "--no-auto-check-trustdb",
        "--lock-never",
        "--homedir",
        str(gnupg_home),
        "--armor",
        "--export-options",
        "export-minimal",
        "--export",
    ]


def list_packets_argv(gpg: str) -> list[str]:
    """Build a command that reads an exported public key from stdin."""
    return [gpg, "--batch", "--no-tty", "--list-packets"]


def _component(parts: list[str]) -> Component:
    return Component(
        kind=parts[0],
        validity=_field(parts, 1),
        length=_integer(_field(parts, 2)),
        algo=_integer(_field(parts, 3)),
        keyid=_field(parts, 4),
        created=_optional_int(_field(parts, 5)),
        expires=_optional_int(_field(parts, 6)),
        ownertrust=_field(parts, 8),
        capabilities=_field(parts, 11).lower(),
        curve=_field(parts, 16),
    )


def _directory_checks(gnupg_home: Path) -> list[Check]:
    if not gnupg_home.exists():
        return [
            _check(
                "gpg.directory",
                Status.WARN,
                "GPG home directory is missing",
                "GnuPG stores keys under this directory.",
                "Run gpg once so it creates the directory with mode 0700, or point GNUPGHOME at an existing keyring.",
                subject=str(gnupg_home),
            )
        ]
    checks = [_mode_check("gpg.directory", gnupg_home, "Keyring directory permissions", directory=True)]
    for name in ("private-keys-v1.d", "openpgp-revocs.d"):
        path = gnupg_home / name
        if path.is_dir():
            checks.append(_mode_check("gpg.directory", path, f"{name} permissions", directory=True))
    return checks


def _permission_checks(gnupg_home: Path) -> list[Check]:
    private_dir = gnupg_home / "private-keys-v1.d"
    files = [path for path in _files(private_dir) if path.is_file()]
    legacy = gnupg_home / "secring.gpg"
    if legacy.is_file():
        files.append(legacy)
    if not files:
        return []
    bad = [path for path in files if _mode(path) != 0o600]
    exposed = [path for path in files if _mode(path) == 0o600 and path_has_extra_acl(path)]
    if not bad and not exposed:
        return [_check("gpg.permissions", Status.PASS, "Private key permissions", "Every private key file is mode 0600.", "Keep private key files readable only by your user.")]
    findings = [
        _check(
            "gpg.permissions",
            Status.FAIL,
            f"Private key permissions ({_mode(path):04o})",
            "Other users on this machine can read a private key file.",
            "Change the file to mode 0600. Move it out of any shared or backup directory.",
            subject=path.name,
        )
        for path in bad
    ]
    findings.extend(
        _check(
            "gpg.acl",
            Status.FAIL,
            "Access control list exposes a private key",
            "The Unix mode is 0600, but an access control entry grants someone else access.",
            "Remove the extra access control entry. The owner mode bits should be the only access.",
            subject=path.name,
        )
        for path in exposed
    )
    return findings


def _orphaned_checks(gnupg_home: Path, keys: list[Primary]) -> list[Check]:
    if not gnupg_home.is_dir():
        return []
    grips = {item.keygrip for key in keys for item in [key.record, *key.subkeys] if item.keygrip}
    checks: list[Check] = []
    private_dir = gnupg_home / "private-keys-v1.d"
    for path in _files(private_dir):
        if path.suffix != ".key":
            continue
        if path.stem not in grips:
            checks.append(
                _check(
                    "gpg.orphaned",
                    Status.WARN,
                    "Orphaned private key material",
                    "This private key file does not belong to a key still in the keyring.",
                    "Confirm the file is an old backup, then store it offline or remove it yourself. This tool will not delete it.",
                    subject=path.name,
                )
            )
    for path in _files(gnupg_home):
        if not path.is_file() or path.name in _KNOWN_FILES or path.name.startswith("S."):
            continue
        if path.suffix in {".gpg", ".kbx", ".asc", ".key", ".rev"}:
            checks.append(
                _check(
                    "gpg.orphaned",
                    Status.WARN,
                    "Orphaned key material",
                    "This file sits in the GPG home and is not one of GnuPG's standard keyring files.",
                    "Move unexpected key files out of the GPG home after you have identified them.",
                    subject=path.name,
                )
            )
    return checks


def _algorithm_checks(keys: list[Primary], preferences: dict[str, tuple[frozenset[int], frozenset[int]]]) -> list[Check]:
    findings: list[Check] = []
    for key, component in _members(keys):
        name = _ALGO_NAMES.get(component.algo, f"algorithm {component.algo}")
        subject = _describe(key, component)
        if component.algo in {_DSA, _ELGAMAL}:
            findings.append(
                _check(
                    "gpg.algorithms",
                    Status.FAIL,
                    f"Legacy {name} key",
                    f"{name} is obsolete for new keys.",
                    "Replace this key with Ed25519 or RSA of at least 3072 bits.",
                    subject=subject,
                )
            )
        elif component.algo == _RSA and component.length < 2048:
            findings.append(
                _check(
                    "gpg.algorithms",
                    Status.FAIL,
                    f"RSA key is {component.length} bits",
                    "RSA keys shorter than 2048 bits are too weak to keep using.",
                    "Retire this key and create a longer replacement.",
                    subject=subject,
                )
            )
        elif component.algo == _RSA and component.length < 3072:
            findings.append(
                _check(
                    "gpg.algorithms",
                    Status.WARN,
                    f"RSA key is {component.length} bits",
                    "2048-bit RSA still verifies, but new keys should be longer.",
                    "Plan a replacement key of at least 3072 bits, or use Ed25519.",
                    subject=subject,
                )
            )
        elif component.algo not in _KNOWN_MODERN and component.algo != _RSA:
            findings.append(
                _check(
                    "gpg.algorithms",
                    Status.WARN,
                    f"Unrecognised {name} key",
                    "This public-key algorithm is not one this tool treats as modern.",
                    "Confirm the algorithm is one you intend to trust.",
                    subject=subject,
                )
            )
    findings.extend(_preference_checks(keys, preferences))
    if findings:
        return findings
    return [
        _check(
            "gpg.algorithms",
            Status.PASS,
            "No weak key algorithms detected",
            "Secret keys use RSA of at least 3072 bits, or an elliptic curve, and their preferences avoid MD5, SHA-1, and legacy ciphers.",
            "Keep new keys on Ed25519 or RSA of at least 3072 bits, with SHA-256 or stronger and AES.",
        )
    ]


def _preference_checks(keys: list[Primary], preferences: dict[str, tuple[frozenset[int], frozenset[int]]]) -> list[Check]:
    findings: list[Check] = []
    for key, component in _members(keys):
        hashes, ciphers = _prefs_for(component, preferences)
        subject = _describe(key, component)
        for algo, name in _HASH_NAMES.items():
            if algo not in hashes:
                continue
            status = Status.FAIL if algo == 1 else Status.WARN
            findings.append(
                _check(
                    "gpg.algorithms",
                    status,
                    f"{name} is a preferred hash",
                    f"This key advertises {name} to anyone who encrypts or verifies with it.",
                    "Remove the legacy hash from the key preferences and prefer SHA-256 or stronger.",
                    subject=subject,
                )
            )
        for algo, name in _CIPHER_NAMES.items():
            if algo not in ciphers:
                continue
            findings.append(
                _check(
                    "gpg.algorithms",
                    Status.WARN,
                    f"{name} is a preferred cipher",
                    f"This key advertises {name} as an acceptable cipher.",
                    "Remove the legacy cipher from the key preferences and prefer AES.",
                    subject=subject,
                )
            )
    return findings


def _prefs_for(component: Component, preferences: dict[str, tuple[frozenset[int], frozenset[int]]]) -> tuple[frozenset[int], frozenset[int]]:
    for key in (component.keyid.upper(), component.fingerprint.upper()[-16:] if component.fingerprint else ""):
        if key and key in preferences:
            return preferences[key]
    return frozenset(), frozenset()


def _lifetime_checks(keys: list[Primary], *, now: int, expiry_days: int, open_ended: bool) -> list[Check]:
    checks: list[Check] = []
    for key in keys:
        checks.extend(_one_lifetime(key, key.record, primary=True, now=now, expiry_days=expiry_days, open_ended=open_ended))
        for subkey in key.subkeys:
            checks.extend(_one_lifetime(key, subkey, primary=False, now=now, expiry_days=expiry_days, open_ended=open_ended))
    return checks


def _one_lifetime(key: Primary, component: Component, *, primary: bool, now: int, expiry_days: int, open_ended: bool) -> list[Check]:
    validity = component.validity[:1]
    subject = _describe(key, component)
    role = _role(component, primary=primary)
    if validity == "r":
        return [
            _check(
                "gpg.revoked",
                Status.WARN,
                f"Revoked {role}",
                "A revoked key is still in the secret keyring.",
                "Stop using this key. Keep its revocation certificate with your offline backups.",
                subject=subject,
            )
        ]
    if validity == "i":
        return [
            _check(
                "gpg.invalid",
                Status.FAIL,
                f"Invalid {role}",
                "GnuPG marks this key as not valid.",
                "Inspect the key with gpg and retire it if you cannot explain the status.",
                subject=subject,
            )
        ]
    if validity == "d":
        return [
            _check(
                "gpg.disabled",
                Status.WARN,
                f"Disabled {role}",
                "GnuPG will not use a disabled key, but the private material is still stored.",
                "Delete the key only after you have confirmed you have a replacement.",
                subject=subject,
            )
        ]
    if component.expires is None:
        if open_ended and _signs(component):
            return [
                _check(
                    "gpg.no-expiry",
                    Status.WARN,
                    "Signing key does not expire",
                    "A signing key with no expiry stays valid until it is revoked.",
                    "Set an expiry date so a lost key stops being trusted on its own.",
                    subject=subject,
                )
            ]
        return []
    if component.expires <= now or validity == "e":
        label = "Expired encryption subkey" if (not primary and "e" in component.capabilities) else f"Expired {role}"
        return [
            _check(
                "gpg.expired",
                Status.FAIL,
                label,
                "An expired key cannot be used for new signatures or messages.",
                "Extend the expiry only if you still trust the key, or replace it.",
                subject=subject,
            )
        ]
    window = expiry_days * 86400
    if window > 0 and component.expires - now <= window:
        days = max(1, (component.expires - now + 86399) // 86400)
        unit = "day" if days == 1 else "days"
        return [
            _check(
                "gpg.expiring",
                Status.WARN,
                f"{role.capitalize()} expires in {days} {unit}",
                "The key will stop working soon.",
                "Extend the expiry before that date, and publish the updated key to the people who use it.",
                subject=subject,
            )
        ]
    return []


def _trust_checks(keys: list[Primary], *, owned: bool) -> list[Check]:
    checks: list[Check] = []
    for key in keys:
        trust = key.record.ownertrust[:1]
        subject = _describe(key, key.record)
        if not owned:
            if trust == "u":
                checks.append(
                    _check(
                        "gpg.trust",
                        Status.WARN,
                        "Ownertrust is ultimate on a public key",
                        "Ultimate ownertrust is for a key whose secret half you hold.",
                        "Set this key to full trust only when you have verified the owner. Do not mark it ultimate.",
                        subject=subject,
                    )
                )
            continue
        if trust in {"m", "n", "q", "-"}:
            checks.append(
                _check(
                    "gpg.trust",
                    Status.WARN,
                    "Ownertrust is not ultimate",
                    "Your own secret key should be ultimate ownertrust.",
                    "Set ownertrust to ultimate for a key you created. Do not mark someone else's key ultimate.",
                    subject=subject,
                )
            )
        for uid in key.uids:
            if key.record.validity[:1] == "m":
                checks.append(
                    _check(
                        "gpg.trust",
                        Status.WARN,
                        "User ID trust is only marginal",
                        "Marginal trust is weak for an identity on your own key.",
                        "Review the signatures on this user ID.",
                        subject=f"{uid} — {_subject(key.record)}",
                    )
                )
                break
    return checks


def _revocation_checks(keys: list[Primary], gnupg_home: Path, revocation_paths: tuple[Path, ...]) -> list[Check]:
    checks: list[Check] = []
    missing = False
    offline = _offline_revocations(revocation_paths)
    for key in keys:
        fingerprint = key.record.fingerprint.upper()
        if not fingerprint:
            continue
        local = gnupg_home / "openpgp-revocs.d" / f"{fingerprint}.rev"
        if local.is_file() and local.stat().st_size > 0:
            continue
        if _matches_revocation(fingerprint, offline, only_key=len(keys) == 1 and len(offline) == 1):
            continue
        missing = True
        checks.append(
            _check(
                "gpg.revocation",
                Status.WARN,
                "Missing revocation certificate",
                "Without a revocation certificate you cannot retire this key if it is lost or copied.",
                "Generate a revocation certificate and store it offline, away from the private key.",
                subject=_describe(key, key.record),
            )
        )
    if not missing and any(key.record.fingerprint for key in keys):
        checks.append(
            _check(
                "gpg.revocation",
                Status.PASS,
                "Revocation certificates are present",
                "Each secret primary key has a non-empty revocation certificate in the GnuPG home or in a directory passed with --revocation-cert.",
                "Keep those certificates offline.",
            )
        )
    return checks


def _offline_revocations(paths: tuple[Path, ...]) -> list[Path]:
    found: list[Path] = []
    for path in paths:
        if path.is_file() and path.stat().st_size > 0:
            found.append(path)
        elif path.is_dir():
            found.extend(child for child in path.iterdir() if child.is_file() and child.suffix.lower() == ".rev" and child.stat().st_size > 0)
    return found


def _matches_revocation(fingerprint: str, paths: list[Path], *, only_key: bool) -> bool:
    if only_key and len(paths) == 1:
        return True
    needle = fingerprint.lower()
    return any(needle in path.name.lower() for path in paths)


def _public_only(secret: list[Primary], public: list[Primary]) -> list[Primary]:
    owned = {key.record.fingerprint.upper() for key in secret if key.record.fingerprint}
    return [key for key in public if key.record.fingerprint.upper() not in owned]


def _signs(component: Component) -> bool:
    return "s" in component.capabilities or "c" in component.capabilities


def _duplicate_checks(keys: list[Primary]) -> list[Check]:
    grouped: dict[str, list[str]] = {}
    checks: list[Check] = []
    for key in keys:
        tag = f"{_subject(key.record)} ({_algo_name(key.record)})"
        for uid in key.uids:
            email = _email(uid)
            if not email:
                continue
            tags = grouped.setdefault(email, [])
            if tag not in tags:
                tags.append(tag)
    for email, tags in grouped.items():
        if len(tags) < 2:
            continue
        checks.append(
            _check(
                "gpg.duplicate",
                Status.WARN,
                "Duplicate identity",
                "The same email address is on more than one secret key.",
                "Keep one key for that address and revoke the one you no longer use.",
                subject=f"{email} — {', '.join(tags)}",
            )
        )
    if not checks:
        checks.append(_check("gpg.duplicate", Status.PASS, "No duplicate identities", "Each email address belongs to one secret key.", "Avoid creating a second key for an address you already use."))
    return checks


def _members(keys: list[Primary]) -> list[tuple[Primary, Component]]:
    members: list[tuple[Primary, Component]] = []
    for key in keys:
        members.append((key, key.record))
        members.extend((key, subkey) for subkey in key.subkeys)
    return members


def _role(component: Component, *, primary: bool) -> str:
    if "e" in component.capabilities and "s" not in component.capabilities and "c" not in component.capabilities:
        return "encryption subkey" if not primary else "encryption key"
    if "s" in component.capabilities or "c" in component.capabilities:
        return "signing key" if primary else "signing subkey"
    return "key" if primary else "subkey"


def _subject(component: Component) -> str:
    if component.fingerprint:
        return component.fingerprint[-16:]
    return component.keyid


def _describe(key: Primary, component: Component) -> str:
    """Identify a key by its long id, user id, algorithm, and creation date."""
    identity = key.uids[0] if key.uids else "no user id"
    detail = f"{identity}, {_algo_name(component)}"
    created = _created(component)
    if created:
        detail = f"{detail}, created {created}"
    keyid = _subject(component)
    if component is not key.record:
        keyid = f"{keyid} subkey of {_subject(key.record)}"
    return f"{keyid} — {detail}"


def _algo_name(component: Component) -> str:
    if component.curve:
        return component.curve
    if component.algo == _RSA and component.length:
        return f"RSA {component.length}"
    return _ALGO_NAMES.get(component.algo, f"algorithm {component.algo}")


def _created(component: Component) -> str:
    if not component.created:
        return ""
    return datetime.fromtimestamp(component.created, UTC).date().isoformat()


def _email(uid: str) -> str:
    start = uid.rfind("<")
    end = uid.rfind(">")
    if start == -1 or end <= start:
        return ""
    return uid[start + 1 : end].strip().lower()


def _mode_check(check_id: str, path: Path, label: str, *, directory: bool) -> Check:
    expected = 0o700 if directory else 0o600
    mode = _mode(path)
    shown = f"{mode:04o}"
    if mode == expected and path_has_extra_acl(path):
        return _check(
            check_id,
            Status.FAIL,
            f"Access control list exposes {label.lower()}",
            "The Unix mode is restrictive, but an access control entry grants someone else access.",
            "Remove the extra access control entry.",
            subject=str(path),
        )
    if mode == expected:
        return _check(check_id, Status.PASS, f"{label} ({shown})", "The mode does not grant access to group or other users.", "Leave this mode in place.")
    return _check(
        check_id,
        Status.FAIL,
        f"{label} ({shown})",
        "Group or other users can enter this directory." if directory else "Group or other users can read this file.",
        f"Change the mode to {expected:04o}.",
        subject=str(path),
    )


def _mode(path: Path) -> int:
    return stat.S_IMODE(path.stat().st_mode)


def _files(root: Path) -> list[Path]:
    if not root.is_dir():
        return []
    found: list[Path] = []
    for path in root.iterdir():
        if path.name in _KNOWN_DIRS:
            continue
        try:
            info = path.lstat()
        except OSError:
            continue
        if stat.S_ISSOCK(info.st_mode) or stat.S_ISDIR(info.st_mode):
            continue
        found.append(path)
    return sorted(found)


def _field(parts: list[str], index: int) -> str:
    if index >= len(parts):
        return ""
    return parts[index]


def _integer(value: str) -> int:
    if not value:
        return 0
    try:
        return int(value)
    except ValueError:
        return 0


def _optional_int(value: str) -> int | None:
    if not value or value == "0":
        return None
    try:
        return int(value)
    except ValueError:
        return None


def _check(check_id: str, status: Status, message: str, explanation: str, remediation: str, *, subject: str = "") -> Check:
    return Check(id=check_id, scope="gpg", status=status, message=message, explanation=explanation, remediation=remediation, subject=subject)
