"""Inspect age identity files without printing secrets."""

from __future__ import annotations

import hashlib
import re
import stat
from pathlib import Path

from .access import path_has_extra_acl
from .commands import CommandRunner
from .model import Check, Status

_SECRET_LINE = re.compile(r"^AGE-SECRET-KEY-1[A-Z0-9]{20,}$")
_PLUGIN_LINE = re.compile(r"^AGE-PLUGIN-[A-Z0-9]+-1[A-Z0-9]{10,}$")
_BACKUP_NAME = re.compile(r"backup|\.bak$|\.old$|copy", re.IGNORECASE)
_KEY_NAME = re.compile(r"\.(txt|key|age)$", re.IGNORECASE)


def age_directories(home: Path, environ: dict[str, str]) -> tuple[Path, ...]:
    """Return the standard age directories, without duplicates."""
    xdg = environ.get("XDG_CONFIG_HOME", "").strip()
    config = Path(xdg) if xdg else home / ".config"
    found: list[Path] = []
    for path in (config / "age", home / ".age"):
        if path not in found:
            found.append(path)
    return tuple(found)


def age_checks(directories: tuple[Path, ...], runner: CommandRunner, *, timeout: float, identity_paths: tuple[Path, ...] = ()) -> list[Check]:
    """Return findings for age identities stored in the standard directories and any extra paths."""
    identities = _identities(directories)
    identities.extend(_explicit_identities(identity_paths))
    directories = tuple(dict.fromkeys([*directories, *(path for path in identity_paths if path.is_dir())]))
    checks: list[Check] = []
    checks.extend(_missing_paths(identity_paths))
    checks.extend(_directory_checks(directories))
    if not identities:
        checks.append(
            _check(
                "age.empty",
                Status.PASS,
                "No age identities in the standard locations",
                "No AGE-SECRET-KEY or AGE-PLUGIN identity was found in the standard directories.",
                "Pass --identity for a live identity stored somewhere else, or --scan for a backup directory.",
            )
        )
        return checks
    invalid = [item for item in identities if not item.valid]
    valid = [item for item in identities if item.valid]
    if invalid:
        checks.extend(
            _check(
                "age.invalid",
                Status.FAIL,
                "Invalid age identity",
                "The file looks like an age identity but is not a single well-formed secret line.",
                "Replace the file with an identity written by age-keygen. This tool will not rewrite it.",
                subject=str(item.path),
            )
            for item in invalid
        )
    if valid:
        noun = "identity" if len(valid) == 1 else "identities"
        checks.append(
            _check(
                "age.identities",
                Status.PASS,
                f"{len(valid)} valid {noun} discovered",
                "Each counted file has one well-formed age identity.",
                "Keep each identity in its own file, mode 0600.",
            )
        )
    checks.extend(_permission_checks(valid + invalid))
    checks.extend(_duplicate_checks(valid))
    checks.extend(_backup_name_checks(valid))
    checks.extend(_orphaned_checks(directories, {item.path for item in identities}))
    checks.extend(_confirm_with_age(valid, runner, timeout=timeout))
    return checks


class Identity:
    """A file that contains age secret-key text. The secret itself is not stored."""

    def __init__(self, path: Path, *, valid: bool, digest: str, plugin: bool = False) -> None:
        self.path = path
        self.valid = valid
        self.digest = digest
        self.plugin = plugin


def _identities(directories: tuple[Path, ...]) -> list[Identity]:
    found: list[Identity] = []
    for directory in directories:
        if not directory.is_dir():
            continue
        for path in sorted(directory.rglob("*")):
            if not path.is_file() or path.is_symlink():
                continue
            identity = _read_identity(path)
            if identity is not None:
                found.append(identity)
    return found


def _explicit_identities(paths: tuple[Path, ...]) -> list[Identity]:
    found: list[Identity] = []
    for path in paths:
        if path.is_file() and not path.is_symlink():
            identity = _read_identity(path)
            if identity is not None:
                found.append(identity)
        elif path.is_dir():
            found.extend(_identities((path,)))
    return found


def _missing_paths(paths: tuple[Path, ...]) -> list[Check]:
    return [
        _check(
            "age.identity",
            Status.WARN,
            "Identity path does not exist",
            "An identity path passed with --identity could not be inspected.",
            "Pass a file or directory that exists.",
            subject=str(path),
        )
        for path in paths
        if not path.exists()
    ]


def _read_identity(path: Path) -> Identity | None:
    try:
        text = path.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return None
    if "AGE-SECRET-KEY-1" not in text and "AGE-PLUGIN-" not in text:
        return None
    lines = [line.strip() for line in text.splitlines() if "AGE-SECRET-KEY-1" in line or line.strip().startswith("AGE-PLUGIN-")]
    native = [line for line in lines if "AGE-SECRET-KEY-1" in line]
    plugins = [line for line in lines if line.startswith("AGE-PLUGIN-")]
    native_ok = all(_SECRET_LINE.fullmatch(line) is not None for line in native)
    plugin_ok = all(_PLUGIN_LINE.fullmatch(line) is not None for line in plugins)
    valid = bool(lines) and native_ok and plugin_ok and len(native) <= 1
    material = "\n".join(lines).encode("utf-8")
    return Identity(path, valid=valid, digest=hashlib.sha256(material).hexdigest(), plugin=bool(plugins))


def _directory_checks(directories: tuple[Path, ...]) -> list[Check]:
    checks: list[Check] = []
    for directory in directories:
        if directory.is_dir():
            checks.append(_mode_check(directory))
    return checks


def _permission_checks(identities: list[Identity]) -> list[Check]:
    bad = [item for item in identities if _mode(item.path) != 0o600]
    exposed = [item for item in identities if _mode(item.path) == 0o600 and path_has_extra_acl(item.path)]
    if not bad and not exposed:
        return [_check("age.permissions", Status.PASS, "Identity file permissions", "Every identity file is mode 0600.", "Keep identity files readable only by your user.")]
    findings = [
        _check(
            "age.permissions",
            Status.FAIL,
            f"Identity file permissions ({_mode(item.path):04o})",
            "Other users on this machine can read an age identity.",
            "Change the file to mode 0600.",
            subject=str(item.path),
        )
        for item in bad
    ]
    findings.extend(
        _check(
            "age.acl",
            Status.FAIL,
            "Access control list exposes an identity",
            "The Unix mode is 0600, but an access control entry grants someone else access.",
            "Remove the extra access control entry.",
            subject=str(item.path),
        )
        for item in exposed
    )
    return findings


def _duplicate_checks(identities: list[Identity]) -> list[Check]:
    seen: dict[str, Path] = {}
    checks: list[Check] = []
    for item in identities:
        previous = seen.get(item.digest)
        if previous is not None and previous != item.path:
            checks.append(
                _check(
                    "age.duplicate",
                    Status.WARN,
                    "Duplicate identities",
                    "Two files store the same age identity.",
                    "Keep one copy in the standard directory and move the other to offline storage.",
                    subject=item.path.name,
                )
            )
        seen.setdefault(item.digest, item.path)
    if not checks:
        checks.append(_check("age.duplicate", Status.PASS, "No duplicate identities", "Each identity file has a distinct secret.", "Do not keep extra working copies beside the live identity."))
    return checks


def _backup_name_checks(identities: list[Identity]) -> list[Check]:
    return [
        _check(
            "age.backup",
            Status.WARN,
            "Potential forgotten identity backup",
            "The file name looks like a leftover copy of an age identity.",
            "Move leftover copies to offline storage, or delete them after you confirm the live identity works.",
            subject=str(item.path),
        )
        for item in identities
        if _BACKUP_NAME.search(item.path.name)
    ]


def _orphaned_checks(directories: tuple[Path, ...], identity_paths: set[Path]) -> list[Check]:
    checks: list[Check] = []
    for directory in directories:
        if not directory.is_dir():
            continue
        for path in sorted(directory.rglob("*")):
            if not path.is_file() or path in identity_paths or path.is_symlink():
                continue
            if path.name.lower() == "readme.md" or not _KEY_NAME.search(path.name):
                continue
            checks.append(
                _check(
                    "age.orphaned",
                    Status.WARN,
                    "Orphaned key material",
                    "This file is in an age directory but is not a valid identity.",
                    "Confirm the file is intentional. Age has no key index, so a stray file is only a hint.",
                    subject=path.name,
                )
            )
    return checks


def _confirm_with_age(identities: list[Identity], runner: CommandRunner, *, timeout: float) -> list[Check]:
    age_keygen = runner.which("age-keygen")
    if age_keygen is None:
        return []
    checks: list[Check] = []
    for item in identities:
        if item.plugin:
            continue
        result = runner.run([age_keygen, "-y", str(item.path)], timeout=timeout)
        if result.code != 0:
            checks.append(
                _check(
                    "age.invalid",
                    Status.FAIL,
                    "Invalid age identity",
                    "age-keygen could not read this identity.",
                    "Replace the file with an identity written by age-keygen.",
                    subject=str(item.path),
                )
            )
    return checks


def _mode_check(path: Path) -> Check:
    mode = _mode(path)
    shown = f"{mode:04o}"
    if mode == 0o700 and path_has_extra_acl(path):
        return _check(
            "age.directory",
            Status.FAIL,
            f"Access control list exposes the identity directory ({shown})",
            "The Unix mode is 0700, but an access control entry grants someone else access.",
            "Remove the extra access control entry.",
            subject=str(path),
        )
    if mode == 0o700:
        return _check(
            "age.directory",
            Status.PASS,
            f"Identity directory permissions ({shown})",
            "The directory does not grant access to group or other users.",
            "Leave this mode in place.",
            subject=str(path),
        )
    return _check(
        "age.directory",
        Status.FAIL,
        f"Identity directory permissions ({shown})",
        "Group or other users can enter the identity directory.",
        "Change the directory to mode 0700.",
        subject=str(path),
    )


def _mode(path: Path) -> int:
    return stat.S_IMODE(path.stat().st_mode)


def _check(check_id: str, status: Status, message: str, explanation: str, remediation: str, *, subject: str = "") -> Check:
    return Check(id=check_id, scope="age", status=status, message=message, explanation=explanation, remediation=remediation, subject=subject)
