"""Diagnostic results and the settings that select them."""

from __future__ import annotations

from dataclasses import dataclass, replace
from enum import StrEnum
from pathlib import Path


class Status(StrEnum):
    """Outcome of one check."""

    PASS = "pass"  # noqa: S105
    WARN = "warn"
    FAIL = "fail"
    SKIP = "skip"


@dataclass(frozen=True)
class Check:
    """One diagnostic finding. Fields never carry private key material."""

    id: str
    scope: str
    status: Status
    message: str
    explanation: str
    remediation: str
    subject: str = ""


@dataclass(frozen=True)
class Settings:
    """What this invocation should inspect."""

    gpg: bool
    age: bool
    explicit_gpg: bool
    explicit_age: bool
    expiry_days: int
    home: Path
    gnupg_home: Path
    gnupg_homes: tuple[Path, ...]
    age_dirs: tuple[Path, ...]
    identity_paths: tuple[Path, ...]
    revocation_paths: tuple[Path, ...]
    scan_paths: tuple[Path, ...]


class DiagnosticError(Exception):
    """The inspection could not be completed."""


def apply_strict(checks: list[Check], *, strict: bool) -> list[Check]:
    """Treat warnings as failures when strict mode is on."""
    if not strict:
        return checks
    return [replace(item, status=Status.FAIL) if item.status is Status.WARN else item for item in checks]


def exit_code(checks: list[Check]) -> int:
    """Return 2 for a failure, 1 for a warning, and 0 when every check passed."""
    statuses = {item.status for item in checks}
    if Status.FAIL in statuses:
        return 2
    if Status.WARN in statuses:
        return 1
    return 0
