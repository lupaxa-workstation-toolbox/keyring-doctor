"""Look for forgotten key files outside the live key directories."""

from __future__ import annotations

import os
import stat
from pathlib import Path

from .model import Check, Status

_SKIP_DIRS = {".git", "node_modules", ".venv", "Library", ".makefiles", "__pycache__", "site-packages"}
_MAX_FILES = 2000
_MAX_DEPTH = 5
_READ_LIMIT = 262144


def scan_checks(paths: tuple[Path, ...], canonical: tuple[Path, ...]) -> list[Check]:
    """Warn about private key files found under the requested scan paths."""
    if not paths:
        return []
    checks: list[Check] = []
    seen = 0
    for root in paths:
        if not root.exists():
            checks.append(
                Check(
                    id="scan.missing",
                    scope="gpg",
                    status=Status.WARN,
                    message="Scan path does not exist",
                    explanation="The requested directory could not be inspected.",
                    remediation="Pass a directory that exists.",
                    subject=str(root),
                )
            )
            continue
        for path in _walk(root):
            seen += 1
            if seen > _MAX_FILES:
                checks.append(
                    Check(
                        id="scan.limit",
                        scope="gpg",
                        status=Status.WARN,
                        message="Scan stopped after 2000 files",
                        explanation="The scan stops so a large tree cannot stall the tool.",
                        remediation="Pass a narrower directory.",
                        subject=str(root),
                    )
                )
                return checks
            if _inside(path, canonical):
                continue
            kind = _kind(path)
            if kind is None:
                continue
            scope = "age" if kind == "age" else "gpg"
            label = "Potential forgotten identity backup" if kind == "age" else "Potential forgotten key backup"
            checks.append(
                Check(
                    id=f"{scope}.backup",
                    scope=scope,
                    status=Status.WARN,
                    message=label,
                    explanation="Private key material was found outside the live key directory.",
                    remediation="Move the file to offline storage, or delete it after you confirm the live key still works.",
                    subject=str(path),
                )
            )
            if stat.S_IMODE(path.stat().st_mode) & 0o077:
                checks.append(
                    Check(
                        id=f"{scope}.exposed",
                        scope=scope,
                        status=Status.FAIL,
                        message="Exposed private key file",
                        explanation="A private key file outside the live key directory is readable by group or other users.",
                        remediation="Change the file to mode 0600 and move it out of the shared location.",
                        subject=str(path),
                    )
                )
    if not any(item.id.endswith(".backup") or item.id.endswith(".exposed") for item in checks):
        checks.append(
            Check(
                id="scan.clean",
                scope="gpg",
                status=Status.PASS,
                message="No forgotten key backups in the scanned directories",
                explanation="None of the scanned files contained private key markers.",
                remediation="Scan again when you add a new backup directory.",
            )
        )
    return checks


def _walk(root: Path) -> list[Path]:
    if root.is_file():
        return [root]
    found: list[Path] = []
    root_depth = len(root.parts)
    for directory, dirnames, filenames in os.walk(root, followlinks=False):
        dirnames[:] = [name for name in dirnames if name not in _SKIP_DIRS]
        current = Path(directory)
        if len(current.parts) - root_depth > _MAX_DEPTH:
            dirnames.clear()
            continue
        for name in filenames:
            path = current / name
            if not path.is_symlink():
                found.append(path)
            if len(found) > _MAX_FILES:
                return found
    return found


def _inside(path: Path, canonical: tuple[Path, ...]) -> bool:
    resolved = path.resolve()
    for root in canonical:
        if not root.exists():
            continue
        try:
            resolved.relative_to(root.resolve())
        except ValueError:
            continue
        return True
    return False


def _kind(path: Path) -> str | None:
    try:
        blob = path.read_bytes()[:_READ_LIMIT]
    except OSError:
        return None
    if b"\0" in blob[:4096]:
        return None
    text = blob.decode("utf-8", errors="replace")
    if "AGE-SECRET-KEY-1" in text or "AGE-PLUGIN-" in text:
        return "age"
    if "-----BEGIN PGP PRIVATE KEY BLOCK-----" in text or "-----BEGIN OPENPGP PRIVATE KEY BLOCK-----" in text:
        return "gpg"
    if path.suffix == ".rev" and "revocation" in text.lower():
        return "gpg"
    return None
