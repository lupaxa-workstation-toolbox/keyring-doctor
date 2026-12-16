"""Run the requested GPG and age inspections."""

from __future__ import annotations

from pathlib import Path

from .age import age_checks
from .backups import scan_checks
from .commands import CommandResult, CommandRunner
from .gpg import gpg_checks, list_export_argv, list_packets_argv, list_public_argv, list_secret_argv, parse_preference_packets, parse_secret_keys
from .model import Check, DiagnosticError, Settings, Status

_TIMEOUT = 15.0


def run_diagnostics(settings: Settings, runner: CommandRunner, *, now: int) -> list[Check]:
    """Inspect the selected key stores. Nothing is modified."""
    checks: list[Check] = []
    canonical: list[Path] = []
    if settings.gpg:
        checks.extend(_gpg(settings, runner, now=now))
        canonical.extend(settings.gnupg_homes)
    if settings.age:
        checks.extend(_age(settings, runner))
        canonical.extend(settings.age_dirs)
        canonical.extend(settings.identity_paths)
    checks.extend(scan_checks(settings.scan_paths, tuple(canonical)))
    return checks


def _gpg(settings: Settings, runner: CommandRunner, *, now: int) -> list[Check]:
    gpg = runner.which("gpg")
    if gpg is None:
        status = Status.WARN if settings.explicit_gpg else Status.SKIP
        return [
            Check(
                id="gpg.install",
                scope="gpg",
                status=status,
                message="GPG is not installed",
                explanation="The gpg executable was not found on PATH.",
                remediation="Install GnuPG to inspect a local keyring.",
            )
        ]
    checks = [
        Check(
            id="gpg.install",
            scope="gpg",
            status=Status.PASS,
            message="GPG installation detected",
            explanation="The gpg executable is available and the key listing completed.",
            remediation="Keep using the system GnuPG rather than a copied binary of unknown origin.",
        )
    ]
    for home in settings.gnupg_homes:
        if not home.exists():
            checks.append(
                Check(
                    id="gpg.directory",
                    scope="gpg",
                    status=Status.WARN,
                    message="GPG home directory is missing",
                    explanation="GnuPG stores keys under this directory. Listing keys here would create it.",
                    remediation="Run gpg once so it creates the directory with mode 0700, or pass --gnupg-home.",
                    subject=str(home),
                )
            )
            continue
        secret = runner.run(list_secret_argv(gpg, home), timeout=_TIMEOUT)
        _require_gpg(secret, "gpg --list-secret-keys failed")
        public = runner.run(list_public_argv(gpg, home), timeout=_TIMEOUT)
        _require_gpg(public, "gpg --list-keys failed")
        checks.extend(
            gpg_checks(
                parse_secret_keys(secret.stdout),
                home,
                now=now,
                expiry_days=settings.expiry_days,
                public=parse_secret_keys(public.stdout),
                preferences=_preferences(gpg, home, runner),
                revocation_paths=settings.revocation_paths,
            )
        )
    return checks


def _preferences(gpg: str, home: Path, runner: CommandRunner) -> dict[str, tuple[frozenset[int], frozenset[int]]]:
    exported = runner.run(list_export_argv(gpg, home), timeout=_TIMEOUT)
    if exported.code != 0 or not exported.stdout:
        return {}
    packets = runner.run(list_packets_argv(gpg), timeout=_TIMEOUT, stdin=exported.stdout)
    if packets.code != 0:
        return {}
    return parse_preference_packets(packets.stdout)


def _require_gpg(result: CommandResult, fallback: str) -> None:
    if result.code == 0:
        return
    detail = result.stderr.strip().splitlines()
    message = detail[0] if detail else fallback
    if "PRIVATE KEY" in message or "AGE-SECRET-KEY-1" in message:
        message = fallback
    raise DiagnosticError(message)


def _age(settings: Settings, runner: CommandRunner) -> list[Check]:
    age = runner.which("age") or runner.which("age-keygen")
    checks: list[Check] = []
    if age is None:
        status = Status.WARN if settings.explicit_age else Status.SKIP
        checks.append(
            Check(
                id="age.install",
                scope="age",
                status=status,
                message="age is not installed",
                explanation="Neither age nor age-keygen was found on PATH.",
                remediation="Install age when you keep age identities on this machine.",
            )
        )
    else:
        checks.append(
            Check(
                id="age.install",
                scope="age",
                status=Status.PASS,
                message="age installation detected",
                explanation="An age executable is available. Identity files are still read locally.",
                remediation="Keep age updated from your system package manager.",
            )
        )
    checks.extend(age_checks(settings.age_dirs, runner, timeout=_TIMEOUT, identity_paths=settings.identity_paths))
    return checks
