"""Command-line interface for keyring-doctor."""

from __future__ import annotations

import argparse
import os
import sys
import time
from collections.abc import Mapping, Sequence
from pathlib import Path

from .age import age_directories
from .commands import CommandRunner, SubprocessRunner
from .diagnose import run_diagnostics
from .model import DiagnosticError, Settings, apply_strict, exit_code
from .report import render_json, render_text, use_colour
from .version import get_version


def build_parser() -> argparse.ArgumentParser:
    """Build the keyring-doctor argument parser."""
    parser = argparse.ArgumentParser(prog="keyring-doctor", description="Read-only diagnostics for local GPG and age keys.")
    parser.add_argument("--version", action="version", version=f"keyring-doctor {get_version()}")
    parser.add_argument("--gpg", action="store_true", help="inspect GPG only")
    parser.add_argument("--age", action="store_true", help="inspect age only")
    parser.add_argument("--verbose", action="store_true", help="include the key id, user id, algorithm, and path on each line")
    parser.add_argument("--json", action="store_true", help="print a JSON report")
    parser.add_argument("--quiet", action="store_true", help="hide passes and skips")
    parser.add_argument("--strict", action="store_true", help="treat warnings as failures")
    parser.add_argument("--explain", action="store_true", help="print why a problem matters and how to fix it")
    parser.add_argument("--expiry-days", type=_expiry_days, default=30, help="warn when a GPG key expires within this many days (default: 30)")
    parser.add_argument("--scan", action="append", type=Path, default=[], help="also look for forgotten key files under this directory")
    parser.add_argument("--gnupg-home", action="append", type=Path, default=[], help="also inspect this GnuPG home")
    parser.add_argument("--identity", action="append", type=Path, default=[], help="also inspect this age identity file or directory")
    parser.add_argument("--revocation-cert", action="append", type=Path, default=[], help="offline revocation certificate file or directory")
    return parser


def main(argv: Sequence[str] | None = None, *, runner: CommandRunner | None = None, home: Path | None = None, environ: Mapping[str, str] | None = None, now: int | None = None) -> int:
    """Run the CLI and return a process exit code."""
    if sys.platform not in {"darwin", "linux"}:
        print("keyring-doctor: this tool supports macOS and Linux.", file=sys.stderr)
        return 3
    parser = build_parser()
    try:
        args = parser.parse_args(list(argv) if argv is not None else None)
    except SystemExit as exc:
        code = exc.code
        if code is None or code == 0:
            return 0
        return 3
    if args.verbose and args.quiet:
        print("keyring-doctor: --verbose and --quiet cannot be combined", file=sys.stderr)
        return 3
    env = dict(os.environ if environ is None else environ)
    home_path = Path.home() if home is None else home
    gnupg_home = Path(env["GNUPGHOME"]) if env.get("GNUPGHOME") else home_path / ".gnupg"
    homes: list[Path] = []
    for path in (gnupg_home, *args.gnupg_home):
        if path not in homes:
            homes.append(path)
    both = not args.gpg and not args.age
    settings = Settings(
        gpg=both or args.gpg,
        age=both or args.age,
        explicit_gpg=args.gpg,
        explicit_age=args.age,
        expiry_days=args.expiry_days,
        home=home_path,
        gnupg_home=gnupg_home,
        gnupg_homes=tuple(homes),
        age_dirs=age_directories(home_path, env),
        identity_paths=tuple(args.identity),
        revocation_paths=tuple(args.revocation_cert),
        scan_paths=tuple(args.scan),
    )
    try:
        checks = run_diagnostics(settings, runner or SubprocessRunner(), now=int(time.time()) if now is None else now)
    except DiagnosticError as exc:
        print(f"keyring-doctor: {exc}", file=sys.stderr)
        return 3
    checks = apply_strict(checks, strict=args.strict)
    if args.json:
        sys.stdout.write(render_json(checks, version=get_version()))
    else:
        sys.stdout.write(render_text(checks, version=get_version(), verbose=args.verbose, quiet=args.quiet, explain=args.explain, colour=use_colour(sys.stdout, env)))
    return exit_code(checks)


def _expiry_days(value: str) -> int:
    try:
        days = int(value)
    except ValueError as exc:
        raise argparse.ArgumentTypeError("expiry days must be a whole number") from exc
    if days < 0:
        raise argparse.ArgumentTypeError("expiry days must be 0 or greater")
    return days
