"""age identity discovery and the command line."""

from __future__ import annotations

import json
import os
import stat
import sys
from io import StringIO
from pathlib import Path

import pytest

from lupaxa.keyring_doctor.access import macos_acl_allows, posix_acl_allows
from lupaxa.keyring_doctor.cli import main
from lupaxa.keyring_doctor.commands import CommandResult, SubprocessRunner
from lupaxa.keyring_doctor.report import render_text

SECRET = "AGE-SECRET-KEY-1QQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQ"


def _world_readable() -> int:
    """Return mode 0644, the loose permission these tests expect the tool to report."""
    return stat.S_IRUSR | stat.S_IWUSR | stat.S_IRGRP | stat.S_IROTH


class FakeRunner:
    def __init__(self, found: dict[str, str | None], result: CommandResult | None = None) -> None:
        self.found = found
        self.result = result or CommandResult(code=0, stdout="", stderr="")

    def which(self, name: str) -> str | None:
        return self.found.get(name)

    def run(self, argv: list[str], *, timeout: float, stdin: str | None = None) -> CommandResult:
        return self.result


class RefusingRunner:
    def which(self, name: str) -> str | None:
        return name

    def run(self, argv: list[str], *, timeout: float, stdin: str | None = None) -> CommandResult:
        raise AssertionError(argv)


def test_loose_identity_is_a_failure_and_the_secret_is_not_printed(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    home = tmp_path / "home"
    age_dir = home / ".config" / "age"
    age_dir.mkdir(parents=True)
    os.chmod(age_dir, 0o700)
    identity = age_dir / "keys.txt"
    identity.write_text("# public key: age1example\n" + SECRET + "\n", encoding="utf-8")
    os.chmod(identity, _world_readable())
    code = main(["--age"], runner=FakeRunner({"age": "/usr/bin/age", "age-keygen": None, "gpg": None}), home=home, environ={}, now=1_700_000_000)
    captured = capsys.readouterr()
    assert code == 2
    assert "Identity file permissions (0644)" in captured.out
    assert "age installation detected" in captured.out
    assert SECRET not in captured.out
    assert "AGE-SECRET-KEY-1" not in captured.out


def test_duplicate_identity_backup_and_json_redaction(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    home = tmp_path / "home"
    age_dir = home / ".age"
    age_dir.mkdir(parents=True)
    os.chmod(age_dir, 0o700)
    for name in ("keys.txt", "keys.bak"):
        path = age_dir / name
        path.write_text(SECRET + "\n", encoding="utf-8")
        os.chmod(path, 0o600)
    code = main(["--age", "--json"], runner=FakeRunner({"age-keygen": None, "age": "/usr/bin/age", "gpg": None}), home=home, environ={"XDG_CONFIG_HOME": str(tmp_path / "unused")}, now=1_700_000_000)
    captured = capsys.readouterr()
    assert code == 1
    payload = json.loads(captured.out)
    messages = [item["message"] for item in payload["checks"]]
    assert "Duplicate identities" in messages
    assert "Potential forgotten identity backup" in messages
    assert "No duplicate identities" not in messages
    assert SECRET not in captured.out
    assert payload["changed"] is False


def test_warnings_exit_1_and_strict_exits_2(tmp_path: Path) -> None:
    gnupg = tmp_path / ".gnupg"
    gnupg.mkdir()
    os.chmod(gnupg, 0o700)
    colon = "sec:u:2048:1:AABBCCDDEEFF0011:1700000000:1900000000::u:::sc:\n"
    runner = FakeRunner({"gpg": "/usr/bin/gpg", "age": None, "age-keygen": None}, CommandResult(code=0, stdout=colon, stderr=""))
    home = tmp_path / "home"
    home.mkdir()
    warn = main(["--gpg"], runner=runner, home=home, environ={"GNUPGHOME": str(gnupg)}, now=1_700_000_000)
    strict = main(["--gpg", "--strict", "--quiet"], runner=runner, home=home, environ={"GNUPGHOME": str(gnupg)}, now=1_700_000_000)
    assert warn == 1
    assert strict == 2


def test_gpg_failure_is_an_execution_error(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    gnupg = tmp_path / ".gnupg"
    gnupg.mkdir()
    runner = FakeRunner({"gpg": "/usr/bin/gpg"}, CommandResult(code=2, stdout="", stderr="gpg: keyring is locked"))
    code = main(["--gpg"], runner=runner, home=tmp_path, environ={"GNUPGHOME": str(gnupg)}, now=1)
    captured = capsys.readouterr()
    assert code == 3
    assert "keyring is locked" in captured.err


def test_usage_errors_exit_3() -> None:
    assert main(["--expiry-days", "-1"]) == 3
    assert main(["--verbose", "--quiet"]) == 3


def test_status_labels_use_pass_warn_fail_and_skip_colours() -> None:
    from lupaxa.keyring_doctor.model import Check, Status
    from lupaxa.keyring_doctor.report import use_colour

    checks = [
        Check(id="gpg.install", scope="gpg", status=Status.PASS, message="GPG installation detected", explanation="", remediation=""),
        Check(id="gpg.expiring", scope="gpg", status=Status.WARN, message="Signing key expires in 21 days", explanation="", remediation=""),
        Check(id="age.install", scope="age", status=Status.SKIP, message="age is not installed", explanation="", remediation=""),
        Check(id="age.permissions", scope="age", status=Status.FAIL, message="Identity file permissions (0644)", explanation="", remediation=""),
    ]
    text = render_text(checks, version="0.0.0", verbose=False, quiet=False, explain=False, colour=True)
    assert "\033[32m[PASS]\033[0m" in text
    assert "\033[33m[WARN]\033[0m" in text
    assert "\033[90m[SKIP]\033[0m" in text
    assert "\033[31m[FAIL]\033[0m" in text
    assert "\033[32m1 passed\033[0m" in text
    plain = StringIO()
    assert use_colour(plain, {}) is False
    assert use_colour(plain, {"NO_COLOR": "1"}) is False
    assert use_colour(plain, {"NO_COLOUR": "1"}) is False


def test_report_redacts_a_poisoned_message() -> None:
    from lupaxa.keyring_doctor.model import Check, Status

    text = render_text(
        [Check(id="age.invalid", scope="age", status=Status.FAIL, message=f"bad {SECRET}", explanation="see -----BEGIN PGP PRIVATE KEY BLOCK-----", remediation="replace it")],
        version="0.0.0",
        verbose=False,
        quiet=False,
        explain=True,
    )
    assert "AGE-SECRET-KEY-1" not in text
    assert "PRIVATE KEY" not in text
    assert "[redacted]" in text


def test_scan_finds_an_exposed_backup(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    home = tmp_path / "home"
    home.mkdir()
    backup = tmp_path / "backups"
    backup.mkdir()
    leaked = backup / "old.asc"
    leaked.write_text("-----BEGIN PGP PRIVATE KEY BLOCK-----\n\n-----END PGP PRIVATE KEY BLOCK-----\n", encoding="utf-8")
    os.chmod(leaked, _world_readable())
    code = main(["--gpg", "--scan", str(backup)], runner=FakeRunner({"gpg": None, "age": None}), home=home, environ={}, now=1)
    captured = capsys.readouterr()
    assert code == 2
    assert "Potential forgotten key backup" in captured.out
    assert "Exposed private key file" in captured.out
    assert "BEGIN PGP PRIVATE KEY BLOCK" not in captured.out


def test_plugin_identity_and_named_path_are_not_a_forgotten_backup(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    home = tmp_path / "home"
    home.mkdir()
    identity = tmp_path / "live" / "yubikey.txt"
    identity.parent.mkdir()
    identity.write_text("# recipient: age1yubikey\nAGE-PLUGIN-YUBIKEY-1EXAMPLEEXAMPLEEXAMPLE\n", encoding="utf-8")
    os.chmod(identity, 0o600)
    backup = tmp_path / "backups"
    backup.mkdir()
    code = main(
        ["--age", "--identity", str(identity), "--scan", str(tmp_path)],
        runner=RefusingRunner(),
        home=home,
        environ={"XDG_CONFIG_HOME": str(tmp_path / "unused")},
        now=1,
    )
    captured = capsys.readouterr()
    assert code == 0
    assert "1 valid identity discovered" in captured.out
    assert "Potential forgotten key backup" not in captured.out
    assert "AGE-PLUGIN-YUBIKEY" not in captured.out


def test_binary_stdout_is_replaced_instead_of_raising() -> None:
    result = SubprocessRunner().run([sys.executable, "-c", "import sys; sys.stdout.buffer.write(bytes([0x99]))"], timeout=5)
    assert result.code == 0
    assert "\ufffd" in result.stdout


def test_acl_parsers_notice_extra_access() -> None:
    assert macos_acl_allows("user:staff allow read\n 0: user:ada allow read")
    assert not macos_acl_allows("-rw-------  1 wolf staff secret.txt")
    assert posix_acl_allows("user::rw-\nuser:ada:r--\n")
    assert not posix_acl_allows("user::rw-\ngroup::---\nother::---\n")
