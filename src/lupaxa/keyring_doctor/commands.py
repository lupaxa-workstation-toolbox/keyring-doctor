"""Run the native GPG and age tools without a shell."""

from __future__ import annotations

import shutil
import subprocess
from dataclasses import dataclass
from typing import Protocol


@dataclass(frozen=True)
class CommandResult:
    """Captured result of one native command."""

    code: int
    stdout: str
    stderr: str


class CommandRunner(Protocol):
    """Look up and run a native executable."""

    def which(self, name: str) -> str | None:
        """Return the executable path for name."""
        raise NotImplementedError

    def run(self, argv: list[str], *, timeout: float, stdin: str | None = None) -> CommandResult:
        """Run argv and return the exit code and output."""
        raise NotImplementedError


class SubprocessRunner:
    """Command runner backed by subprocess."""

    def which(self, name: str) -> str | None:
        """Return the executable path for name."""
        return shutil.which(name)

    def run(self, argv: list[str], *, timeout: float, stdin: str | None = None) -> CommandResult:
        """Run argv and return the exit code and output."""
        try:
            completed = subprocess.run(argv, input=None if stdin is None else stdin.encode(), capture_output=True, timeout=timeout, check=False)  # noqa: S603
        except subprocess.TimeoutExpired as exc:
            return CommandResult(code=124, stdout=_text(exc.stdout), stderr="command timed out")
        except OSError as exc:
            return CommandResult(code=127, stdout="", stderr=str(exc))
        return CommandResult(code=completed.returncode, stdout=_text(completed.stdout), stderr=_text(completed.stderr))


def _text(data: bytes | str | None) -> str:
    """Decode command output without failing on a byte that is not UTF-8."""
    if data is None:
        return ""
    if isinstance(data, str):
        return data
    return data.decode("utf-8", errors="replace")
