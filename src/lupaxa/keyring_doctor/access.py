"""Detect access-control entries that grant more than the Unix mode."""

from __future__ import annotations

import re
import shutil
import subprocess
import sys
from pathlib import Path

_MACOS_ALLOW = re.compile(r"^\s+\d+:\s+.*\ballow\b", re.IGNORECASE)
_NAMED_ACL = re.compile(r"^(user|group):[^:]+:")


def path_has_extra_acl(path: Path) -> bool:
    """Return whether an ACL grants access beyond the owner mode bits."""
    try:
        if sys.platform == "darwin":
            completed = subprocess.run(["/bin/ls", "-lde", str(path)], capture_output=True, text=True, timeout=5, check=False)  # noqa: S603
            if completed.returncode != 0:
                return False
            return macos_acl_allows(completed.stdout)
        if sys.platform.startswith("linux"):
            getfacl = shutil.which("getfacl")
            if getfacl is None:
                return False
            completed = subprocess.run([getfacl, "-c", str(path)], capture_output=True, text=True, timeout=5, check=False)  # noqa: S603
            if completed.returncode != 0:
                return False
            return posix_acl_allows(completed.stdout)
    except (OSError, subprocess.TimeoutExpired):
        return False
    return False


def macos_acl_allows(text: str) -> bool:
    """Return whether macOS ``ls -lde`` output contains an allow entry."""
    return any(_MACOS_ALLOW.match(line) for line in text.splitlines())


def posix_acl_allows(text: str) -> bool:
    """Return whether ``getfacl`` output names a user or group other than the owner."""
    return any(_NAMED_ACL.match(line) for line in text.splitlines())
