"""Text and JSON reports. Private key material is stripped before printing."""

from __future__ import annotations

import json
import re
from typing import TextIO

from .model import Check, Status

_SECRET = re.compile(r"AGE-SECRET-KEY-1[A-Z0-9]*|-----BEGIN [A-Z0-9 ]*PRIVATE KEY(?: BLOCK)?-----")
_SECTIONS = (("gpg", "GPG Keyring"), ("age", "age Identities"))
_COLOURS = {Status.PASS: "32", Status.WARN: "33", Status.FAIL: "31", Status.SKIP: "90"}


def use_colour(stream: TextIO, environ: dict[str, str]) -> bool:
    """Return whether status labels should be coloured."""
    if "NO_COLOR" in environ or "NO_COLOUR" in environ:
        return False
    isatty = getattr(stream, "isatty", None)
    return bool(isatty and isatty())


def render_text(checks: list[Check], *, version: str, verbose: bool, quiet: bool, explain: bool, colour: bool = False) -> str:
    """Render the human report, including the summary counts."""
    lines = [f"keyring-doctor v{version}", "", "Inspecting local encryption keys...", ""]
    for scope, title in _SECTIONS:
        visible = [item for item in checks if item.scope == scope and _visible(item, quiet=quiet)]
        if not visible:
            continue
        lines.append(title)
        lines.append("")
        for item in visible:
            lines.extend(_lines(item, verbose=verbose, explain=explain, colour=colour))
        lines.append("")
    passed, warnings, failures = _counts(checks)
    skipped = sum(1 for item in checks if item.status is Status.SKIP)
    lines.extend(
        [
            "Diagnostic Summary",
            "",
            _paint(_count(passed, "passed", "passed"), Status.PASS, colour),
            _paint(_count(warnings, "warning", "warnings"), Status.WARN, colour),
            _paint(_count(failures, "failure", "failures"), Status.FAIL, colour),
            _paint(_count(skipped, "skipped", "skipped"), Status.SKIP, colour),
            "",
            "No changes have been made.",
            "",
        ]
    )
    return "\n".join(lines)


def render_json(checks: list[Check], *, version: str) -> str:
    """Render one JSON document. Explanations are always included."""
    passed, warnings, failures = _counts(checks)
    payload = {
        "tool": "keyring-doctor",
        "version": version,
        "changed": False,
        "summary": {"passed": passed, "warnings": warnings, "failures": failures, "skipped": sum(1 for item in checks if item.status is Status.SKIP)},
        "checks": [
            {
                "id": item.id,
                "scope": item.scope,
                "status": item.status.value,
                "message": _public(item.message),
                "subject": _public(item.subject),
                "explanation": _public(item.explanation),
                "remediation": _public(item.remediation),
            }
            for item in checks
        ],
    }
    return json.dumps(payload, indent=2) + "\n"


def _lines(item: Check, *, verbose: bool, explain: bool, colour: bool) -> list[str]:
    message = _public(item.message)
    subject = _public(item.subject)
    label = _paint(f"[{item.status.value.upper()}]", item.status, colour)
    text = f"{label} {message}"
    if verbose and subject:
        text = f"{text} ({subject})"
    lines = [text]
    if explain and item.status in {Status.WARN, Status.FAIL}:
        lines.append(f"  {_public(item.explanation)}")
        lines.append(f"  {_public(item.remediation)}")
    return lines


def _visible(item: Check, *, quiet: bool) -> bool:
    if not quiet:
        return True
    return item.status in {Status.WARN, Status.FAIL}


def _counts(checks: list[Check]) -> tuple[int, int, int]:
    passed = sum(1 for item in checks if item.status is Status.PASS)
    warnings = sum(1 for item in checks if item.status is Status.WARN)
    failures = sum(1 for item in checks if item.status is Status.FAIL)
    return passed, warnings, failures


def _count(count: int, singular: str, plural: str) -> str:
    word = singular if count == 1 else plural
    return f"{count} {word}"


def _paint(text: str, status: Status, colour: bool) -> str:
    if not colour:
        return text
    return f"\033[{_COLOURS[status]}m{text}\033[0m"


def _public(value: str) -> str:
    return _SECRET.sub("[redacted]", value)
