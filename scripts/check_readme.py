#!/usr/bin/env python3
"""Re-run the console blocks in README.md and compare their output.

Documentation drifts because it is written once and the program keeps changing. Every
block that starts with ``$ pcaptally`` is executed here, with the entry point replaced by
``python -m pcaptally`` so the check works in a source tree before installation.

A block whose last line is ``...`` is compared as a prefix, so a long report can be
abbreviated honestly instead of being copied out in full. Exit codes 0 and 1 are both
accepted, because the threshold examples are supposed to fail; the exit codes themselves
are asserted by the unit suite.

    python scripts/check_readme.py
"""

from __future__ import annotations

import re
import shlex
import subprocess
import sys
from pathlib import Path
from typing import List, Tuple

ROOT = Path(__file__).resolve().parent.parent
README = ROOT / "README.md"
BLOCK = re.compile(r"```console\n(.*?)```", re.S)


def blocks(text: str) -> List[Tuple[str, List[str]]]:
    found = []
    for match in BLOCK.finditer(text):
        body = match.group(1).rstrip("\n").splitlines()
        if not body or not body[0].startswith("$ "):
            continue
        found.append((body[0][2:].strip(), [line.rstrip() for line in body[1:]]))
    return found


def command_line(command: str) -> str:
    if command.startswith("pcaptally ") or command == "pcaptally":
        rest = command[len("pcaptally") :]
        return "{} -m pcaptally{}".format(shlex.quote(sys.executable), rest)
    return command


def run(command: str) -> Tuple[int, List[str]]:
    proc = subprocess.run(
        command_line(command),
        shell=True,
        cwd=str(ROOT),
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        text=True,
    )
    return proc.returncode, [line.rstrip() for line in proc.stdout.rstrip("\n").splitlines()]


def main() -> int:
    found = blocks(README.read_text(encoding="utf-8"))
    if not found:
        print("no console blocks found in README.md")
        return 1
    failures = 0
    for command, expected in found:
        code, actual = run(command)
        if code not in (0, 1):
            print("FAIL (exit {}) {}".format(code, command))
            for line in actual:
                print("  " + line)
            failures += 1
            continue
        prefix = bool(expected) and expected[-1] == "..."
        wanted = expected[:-1] if prefix else expected
        if prefix:
            matched = actual[: len(wanted)] == wanted
        else:
            matched = actual == wanted
        if not matched:
            print("FAIL {}".format(command))
            for line in _diff(wanted, actual):
                print("  " + line)
            failures += 1
    print("{} of {} console blocks match".format(len(found) - failures, len(found)))
    return 1 if failures else 0


def _diff(expected: List[str], actual: List[str]) -> List[str]:
    """Show the first differing line instead of two walls of text."""

    for index in range(max(len(expected), len(actual))):
        want = expected[index] if index < len(expected) else "<missing>"
        have = actual[index] if index < len(actual) else "<missing>"
        if want != have:
            return [
                "line {} expected: {!r}".format(index + 1, want),
                "line {} actual:   {!r}".format(index + 1, have),
            ]
    return ["outputs differ only in trailing whitespace"]


if __name__ == "__main__":
    raise SystemExit(main())
