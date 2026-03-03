"""Audit rules that detect Dockerfile layer ordering mistakes.

Each rule receives the parsed instructions of a Dockerfile and yields
:class:`Finding` objects. Rules are stage-aware: state resets at every
``FROM`` so multi-stage builds are evaluated independently.
"""

from __future__ import annotations

import json
import re
import shlex
from dataclasses import dataclass
from typing import Callable, Iterable, Iterator, List, Optional, Tuple

from .parser import Instruction

ERROR = "error"
WARNING = "warning"


@dataclass(frozen=True)
class Finding:
    """A single problem detected in a Dockerfile."""

    rule_id: str
    severity: str
    line: int
    message: str
    suggestion: str = ""


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

_INSTALL_PATTERNS: Tuple[Tuple[str, re.Pattern], ...] = (
    ("pip", re.compile(r"\b(?:pip3?|python3?\s+-m\s+pip)\s+install\b")),
    ("pip", re.compile(r"\b(?:poetry|pipenv)\s+install\b")),
    ("npm", re.compile(r"\bnpm\s+(?:install|ci|i)\b")),
    ("npm", re.compile(r"\b(?:yarn|pnpm)\s+install\b")),
    ("apt", re.compile(r"\bapt(?:-get)?\s+(?:-\S+\s+)*install\b")),
)

_LOCKFILE_HINTS = {
    "pip": "requirements.txt (or pyproject.toml/poetry.lock)",
    "npm": "package.json and package-lock.json (or yarn.lock)",
    "apt": "only the files needed by the install step",
}

_APT_UPDATE_RE = re.compile(r"\bapt(?:-get)?\s+(?:-\S+\s+)*update\b")
_APT_INSTALL_RE = re.compile(r"\bapt(?:-get)?\s+(?:-\S+\s+)*install\b")
_APT_CLEANUP_RE = re.compile(r"rm\s+(?:-\S+\s+)*/var/lib/apt/lists")
_CACHE_MOUNT_RE = re.compile(r"--mount=\S*type=cache\S*/var/(?:cache|lib)/apt")

_BROAD_SOURCES = {".", "./", "*", "./*", "/"}


def _split_copy_args(arguments: str) -> Tuple[List[str], List[str]]:
    """Return (flags, paths) for a COPY/ADD instruction."""
    flags: List[str] = []
    rest = arguments.strip()

    while rest.startswith("--"):
        flag, _, rest = rest.partition(" ")
        flags.append(flag)
        rest = rest.strip()

    if rest.startswith("["):
        try:
            paths = [str(p) for p in json.loads(rest)]
            return flags, paths
        except ValueError:
            pass

    try:
        paths = shlex.split(rest)
    except ValueError:
        paths = rest.split()
    return flags, paths


def _is_broad_copy(instruction: Instruction) -> bool:
    flags, paths = _split_copy_args(instruction.arguments)
    if any(flag.startswith("--from") for flag in flags):
        return False
    if len(paths) < 2:
        return False
    sources = paths[:-1]
    return any(src in _BROAD_SOURCES or src.endswith("/") for src in sources)


def _detect_installers(command: str) -> List[str]:
    found: List[str] = []
    for name, pattern in _INSTALL_PATTERNS:
        if pattern.search(command) and name not in found:
            found.append(name)
    return found


def _stages(instructions: Iterable[Instruction]) -> Iterator[List[Instruction]]:
    """Split instructions into build stages separated by FROM."""
    current: List[Instruction] = []
    for instruction in instructions:
        if instruction.keyword == "FROM" and current:
            yield current
            current = []
        current.append(instruction)
    if current:
        yield current


# ---------------------------------------------------------------------------
# Rules
# ---------------------------------------------------------------------------


def check_broad_copy_before_install(
    instructions: List[Instruction],
) -> Iterator[Finding]:
    """DLA001: broad COPY/ADD placed before a dependency install."""
    for stage in _stages(instructions):
        broad_copy: Optional[Instruction] = None
        reported = set()
        for instruction in stage:
            if instruction.keyword in ("COPY", "ADD"):
                if broad_copy is None and _is_broad_copy(instruction):
                    broad_copy = instruction
                continue
            if instruction.keyword != "RUN" or broad_copy is None:
                continue
            for installer in _detect_installers(instruction.arguments):
                if installer in reported:
                    continue
                reported.add(installer)
                yield Finding(
                    rule_id="DLA001",
                    severity=ERROR,
                    line=broad_copy.line,
                    message=(
                        f"'{broad_copy.keyword} {broad_copy.arguments}' copies the "
                        f"whole build context before the {installer} install on "
                        f"line {instruction.line}; any source change will "
                        f"invalidate the dependency layer"
                    ),
                    suggestion=(
                        f"Copy {_LOCKFILE_HINTS[installer]} first, run the "
                        f"install, then copy the rest of the source"
                    ),
                )


def check_split_apt_update(instructions: List[Instruction]) -> Iterator[Finding]:
    """DLA002: apt-get update and apt-get install in separate layers."""
    for stage in _stages(instructions):
        pending_update: Optional[Instruction] = None
        for instruction in stage:
            if instruction.keyword != "RUN":
                continue
            command = instruction.arguments
            has_update = bool(_APT_UPDATE_RE.search(command))
            has_install = bool(_APT_INSTALL_RE.search(command))

            if has_update and not has_install:
                pending_update = instruction
                continue

            if has_install and not has_update and pending_update is not None:
                yield Finding(
                    rule_id="DLA002",
                    severity=ERROR,
                    line=instruction.line,
                    message=(
                        f"apt-get install runs in a separate layer from "
                        f"apt-get update on line {pending_update.line}; the "
                        f"cached update layer can serve stale package lists"
                    ),
                    suggestion=(
                        "Combine them: RUN apt-get update && "
                        "apt-get install -y --no-install-recommends ..."
                    ),
                )
                pending_update = None


def check_missing_apt_cleanup(
    instructions: List[Instruction],
) -> Iterator[Finding]:
    """DLA003: apt-get install without cleaning /var/lib/apt/lists."""
    for instruction in instructions:
        if instruction.keyword != "RUN":
            continue
        command = instruction.arguments
        if not _APT_INSTALL_RE.search(command):
            continue
        if _APT_CLEANUP_RE.search(command) or _CACHE_MOUNT_RE.search(command):
            continue
        yield Finding(
            rule_id="DLA003",
            severity=WARNING,
            line=instruction.line,
            message=(
                "apt-get install does not remove /var/lib/apt/lists in the "
                "same layer, bloating the image"
            ),
            suggestion="Append '&& rm -rf /var/lib/apt/lists/*' to this RUN",
        )


Rule = Callable[[List[Instruction]], Iterable[Finding]]

RULES: Tuple[Rule, ...] = (
    check_broad_copy_before_install,
    check_split_apt_update,
    check_missing_apt_cleanup,
)


def run_rules(
    instructions: List[Instruction], rules: Iterable[Rule] = RULES
) -> List[Finding]:
    """Run every rule and return findings ordered by line number."""
    findings: List[Finding] = []
    for rule in rules:
        findings.extend(rule(instructions))
    return sorted(findings, key=lambda f: (f.line, f.rule_id))
