"""Cache-efficiency rules applied to parsed Dockerfile instructions."""

from __future__ import annotations

import re
from dataclasses import dataclass
from typing import Callable, List

from .parser import Instruction

ERROR = "error"
WARNING = "warning"

SEVERITY_WEIGHTS = {ERROR: 20, WARNING: 10}

_BROAD_SOURCES = {".", "./", "*", "./*", ".."}

_INSTALL_PATTERNS = [
    (re.compile(r"\bpip3?\s+install\b"), "pip", "requirements.txt"),
    (re.compile(r"\bpoetry\s+install\b"), "poetry", "pyproject.toml poetry.lock"),
    (re.compile(r"\bnpm\s+(install|ci|i)\b"), "npm", "package.json package-lock.json"),
    (re.compile(r"\byarn(\s+install)?\b"), "yarn", "package.json yarn.lock"),
    (re.compile(r"\bapt(-get)?\s+(?:-\S+\s+)*install\b"), "apt", None),
]

_APT_UPDATE_RE = re.compile(r"\bapt(-get)?\s+(?:-\S+\s+)*update\b")
_APT_INSTALL_RE = re.compile(r"\bapt(-get)?\s+(?:-\S+\s+)*install\b")
_APT_CLEANUP_RE = re.compile(r"rm\s+-[a-zA-Z]*r[a-zA-Z]*f?[a-zA-Z]*\s+/var/lib/apt/lists")


@dataclass
class Finding:
    rule_id: str
    severity: str
    line: int
    message: str
    suggestion: str = ""


def _stages(instructions: List[Instruction]) -> List[List[Instruction]]:
    stages: List[List[Instruction]] = []
    current: List[Instruction] = []
    for inst in instructions:
        if inst.keyword == "FROM" and current:
            stages.append(current)
            current = []
        current.append(inst)
    if current:
        stages.append(current)
    return stages


def _is_broad_copy(inst: Instruction) -> bool:
    if inst.keyword not in ("COPY", "ADD"):
        return False
    if "from" in inst.flags:
        # Copying from another stage/image does not depend on the build context.
        return False
    return any(src.rstrip("/") in _BROAD_SOURCES or src in _BROAD_SOURCES for src in inst.sources)


def check_broad_copy_before_install(instructions: List[Instruction]) -> List[Finding]:
    findings: List[Finding] = []
    for stage in _stages(instructions):
        broad_copy = None
        for inst in stage:
            if broad_copy is None and _is_broad_copy(inst):
                broad_copy = inst
                continue
            if broad_copy is None or inst.keyword != "RUN":
                continue
            for pattern, manager, lockfiles in _INSTALL_PATTERNS:
                if pattern.search(inst.args):
                    hint = (
                        f"COPY {lockfiles} ./ before line {inst.line}, then COPY the rest after installing"
                        if lockfiles
                        else f"move the {manager} install above line {broad_copy.line}"
                    )
                    findings.append(
                        Finding(
                            rule_id="broad-copy-before-install",
                            severity=ERROR,
                            line=broad_copy.line,
                            message=(
                                f"{broad_copy.keyword} of the whole build context precedes "
                                f"{manager} install on line {inst.line}; any source change busts the cache"
                            ),
                            suggestion=hint,
                        )
                    )
                    broad_copy = None
                    break
    return findings


def check_apt_update_split(instructions: List[Instruction]) -> List[Finding]:
    findings: List[Finding] = []
    for stage in _stages(instructions):
        for idx, inst in enumerate(stage):
            if inst.keyword != "RUN" or not _APT_UPDATE_RE.search(inst.args):
                continue
            if _APT_INSTALL_RE.search(inst.args):
                continue
            later = next(
                (o for o in stage[idx + 1:] if o.keyword == "RUN" and _APT_INSTALL_RE.search(o.args)),
                None,
            )
            if later is not None:
                findings.append(
                    Finding(
                        rule_id="apt-update-split",
                        severity=ERROR,
                        line=inst.line,
                        message=(
                            f"apt-get update is in a separate layer from apt-get install on line {later.line}; "
                            "a cached update layer can serve stale package lists"
                        ),
                        suggestion="combine into one RUN: apt-get update && apt-get install -y ...",
                    )
                )
    return findings


def check_apt_cleanup(instructions: List[Instruction]) -> List[Finding]:
    findings: List[Finding] = []
    for inst in instructions:
        if inst.keyword != "RUN" or not _APT_INSTALL_RE.search(inst.args):
            continue
        if _APT_CLEANUP_RE.search(inst.args):
            continue
        findings.append(
            Finding(
                rule_id="apt-missing-cleanup",
                severity=WARNING,
                line=inst.line,
                message="apt-get install layer does not remove /var/lib/apt/lists",
                suggestion="append '&& rm -rf /var/lib/apt/lists/*' to the same RUN",
            )
        )
    return findings


RULES: List[Callable[[List[Instruction]], List[Finding]]] = [
    check_broad_copy_before_install,
    check_apt_update_split,
    check_apt_cleanup,
]


def run_rules(instructions: List[Instruction]) -> List[Finding]:
    findings: List[Finding] = []
    for rule in RULES:
        findings.extend(rule(instructions))
    findings.sort(key=lambda f: (f.line, f.rule_id))
    return findings


def compute_score(findings: List[Finding]) -> int:
    penalty = sum(SEVERITY_WEIGHTS.get(f.severity, 0) for f in findings)
    return max(0, 100 - penalty)
