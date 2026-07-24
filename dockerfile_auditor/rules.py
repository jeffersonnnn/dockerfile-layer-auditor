"""Cache-busting rules applied to parsed Dockerfile instructions.

Rules are plain functions registered with the ``@rule`` decorator. Each
receives the full instruction list and yields ``Finding`` objects, which
keeps individual checks independent and makes adding new ones trivial.
"""

from __future__ import annotations

from dataclasses import dataclass
from enum import Enum
from typing import Callable, Dict, Iterable, List, Optional, Sequence

from .parser import Instruction


class Severity(str, Enum):
    WARNING = "warning"
    ERROR = "error"

    @property
    def penalty(self) -> int:
        return 15 if self is Severity.ERROR else 5


@dataclass(frozen=True)
class Finding:
    rule_id: str
    lineno: int
    severity: Severity
    message: str
    suggestion: str = ""


RuleFunc = Callable[[List[Instruction]], Iterable[Finding]]
RULES: Dict[str, RuleFunc] = {}


def rule(rule_id: str) -> Callable[[RuleFunc], RuleFunc]:
    """Register a rule function under the given identifier."""

    def decorator(func: RuleFunc) -> RuleFunc:
        if rule_id in RULES:
            raise ValueError(f"duplicate rule id: {rule_id}")
        RULES[rule_id] = func
        return func

    return decorator


# ---------------------------------------------------------------------------
# Shell helpers
# ---------------------------------------------------------------------------

BROAD_SOURCES = {".", "./", "*", "./*"}

LOCKFILE_HINTS = {
    "pip": "COPY requirements.txt ./ (or pyproject.toml / poetry.lock)",
    "npm": "COPY package.json package-lock.json ./ (or yarn.lock / pnpm-lock.yaml)",
    "apt": "move system package installation above the COPY",
}


def _commands(args: str) -> List[List[str]]:
    """Split a RUN body into tokenised shell commands."""
    normalised = args
    for sep in ("||", ";"):
        normalised = normalised.replace(sep, "&&")
    return [cmd.split() for cmd in normalised.split("&&") if cmd.strip()]


def _package_manager(tokens: Sequence[str]) -> Optional[str]:
    """Return the package manager an install command uses, if any."""
    if not tokens:
        return None
    head = tokens[0]
    rest = tokens[1:]
    if head in ("pip", "pip3") and "install" in rest:
        return "pip"
    if head.startswith("python") and rest[:2] == ["-m", "pip"] and "install" in rest:
        return "pip"
    if head in ("npm", "pnpm") and rest and rest[0] in ("install", "i", "ci"):
        return "npm"
    if head == "yarn" and (not rest or rest[0] in ("install", "--frozen-lockfile")):
        return "npm"
    if head in ("apt-get", "apt") and "install" in rest:
        return "apt"
    return None


def _is_apt(tokens: Sequence[str], action: str) -> bool:
    return bool(tokens) and tokens[0] in ("apt-get", "apt") and action in tokens[1:]


def _copy_sources(args: str) -> List[str]:
    """Return the source paths of a COPY/ADD, ignoring flags and dest."""
    cleaned = args
    for char in "[],\"":
        cleaned = cleaned.replace(char, " ")
    tokens = [tok for tok in cleaned.split() if not tok.startswith("--")]
    return tokens[:-1]


def _is_broad_copy(inst: Instruction) -> bool:
    if not inst.is_copy or "--from" in inst.args:
        return False
    return any(src in BROAD_SOURCES for src in _copy_sources(inst.args))


# ---------------------------------------------------------------------------
# Rules
# ---------------------------------------------------------------------------


@rule("DLA001")
def broad_copy_before_install(instructions: List[Instruction]) -> Iterable[Finding]:
    """COPY . before a dependency install invalidates the install layer."""
    broad_copy: Dict[int, Instruction] = {}
    reported = set()
    for inst in instructions:
        if _is_broad_copy(inst):
            broad_copy.setdefault(inst.stage, inst)
            continue
        if not inst.is_run or inst.stage not in broad_copy:
            continue
        copy_inst = broad_copy[inst.stage]
        for tokens in _commands(inst.args):
            manager = _package_manager(tokens)
            key = (copy_inst.lineno, manager)
            if manager is None or key in reported:
                continue
            reported.add(key)
            yield Finding(
                rule_id="DLA001",
                lineno=copy_inst.lineno,
                severity=Severity.ERROR,
                message=(
                    f"broad {copy_inst.keyword} precedes {manager} install "
                    f"on line {inst.lineno}; any source change busts the cache"
                ),
                suggestion=LOCKFILE_HINTS[manager],
            )


@rule("DLA002")
def apt_update_split(instructions: List[Instruction]) -> Iterable[Finding]:
    """apt-get update in its own layer leaves a stale package index."""
    for inst in instructions:
        if not inst.is_run:
            continue
        commands = _commands(inst.args)
        has_update = any(_is_apt(cmd, "update") for cmd in commands)
        has_install = any(_is_apt(cmd, "install") for cmd in commands)
        if has_update and not has_install:
            yield Finding(
                rule_id="DLA002",
                lineno=inst.lineno,
                severity=Severity.ERROR,
                message="apt-get update runs in a separate layer from apt-get install",
                suggestion="combine as: RUN apt-get update && apt-get install -y ...",
            )
        elif has_install and not has_update:
            yield Finding(
                rule_id="DLA002",
                lineno=inst.lineno,
                severity=Severity.WARNING,
                message="apt-get install without apt-get update in the same layer",
                suggestion="prefix the install with apt-get update &&",
            )


@rule("DLA003")
def apt_missing_cleanup(instructions: List[Instruction]) -> Iterable[Finding]:
    """apt lists left behind bloat the layer."""
    for inst in instructions:
        if not inst.is_run:
            continue
        commands = _commands(inst.args)
        if not any(_is_apt(cmd, "install") for cmd in commands):
            continue
        if "/var/lib/apt/lists" in inst.args:
            continue
        yield Finding(
            rule_id="DLA003",
            lineno=inst.lineno,
            severity=Severity.WARNING,
            message="apt-get install does not clean up /var/lib/apt/lists",
            suggestion="append: && rm -rf /var/lib/apt/lists/*",
        )


# ---------------------------------------------------------------------------
# Entry points
# ---------------------------------------------------------------------------


def run_rules(
    instructions: List[Instruction],
    enabled: Optional[Iterable[str]] = None,
) -> List[Finding]:
    """Run registered rules and return findings sorted by line number."""
    selected = set(enabled) if enabled is not None else set(RULES)
    unknown = selected - set(RULES)
    if unknown:
        raise KeyError(f"unknown rule(s): {', '.join(sorted(unknown))}")
    findings: List[Finding] = []
    for rule_id in sorted(selected):
        findings.extend(RULES[rule_id](instructions))
    return sorted(findings, key=lambda f: (f.lineno, f.rule_id))


def cache_score(findings: Iterable[Finding]) -> int:
    """Compute a 0-100 cache-efficiency score from findings."""
    penalty = sum(finding.severity.penalty for finding in findings)
    return max(0, 100 - penalty)
