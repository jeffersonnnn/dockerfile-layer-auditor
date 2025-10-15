"""Dockerfile parsing utilities.

The parser turns raw Dockerfile text into a list of :class:`Instruction`
objects. Each instruction knows the physical line range it spans, which
build stage it belongs to, and how to expose its arguments in a form that
the audit rules can consume without re-parsing strings themselves.
"""

from __future__ import annotations

import json
import re
import shlex
from dataclasses import dataclass
from pathlib import Path
from typing import Dict, Iterator, List, Optional, Sequence, Tuple, Union

__all__ = [
    "Instruction",
    "ParseError",
    "parse_dockerfile",
    "parse_file",
]

_DIRECTIVE_RE = re.compile(r"^#\s*([A-Za-z][A-Za-z0-9_-]*)\s*=\s*(.+?)\s*$")
_INSTRUCTION_RE = re.compile(r"^([A-Za-z]+)(?:\s+(.*))?$", re.DOTALL)
_VALID_ESCAPES = ("\\", "`")


class ParseError(ValueError):
    """Raised when a Dockerfile line cannot be interpreted."""

    def __init__(self, message: str, lineno: int) -> None:
        super().__init__(f"line {lineno}: {message}")
        self.lineno = lineno


@dataclass(frozen=True)
class Instruction:
    """A single logical Dockerfile instruction."""

    keyword: str
    args: str
    line_start: int
    line_end: int
    stage: int = 0
    raw: str = ""

    @property
    def lineno(self) -> int:
        """Line number used when reporting findings."""
        return self.line_start

    def is_json_form(self) -> bool:
        """Return True when arguments use exec (JSON array) form."""
        return self.json_args() is not None

    def json_args(self) -> Optional[List[str]]:
        """Return decoded JSON-form arguments, or None for shell form."""
        stripped = self.args.strip()
        if not (stripped.startswith("[") and stripped.endswith("]")):
            return None
        try:
            value = json.loads(stripped)
        except ValueError:
            return None
        if isinstance(value, list) and all(isinstance(v, str) for v in value):
            return value
        return None

    def command_text(self) -> str:
        """Return the command as a single string regardless of form."""
        parts = self.json_args()
        if parts is not None:
            return " ".join(parts)
        return self.args

    def _tokens(self) -> List[str]:
        parts = self.json_args()
        if parts is not None:
            return list(parts)
        try:
            return shlex.split(self.args, posix=True)
        except ValueError:
            return self.args.split()

    def flags(self) -> Dict[str, str]:
        """Return leading ``--flag[=value]`` options (e.g. ``--from``)."""
        result: Dict[str, str] = {}
        for token in self._split_flags()[0]:
            name, _, value = token[2:].partition("=")
            result[name.lower()] = value
        return result

    def _split_flags(self) -> Tuple[List[str], List[str]]:
        tokens = self._tokens()
        if self.json_args() is not None:
            return [], tokens
        flags: List[str] = []
        index = 0
        while index < len(tokens) and tokens[index].startswith("--"):
            flags.append(tokens[index])
            index += 1
        return flags, tokens[index:]

    def copy_sources(self) -> List[str]:
        """Return source paths for COPY/ADD instructions.

        The destination (last positional argument) is excluded. For other
        instructions an empty list is returned.
        """
        if self.keyword not in ("COPY", "ADD"):
            return []
        positional = self._split_flags()[1]
        if len(positional) < 2:
            return []
        return positional[:-1]

    def copy_destination(self) -> Optional[str]:
        """Return the destination path for COPY/ADD instructions."""
        if self.keyword not in ("COPY", "ADD"):
            return None
        positional = self._split_flags()[1]
        return positional[-1] if len(positional) >= 2 else None


def _read_directives(lines: Sequence[str]) -> Dict[str, str]:
    """Parse parser directives that may appear at the very top of the file."""
    directives: Dict[str, str] = {}
    for line in lines:
        match = _DIRECTIVE_RE.match(line.strip())
        if not match:
            break
        key = match.group(1).lower()
        if key in directives:
            break
        directives[key] = match.group(2)
    return directives


def _logical_lines(
    lines: Sequence[str], escape: str
) -> Iterator[Tuple[int, int, str, str]]:
    """Yield (start, end, joined_text, raw_text) for each logical line.

    Comments and blank lines are skipped, including those that appear in
    the middle of a continued instruction, mirroring BuildKit behaviour.
    """
    buffer: List[str] = []
    raw: List[str] = []
    start: Optional[int] = None
    last = 0

    for idx, line in enumerate(lines, start=1):
        stripped = line.strip()
        is_filler = not stripped or stripped.startswith("#")

        if start is None:
            if is_filler:
                continue
            start = idx
        elif is_filler:
            raw.append(line)
            continue

        raw.append(line)
        last = idx
        content = line.rstrip()
        if content.endswith(escape):
            buffer.append(content[: -len(escape)].strip())
            continue

        buffer.append(content.strip())
        yield start, idx, " ".join(p for p in buffer if p), "\n".join(raw)
        buffer, raw, start = [], [], None

    if start is not None and buffer:
        yield start, last, " ".join(p for p in buffer if p), "\n".join(raw)


def parse_dockerfile(text: str) -> List[Instruction]:
    """Parse Dockerfile source text into a list of instructions."""
    lines = text.splitlines()
    directives = _read_directives(lines)
    escape = directives.get("escape", "\\")
    if escape not in _VALID_ESCAPES:
        raise ParseError(f"invalid escape directive {escape!r}", 1)

    instructions: List[Instruction] = []
    stage = -1
    for start, end, joined, raw in _logical_lines(lines, escape):
        match = _INSTRUCTION_RE.match(joined)
        if not match:
            raise ParseError(f"unable to parse instruction: {joined!r}", start)
        keyword = match.group(1).upper()
        args = (match.group(2) or "").strip()
        if keyword == "FROM":
            stage += 1
        instructions.append(
            Instruction(
                keyword=keyword,
                args=args,
                line_start=start,
                line_end=end,
                stage=max(stage, 0),
                raw=raw,
            )
        )
    return instructions


def parse_file(path: Union[str, Path]) -> List[Instruction]:
    """Read and parse a Dockerfile from disk."""
    text = Path(path).read_text(encoding="utf-8")
    return parse_dockerfile(text)
