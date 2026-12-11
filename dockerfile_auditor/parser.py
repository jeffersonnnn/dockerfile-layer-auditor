"""Dockerfile parsing utilities.

Turns raw Dockerfile text into a flat list of :class:`Instruction` objects,
resolving line continuations so that rules can reason about whole logical
instructions while still reporting the line the instruction started on.
"""

from __future__ import annotations

import re
import shlex
from dataclasses import dataclass, field
from typing import Dict, List, Optional

_DIRECTIVE_RE = re.compile(r"^#\s*([a-zA-Z]+)\s*=\s*(\S+)\s*$")
_FLAG_RE = re.compile(r"^--([\w-]+)(?:=(\S*))?\s*")

_VALID_ESCAPES = ("\\", "`")


@dataclass
class Instruction:
    """A single logical Dockerfile instruction."""

    keyword: str
    args: str
    line: int
    end_line: int
    raw: str
    flags: Dict[str, Optional[str]] = field(default_factory=dict)

    @property
    def tokens(self) -> List[str]:
        """Shell-like tokens of the arguments (flags excluded)."""
        try:
            return shlex.split(self.args, posix=True)
        except ValueError:
            # Unbalanced quotes: fall back to naive whitespace splitting.
            return self.args.split()

    @property
    def sources(self) -> List[str]:
        """Source paths for COPY/ADD (everything except the destination)."""
        if self.keyword not in ("COPY", "ADD"):
            return []
        args = self.args.strip()
        if args.startswith("["):
            # JSON form: ["src1", "src2", "dest"]
            parts = re.findall(r'"((?:[^"\\]|\\.)*)"', args)
        else:
            parts = self.tokens
        return parts[:-1] if len(parts) > 1 else []

    def __str__(self) -> str:  # pragma: no cover - convenience only
        return f"{self.line}: {self.keyword} {self.args}"


def _split_flags(args: str) -> (Dict[str, Optional[str]], str):
    flags: Dict[str, Optional[str]] = {}
    rest = args
    while True:
        match = _FLAG_RE.match(rest)
        if not match:
            break
        flags[match.group(1).lower()] = match.group(2)
        rest = rest[match.end():]
    return flags, rest.strip()


def _build(parts: List[str], start: int, end: int, raw_lines: List[str]) -> Optional[Instruction]:
    joined = " ".join(p for p in parts if p).strip()
    if not joined:
        return None
    pieces = joined.split(None, 1)
    keyword = pieces[0].upper()
    args = pieces[1] if len(pieces) > 1 else ""
    flags, args = _split_flags(args)
    return Instruction(
        keyword=keyword,
        args=args,
        line=start,
        end_line=end,
        raw="\n".join(raw_lines),
        flags=flags,
    )


def _read_directives(lines: List[str]) -> (str, int):
    """Consume leading parser directives, returning (escape_char, next_index)."""
    escape = "\\"
    idx = 0
    while idx < len(lines):
        match = _DIRECTIVE_RE.match(lines[idx].strip())
        if not match:
            break
        if match.group(1).lower() == "escape" and match.group(2) in _VALID_ESCAPES:
            escape = match.group(2)
        idx += 1
    return escape, idx


def parse_dockerfile(text: str) -> List[Instruction]:
    """Parse Dockerfile text into a list of instructions.

    Comment lines and blank lines that appear *inside* a continued
    instruction are skipped instead of terminating it, matching Docker's
    own behaviour. Trailing whitespace after the escape character is
    tolerated.
    """
    lines = text.splitlines()
    escape, first = _read_directives(lines)

    instructions: List[Instruction] = []
    buf: List[str] = []
    raw_buf: List[str] = []
    start: Optional[int] = None

    for index in range(first, len(lines)):
        raw = lines[index]
        stripped = raw.strip()
        lineno = index + 1

        if not stripped or stripped.startswith("#"):
            # Outside an instruction this is just noise; inside a
            # continuation Docker strips these lines without ending it.
            continue

        if start is None:
            start = lineno

        raw_buf.append(raw)
        content = raw.rstrip()
        if content.endswith(escape):
            buf.append(content[: -len(escape)].strip())
            continue

        buf.append(content.strip())
        inst = _build(buf, start, lineno, raw_buf)
        if inst is not None:
            instructions.append(inst)
        buf, raw_buf, start = [], [], None

    if buf and start is not None:
        # File ended in the middle of a continuation.
        inst = _build(buf, start, len(lines), raw_buf)
        if inst is not None:
            instructions.append(inst)

    return instructions


def parse_file(path: str) -> List[Instruction]:
    """Read and parse a Dockerfile from disk."""
    with open(path, "r", encoding="utf-8") as handle:
        return parse_dockerfile(handle.read())
