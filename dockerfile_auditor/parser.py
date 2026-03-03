"""Parse Dockerfiles into a flat list of instructions.

The parser understands enough of the Dockerfile grammar to support layer
auditing: parser directives (``# escape=``), comments, blank lines and
line continuations. Each logical instruction keeps the line range it came
from so the report can point at the exact location.
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from pathlib import Path
from typing import List, Union

_DIRECTIVE_RE = re.compile(r"^#\s*([A-Za-z_]+)\s*=\s*(\S+)\s*$")
_VALID_ESCAPES = ("\\", "`")


@dataclass(frozen=True)
class Instruction:
    """A single logical Dockerfile instruction."""

    line: int
    end_line: int
    keyword: str
    arguments: str
    raw: str

    def __str__(self) -> str:
        return f"{self.keyword} {self.arguments}".strip()


def _build_instruction(parts: List[str], start: int, end: int) -> Instruction:
    joined = " ".join(part for part in parts if part)
    pieces = joined.split(None, 1)
    keyword = pieces[0].upper() if pieces else ""
    arguments = pieces[1].strip() if len(pieces) > 1 else ""
    return Instruction(
        line=start,
        end_line=end,
        keyword=keyword,
        arguments=arguments,
        raw=joined,
    )


def parse_dockerfile(text: str) -> List[Instruction]:
    """Parse Dockerfile source text into a list of :class:`Instruction`."""
    escape = "\\"
    instructions: List[Instruction] = []
    buffer: List[str] = []
    start_line = None
    in_directives = True
    lines = text.splitlines()

    for lineno, line in enumerate(lines, start=1):
        stripped = line.strip()

        if in_directives:
            match = _DIRECTIVE_RE.match(stripped)
            if match:
                name, value = match.group(1).lower(), match.group(2)
                if name == "escape" and value in _VALID_ESCAPES:
                    escape = value
                continue
            if stripped:
                in_directives = False

        # Comments and blank lines are ignored, even inside continuations.
        if not stripped or stripped.startswith("#"):
            continue

        if start_line is None:
            start_line = lineno

        if stripped.endswith(escape):
            buffer.append(stripped[: -len(escape)].rstrip())
            continue

        buffer.append(stripped)
        instructions.append(_build_instruction(buffer, start_line, lineno))
        buffer = []
        start_line = None

    if buffer and start_line is not None:
        instructions.append(_build_instruction(buffer, start_line, len(lines)))

    return instructions


def parse_file(path: Union[str, Path]) -> List[Instruction]:
    """Read and parse a Dockerfile from disk."""
    return parse_dockerfile(Path(path).read_text(encoding="utf-8"))
