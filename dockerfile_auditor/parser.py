"""Parsing of Dockerfiles into structured, line-aware instructions.

The parser is intentionally lightweight: it does not try to fully emulate
BuildKit, but it understands everything the auditor's rules depend on:

* parser directives (only ``escape`` affects parsing)
* comments and blank lines, including those inside line continuations
* line continuations using the active escape character
* leading ``--flag`` options (e.g. ``COPY --from=builder``)
* JSON exec form arguments (e.g. ``CMD ["python", "app.py"]``)
* build stages delimited by ``FROM``
"""

from __future__ import annotations

import json
import re
from dataclasses import dataclass
from pathlib import Path
from typing import Dict, List, Optional, Tuple, Union

KNOWN_INSTRUCTIONS = frozenset(
    {
        "ADD",
        "ARG",
        "CMD",
        "COPY",
        "ENTRYPOINT",
        "ENV",
        "EXPOSE",
        "FROM",
        "HEALTHCHECK",
        "LABEL",
        "MAINTAINER",
        "ONBUILD",
        "RUN",
        "SHELL",
        "STOPSIGNAL",
        "USER",
        "VOLUME",
        "WORKDIR",
    }
)

_DIRECTIVE_RE = re.compile(r"^#\s*([a-zA-Z][a-zA-Z0-9_-]*)\s*=\s*(\S+)\s*$")
_DEFAULT_ESCAPE = "\\"
_VALID_ESCAPES = ("\\", "`")


@dataclass(frozen=True)
class Instruction:
    """A single logical Dockerfile instruction.

    Attributes:
        keyword: Upper-cased instruction name, e.g. ``RUN``.
        arguments: Argument text with continuations joined and flags removed.
        line: 1-based line number where the instruction starts.
        end_line: 1-based line number where the instruction ends.
        stage: Zero-based build stage index, or ``-1`` for instructions
            (typically ``ARG``) that appear before the first ``FROM``.
        flags: Leading ``--name[=value]`` options as ``(name, value)`` pairs.
    """

    keyword: str
    arguments: str
    line: int
    end_line: int
    stage: int = -1
    flags: Tuple[Tuple[str, Optional[str]], ...] = ()

    @property
    def is_known(self) -> bool:
        return self.keyword in KNOWN_INSTRUCTIONS

    @property
    def flag_map(self) -> Dict[str, Optional[str]]:
        return dict(self.flags)

    def has_flag(self, name: str) -> bool:
        return any(flag == name for flag, _ in self.flags)

    def exec_args(self) -> Optional[List[str]]:
        """Return arguments as a list if written in JSON exec form, else None."""
        text = self.arguments.strip()
        if not (text.startswith("[") and text.endswith("]")):
            return None
        try:
            value = json.loads(text)
        except ValueError:
            return None
        if isinstance(value, list) and all(isinstance(v, str) for v in value):
            return value
        return None

    @property
    def is_exec_form(self) -> bool:
        return self.exec_args() is not None

    @property
    def location(self) -> str:
        if self.line == self.end_line:
            return f"line {self.line}"
        return f"lines {self.line}-{self.end_line}"


def _detect_escape(lines: List[str]) -> str:
    """Read parser directives at the top of the file to find the escape char."""
    escape = _DEFAULT_ESCAPE
    for raw in lines:
        match = _DIRECTIVE_RE.match(raw.strip())
        if not match:
            break
        name, value = match.group(1).lower(), match.group(2)
        if name == "escape" and value in _VALID_ESCAPES:
            escape = value
    return escape


def _split_flags(rest: str) -> Tuple[Tuple[Tuple[str, Optional[str]], ...], str]:
    """Peel leading ``--flag`` tokens off an argument string."""
    flags: List[Tuple[str, Optional[str]]] = []
    remaining = rest.lstrip()
    while remaining.startswith("--"):
        token, _, tail = remaining.partition(" ")
        name, sep, value = token[2:].partition("=")
        if not name:
            break
        flags.append((name.lower(), value if sep else None))
        remaining = tail.lstrip()
    return tuple(flags), remaining


def _build_instruction(parts: List[str], start: int, end: int, stage: int) -> Instruction:
    joined = " ".join(part.strip() for part in parts if part.strip())
    keyword, _, rest = joined.partition(" ")
    keyword = keyword.upper()
    flags, arguments = _split_flags(rest)
    return Instruction(
        keyword=keyword,
        arguments=arguments.strip(),
        line=start,
        end_line=end,
        stage=stage,
        flags=flags,
    )


def parse_dockerfile(text: str) -> List[Instruction]:
    """Parse Dockerfile source text into a list of instructions."""
    lines = text.splitlines()
    escape = _detect_escape(lines)

    instructions: List[Instruction] = []
    buffer: List[str] = []
    start_line = 0
    stage = -1

    def flush(end_line: int) -> None:
        nonlocal stage
        instruction = _build_instruction(buffer, start_line, end_line, stage)
        if instruction.keyword == "FROM":
            stage += 1
            instruction = Instruction(
                keyword=instruction.keyword,
                arguments=instruction.arguments,
                line=instruction.line,
                end_line=instruction.end_line,
                stage=stage,
                flags=instruction.flags,
            )
        instructions.append(instruction)

    for lineno, raw in enumerate(lines, start=1):
        stripped = raw.strip()
        # Comments and blank lines are ignored both between instructions and
        # inside continuations (Docker drops them before joining).
        if not stripped or stripped.startswith("#"):
            continue
        if not buffer:
            start_line = lineno

        content = raw.rstrip()
        if content.endswith(escape):
            buffer.append(content[: -len(escape)])
            continue

        buffer.append(content)
        flush(lineno)
        buffer = []

    if buffer:
        # Trailing continuation at EOF: keep what we have rather than failing.
        flush(len(lines))

    return instructions


def parse_file(path: Union[str, Path]) -> List[Instruction]:
    """Read and parse a Dockerfile from disk."""
    return parse_dockerfile(Path(path).read_text(encoding="utf-8"))
