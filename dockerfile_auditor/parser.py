"""Parse Dockerfiles into a flat list of instructions.

The parser is deliberately small. It joins line continuations, skips
comments and blank lines, and records the original line number and build
stage of every instruction so that rules can report precise locations.
"""

from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path
from typing import Iterator, List, Tuple, Union

CONTINUATION = "\\"


@dataclass(frozen=True)
class Instruction:
    """A single logical Dockerfile instruction with its source location."""

    lineno: int
    keyword: str
    args: str
    stage: int = 0

    @property
    def is_run(self) -> bool:
        return self.keyword == "RUN"

    @property
    def is_copy(self) -> bool:
        return self.keyword in ("COPY", "ADD")


def _logical_lines(text: str) -> Iterator[Tuple[int, str]]:
    """Yield (starting line number, joined line) pairs."""
    buffer: List[str] = []
    start = 0
    for lineno, raw in enumerate(text.splitlines(), start=1):
        stripped = raw.strip()
        if not stripped or stripped.startswith("#"):
            # Comments and blank lines are ignored, even mid-continuation.
            continue
        if not buffer:
            start = lineno
        if stripped.endswith(CONTINUATION):
            buffer.append(stripped[:-1].strip())
            continue
        buffer.append(stripped)
        yield start, " ".join(part for part in buffer if part)
        buffer = []
    if buffer:
        yield start, " ".join(part for part in buffer if part)


def parse_dockerfile(text: str) -> List[Instruction]:
    """Parse Dockerfile source text into instructions."""
    instructions: List[Instruction] = []
    stage = -1
    for lineno, line in _logical_lines(text):
        keyword, _, args = line.partition(" ")
        keyword = keyword.upper()
        if keyword == "FROM":
            stage += 1
        instructions.append(
            Instruction(
                lineno=lineno,
                keyword=keyword,
                args=args.strip(),
                stage=max(stage, 0),
            )
        )
    return instructions


def parse_file(path: Union[str, Path]) -> List[Instruction]:
    """Read and parse a Dockerfile from disk."""
    return parse_dockerfile(Path(path).read_text(encoding="utf-8"))
