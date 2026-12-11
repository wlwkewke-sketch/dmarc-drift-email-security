"""Output rendering: plain-text tables and JSON, standard library only."""

from __future__ import annotations

import json
import sys
from collections.abc import Sequence
from typing import TextIO

__all__ = [
    "format_json",
    "format_table",
    "print_json",
    "print_table",
]


def _cell(value: object) -> str:
    if value is None:
        return ""
    return str(value).replace("\n", " ").replace("\r", " ")


def format_table(headers: Sequence[str], rows: Sequence[Sequence[object]]) -> str:
    """Render headers + rows as an aligned plain-text table (no borders)."""
    header_cells = [_cell(header) for header in headers]
    body = [[_cell(value) for value in row] for row in rows]
    widths = [len(header) for header in header_cells]
    for row in body:
        for index, value in enumerate(row):
            if index < len(widths):
                widths[index] = max(widths[index], len(value))

    def render(cells: Sequence[str]) -> str:
        padded = [
            cells[index].ljust(widths[index]) if index < len(widths) else cells[index]
            for index in range(max(len(widths), len(cells)))
        ]
        return "  ".join(padded).rstrip()

    lines = [render(header_cells), "  ".join("-" * width for width in widths)]
    lines.extend(render(row) for row in body)
    return "\n".join(lines)


def format_json(payload: object) -> str:
    """Render a payload as indented JSON text (ASCII-safe on any console)."""
    return json.dumps(payload, indent=2, ensure_ascii=True, default=str)


def print_table(
    headers: Sequence[str],
    rows: Sequence[Sequence[object]],
    file: TextIO | None = None,
) -> None:
    print(format_table(headers, rows), file=file or sys.stdout)


def print_json(payload: object, file: TextIO | None = None) -> None:
    print(format_json(payload), file=file or sys.stdout)
