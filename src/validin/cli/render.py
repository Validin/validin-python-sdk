"""Output rendering: one envelope in, five formats out.

Every command produces the same envelope (see ``ResultSet.to_envelope``).
This module only decides how it is printed:

- ``json``   the envelope; pretty on a terminal, one compact line in a pipe
- ``jsonl``  one record per line, no envelope
- ``csv``    one record per row, nested values JSON-encoded
- ``list``   the command's answer field, one unique value per line
- ``table``  the command's chosen columns, for people

Data goes to stdout. Counts, truncation notes and per-indicator errors go to
stderr, so piping stdout never mixes in commentary.
"""

from __future__ import annotations

import csv
import json
import os
import re
import shutil
import sys
from typing import Any, Iterable, Optional, Sequence, TextIO

FORMATS = ("table", "json", "jsonl", "csv", "list")


def is_tty(stream: TextIO) -> bool:
    try:
        return stream.isatty()
    except (AttributeError, ValueError):
        return False


def default_format(stream: TextIO = None) -> str:
    return "table" if is_tty(stream or sys.stdout) else "json"


def color_enabled(stream: TextIO) -> bool:
    return is_tty(stream) and not os.environ.get("NO_COLOR")


# C0 controls, DEL and C1 controls. Records carry attacker-written text (page
# titles, banners, open-directory filenames); printed raw, an ESC or a C1 CSI
# can repaint the terminal or, via OSC 52, write the clipboard.
_CONTROL = re.compile("[\x00-\x1f\x7f-\x9f]")
_C1_AND_DEL = re.compile("[\x7f-\x9f]")


def _escape_control(match: "re.Match[str]") -> str:
    return f"\\x{ord(match.group()):02x}"


def safe_text(value: Any) -> str:
    """``value`` as one line with every control character shown as ``\\xNN``."""
    return _CONTROL.sub(_escape_control, str(value))


def dumps(data: Any, *, pretty: bool) -> str:
    if pretty:
        text = json.dumps(data, indent=2, default=str, ensure_ascii=False)
    else:
        text = json.dumps(data, separators=(",", ":"), default=str, ensure_ascii=False)
    # json escapes C0 itself; DEL and C1 pass through with ensure_ascii=False.
    # Escaping them keeps the same JSON value and makes it safe to print.
    return _C1_AND_DEL.sub(lambda m: f"\\u{ord(m.group()):04x}", text)


# -- stdout -------------------------------------------------------------------

def render(
    envelope: dict,
    fmt: str,
    *,
    columns: Sequence[str] = (),
    list_field: Optional[str] = None,
    out: TextIO = None,
    err: TextIO = None,
) -> None:
    out = out or sys.stdout
    err = err or sys.stderr
    rows = envelope.get("results") or []

    if fmt == "json":
        out.write(dumps(envelope, pretty=is_tty(out)) + "\n")
        return  # errors are already inside the envelope

    if fmt == "jsonl":
        for row in rows:
            out.write(dumps(row, pretty=False) + "\n")
    elif fmt == "csv":
        _render_csv(rows, out, escape=is_tty(out))
    elif fmt == "list":
        # In a pipe, values go out as they are; a terminal gets them escaped.
        show = safe_text if is_tty(out) else str
        for value in _list_values(rows, list_field):
            out.write(f"{show(value)}\n")
    else:
        _render_table(rows, columns, out)
        _write_summary(envelope, err)

    write_errors(envelope.get("errors") or [], fmt, err)


def _list_values(rows: Sequence[dict], field: Any) -> list:
    # A command may name several fields (one per result kind): use the first present.
    if isinstance(field, (list, tuple)):
        field = next((f for f in field if any(_lookup(row, f) is not None for row in rows)), None)
    # Pass-through rows (e.g. project alerts) may lack the field: use each row's first value.
    if field and not any(_lookup(row, field) is not None for row in rows):
        field = None
    seen, values = set(), []
    for row in rows:
        value = _lookup(row, field) if field else next((v for v in row.values() if v is not None), None)
        # A list field (e.g. submit's domains) prints one line per plain value.
        items = value if (field and isinstance(value, list)) else [value]
        for item in items:
            if item in (None, "") or isinstance(item, (dict, list)):
                continue
            if item not in seen:
                seen.add(item)
                values.append(item)
    return values


def _lookup(row: dict, path: str) -> Any:
    """``a.b`` reads nested dicts, so columns can reach into ``response`` etc."""
    value: Any = row
    for part in path.split("."):
        if not isinstance(value, dict):
            return None
        value = value.get(part)
    return value


def _render_csv(rows: Sequence[dict], out: TextIO, *, escape: bool = False) -> None:
    fieldnames: list = []
    for row in rows:
        for key in row:
            if key not in fieldnames:
                fieldnames.append(key)
    writer = csv.DictWriter(out, fieldnames=fieldnames, extrasaction="ignore", lineterminator="\n")
    writer.writeheader()
    for row in rows:
        cells = {
            key: (dumps(value, pretty=False) if isinstance(value, (dict, list)) else value)
            for key, value in row.items()
        }
        if escape:
            cells = {key: (safe_text(v) if isinstance(v, str) else v) for key, v in cells.items()}
        writer.writerow(cells)


# -- table --------------------------------------------------------------------

_DATE_FIELDS = ("first_seen", "last_seen", "time", "timestamp", "not_before", "not_after",
                "registered", "expires", "updated", "fetched_at", "started_at", "ended_at")
_MAX_CELL = 60


def _scalar(column: str, value: Any) -> str:
    if isinstance(value, dict) and "value" in value:
        value = value["value"]  # an indicator {"value", "type"}
    if value is None:
        return ""
    if isinstance(value, bool):
        return "yes" if value else "no"
    if isinstance(value, (dict, list)):
        return dumps(value, pretty=False)
    text = str(value)
    if column.split(".")[-1] in _DATE_FIELDS and len(text) >= 10 and text[4:5] == "-":
        text = text[:10]  # ISO timestamp -> YYYY-MM-DD; JSON output keeps full precision
    return text


def _cell(column: str, value: Any) -> str:
    if isinstance(value, list):
        text = ", ".join(_scalar(column, item) for item in value)
    else:
        text = _scalar(column, value)
    text = safe_text(" ".join(text.split()))
    return text if len(text) <= _MAX_CELL else text[: _MAX_CELL - 1] + "…"


def _header(column: str) -> str:
    """``response.ip.value`` -> ``IP``: the last meaningful part of the path."""
    parts = [p for p in column.split(".") if p != "value"] or ["value"]
    return safe_text(parts[-1].upper())


def _render_table(rows: Sequence[dict], columns: Sequence[str], out: TextIO) -> None:
    if not rows:
        return
    # Drop columns that are empty in every row (e.g. last_seen on lookalikes). If
    # none survive, the rows have a different shape (query --field): show them as-is.
    columns = [c for c in columns if any(_lookup(row, c) not in (None, "", [], {}) for row in rows)]
    if not columns:
        columns = [key for key, value in rows[0].items() if not isinstance(value, (dict, list))]

    headers = [_header(c) for c in columns]
    cells = [[_cell(c, _lookup(row, c)) for c in columns] for row in rows]
    widths = [max(len(h), *(len(r[i]) for r in cells)) for i, h in enumerate(headers)]

    budget = shutil.get_terminal_size((160, 24)).columns
    while sum(widths) + 2 * (len(widths) - 1) > budget and max(widths) > 12:
        widest = widths.index(max(widths))
        widths[widest] -= 1

    def line(values: Sequence[str]) -> str:
        parts = []
        for value, width in zip(values, widths):
            value = value if len(value) <= width else value[: width - 1] + "…"
            parts.append(value.ljust(width))
        return "  ".join(parts).rstrip()

    bold = "\033[1m{}\033[0m" if color_enabled(out) else "{}"
    out.write(bold.format(line(headers)) + "\n")
    for row in cells:
        out.write(line(row) + "\n")


def _write_summary(envelope: dict, err: TextIO) -> None:
    count = envelope.get("count", 0)
    note = f"{count} result{'s' if count != 1 else ''}"
    if envelope.get("truncated"):
        note += " (truncated by the API limit; raise --limit or narrow the query)"
    err.write(note + "\n")


# -- stderr -------------------------------------------------------------------

def write_errors(errors: Sequence[dict], fmt: str, err: TextIO = None) -> None:
    """Per-indicator errors: JSON lines in machine formats, prose otherwise."""
    err = err or sys.stderr
    for error in errors:
        if fmt in ("json", "jsonl"):
            err.write(dumps({"error": error}, pretty=False) + "\n")
        else:
            subject = f"{safe_text(error['indicator'])}: " if error.get("indicator") else ""
            err.write(f"error: {subject}{safe_text(error.get('message'))} [{safe_text(error.get('code'))}]\n")


def write_note(message: str, fmt: str, err: TextIO = None) -> None:
    """Advice about a result that isn't an error, e.g. why it came back empty."""
    err = err or sys.stderr
    if fmt in ("json", "jsonl"):
        err.write(dumps({"note": message}, pretty=False) + "\n")
    else:
        err.write(f"note: {safe_text(message)}\n")


def write_fatal(error: dict, fmt: str, err: TextIO = None) -> None:
    """A failure that stopped the command; nothing is written to stdout."""
    err = err or sys.stderr
    if fmt in ("json", "jsonl"):
        err.write(dumps({"error": error}, pretty=False) + "\n")
    else:
        hint = error.get("hint")
        err.write(f"error: {safe_text(error.get('message'))} [{safe_text(error.get('code'))}]\n")
        if hint:
            err.write(f"hint: {safe_text(hint)}\n")
