"""Stdlib-only terminal primitives for the interactive CLI (styles, spinner, menus)."""

from __future__ import annotations

import itertools
import os
import sys
import threading
from typing import Optional, Sequence


def _color_enabled() -> bool:
    if os.environ.get("NO_COLOR"):
        return False
    return sys.stdout.isatty()


_COLOR = _color_enabled()


def _style(code: str):
    def apply(text: str) -> str:
        return f"\033[{code}m{text}\033[0m" if _COLOR else text
    return apply


bold = _style("1")
dim = _style("2")
red = _style("31")
green = _style("32")
yellow = _style("33")
cyan = _style("36")

CHECK = green("✓")
CROSS = red("✗")
WARN = yellow("!")


def mask_key(key: Optional[str]) -> str:
    if not key:
        return "not set"
    return f"…{key[-4:]}" if len(key) > 8 else "set"


def prompt(label: str, default: Optional[str] = None) -> str:
    """input() with an optional default shown in brackets; Enter keeps the default."""
    suffix = f" {dim('[' + default + ']')}" if default else ""
    raw = input(f"{label}{suffix}: ").strip()
    return raw or (default or "")


class Spinner:
    """Context manager that animates a status line while a blocking call runs."""

    _FRAMES = "⠋⠙⠹⠸⠼⠴⠦⠧⠇⠏"

    def __init__(self, message: str) -> None:
        self.message = message
        self._stop = threading.Event()
        self._thread: Optional[threading.Thread] = None

    def __enter__(self) -> "Spinner":
        if sys.stdout.isatty():
            self._thread = threading.Thread(target=self._spin, daemon=True)
            self._thread.start()
        else:
            print(f"{self.message}…")
        return self

    def __exit__(self, *exc) -> None:
        self._stop.set()
        if self._thread:
            self._thread.join()
            sys.stdout.write("\r\033[K")
            sys.stdout.flush()

    def _spin(self) -> None:
        for frame in itertools.cycle(self._FRAMES):
            sys.stdout.write(f"\r{cyan(frame)} {self.message}")
            sys.stdout.flush()
            if self._stop.wait(0.08):
                break


def select(title: str, choices: Sequence[str], current: Optional[str] = None) -> str:
    """Arrow-key selection menu; falls back to a numbered prompt without termios."""
    choices = list(choices)
    idx = choices.index(current) if current in choices else 0

    try:
        import termios
        import tty
    except ImportError:
        termios = None

    if termios is None or not sys.stdin.isatty():
        print(title)
        for i, c in enumerate(choices, 1):
            print(f"  {i}) {c}")
        raw = input(f"Select [{idx + 1}]: ").strip()
        if raw.isdigit() and 1 <= int(raw) <= len(choices):
            return choices[int(raw) - 1]
        return choices[idx]

    n = len(choices)

    def draw(first: bool = False) -> None:
        if not first:
            sys.stdout.write(f"\033[{n + 1}A\033[J")
        sys.stdout.write(f"{title} {dim('(↑↓ to move, Enter to select)')}\r\n")
        for i, c in enumerate(choices):
            line = cyan(f"  ❯ {c}") if i == idx else f"    {c}"
            sys.stdout.write(line + "\r\n")
        sys.stdout.flush()

    fd = sys.stdin.fileno()
    old = termios.tcgetattr(fd)
    sys.stdout.write("\033[?25l")  # hide cursor while the menu is live
    draw(first=True)
    try:
        tty.setraw(fd)
        while True:
            ch = sys.stdin.read(1)
            if ch == "\x1b":
                if sys.stdin.read(1) == "[":
                    arrow = sys.stdin.read(1)
                    if arrow == "A":
                        idx = (idx - 1) % n
                    elif arrow == "B":
                        idx = (idx + 1) % n
            elif ch == "k":
                idx = (idx - 1) % n
            elif ch == "j":
                idx = (idx + 1) % n
            elif ch in ("\r", "\n"):
                break
            elif ch in ("\x03", "\x04"):
                raise KeyboardInterrupt
            draw()
    finally:
        termios.tcsetattr(fd, termios.TCSADRAIN, old)
        sys.stdout.write("\033[?25h")
        sys.stdout.flush()

    return choices[idx]
