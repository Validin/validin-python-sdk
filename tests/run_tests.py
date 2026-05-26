#!/usr/bin/env python3
"""
Baseline test runner for the Validin Python SDK.

Each test_*.py script is run as a subprocess; its stdout is compared
against the matching *.baseline file.  Trailing whitespace is stripped
from every line before comparison so the suite works on Windows too.

Usage:
  python3 tests/run_tests.py            # run all tests
  python3 tests/run_tests.py -b         # create / update all baselines
  python3 tests/run_tests.py -b test_dns.py   # update one baseline
  python3 tests/run_tests.py -v         # verbose (show passing names too)
"""

from __future__ import annotations

import argparse
import difflib
import subprocess
import sys
from pathlib import Path

HERE = Path(__file__).parent
SCRIPTS = HERE / "scripts"


def normalize(text: str) -> str:
    """Strip trailing whitespace from every line; ensure one trailing newline."""
    lines = [line.rstrip() for line in text.splitlines()]
    while lines and lines[-1] == "":
        lines.pop()
    return ("\n".join(lines) + "\n") if lines else ""


def show_diff(expected: str, actual: str, name: str) -> None:
    diff = difflib.unified_diff(
        expected.splitlines(keepends=True),
        actual.splitlines(keepends=True),
        fromfile=name + ".baseline",
        tofile=name + " (actual)",
        lineterm="",
    )
    for line in diff:
        print("  " + line.rstrip())


def run_one(test_path: Path, *, update: bool, verbose: bool) -> str:
    """Run one test script; compare or update its baseline. Returns status."""
    baseline_path = Path(str(test_path) + ".baseline")

    proc = subprocess.run(
        [sys.executable, str(test_path)],
        capture_output=True,
        text=True,
        cwd=test_path.parent,
    )

    raw = proc.stdout
    if proc.returncode != 0 and not raw.strip():
        raw = "<exit {}>\n{}\n".format(proc.returncode, proc.stderr.strip())

    actual = normalize(raw)

    if update:
        baseline_path.write_text(actual, encoding="utf-8", newline="\n")
        print("updated   " + test_path.name)
        return "updated"

    if not baseline_path.exists():
        print("skipped   " + test_path.name + "  (no .baseline file)")
        return "skipped"

    expected = normalize(baseline_path.read_text(encoding="utf-8"))

    if actual == expected:
        if verbose:
            print("passed    " + test_path.name)
        return "passed"

    print("FAILED    " + test_path.name)
    show_diff(expected, actual, test_path.name)
    if proc.stderr.strip():
        print("  stderr: " + proc.stderr.strip()[:400])
    return "failed"


def collect(paths: list[str]) -> list[Path]:
    if paths:
        result = []
        for p in paths:
            pp = Path(p)
            if pp.is_dir():
                result.extend(sorted(pp.glob("test_*.py")))
            else:
                # Resolve relative paths against scripts/ first, then HERE
                if not pp.is_absolute():
                    candidate = SCRIPTS / pp
                    pp = candidate if candidate.exists() else HERE / pp
                result.append(pp)
        return result
    return sorted(SCRIPTS.glob("test_*.py"))


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__,
                                     formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("-b", "--update-baselines", action="store_true",
                        help="Create or update baseline files from current output")
    parser.add_argument("-v", "--verbose", action="store_true",
                        help="Print each passing test name")
    parser.add_argument("files", nargs="*",
                        help="Specific test files to run (default: all test_*.py)")
    args = parser.parse_args()

    tests = collect(args.files)
    if not tests:
        sys.exit("No test files found.")

    counts: dict[str, int] = {}
    for test_path in tests:
        status = run_one(test_path, update=args.update_baselines, verbose=args.verbose)
        counts[status] = counts.get(status, 0) + 1

    parts = []
    for key in ("passed", "failed", "updated", "skipped"):
        if counts.get(key):
            parts.append("{}: {}".format(key.capitalize(), counts[key]))
    print("; ".join(parts) if parts else "No tests run.")

    if counts.get("failed"):
        sys.exit(1)


if __name__ == "__main__":
    main()
