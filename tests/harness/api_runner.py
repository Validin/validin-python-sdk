#!/usr/bin/env python3
"""Runs one `.sdk/` or `.cli/` fixture against the fake Validin API and prints what happened.

A fixture directory holds:

    responses.json   what the fake API answers (see fake_server.py); optional
    test_script      either an executable script (an SDK fixture is usually Python using
                     `harness.show`), or a plain file of shell lines run one by one (a CLI
                     fixture is usually `validin ...` lines); `#` lines are printed as comments

Each fixture runs in a fresh temporary HOME (so no ~/.validin/config.json leaks in) with
VALIDIN_BASE_URL pointed at the fake server and VALIDIN_API_KEY=test-key-1234. `validin`
on the PATH runs the CLI from this checkout's src/.

The output, which the baseline compares, is the script's stdout, stderr and exit status and
the requests the fake API received (after each line, for a line script), then any `times`
rule that was not used up.
The server's address and the temp directory are replaced by fixed placeholders so the
output does not depend on the port or path a run got.
"""

import json
import os
import shutil
import subprocess
import sys
import tempfile

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from harness.fake_server import FakeServer  # noqa: E402

API_KEY = "test-key-1234"
FAKE_URL = "http://fake-validin"


def main():
    if len(sys.argv) != 2:
        sys.exit(f"Usage: {sys.argv[0]} <fixture directory>")
    fixture = os.path.abspath(sys.argv[1])
    script = os.path.join(fixture, "test_script")
    if not os.path.exists(script):
        sys.exit(f"{fixture}: no test_script")

    tmp = tempfile.mkdtemp(prefix="validin-test-")
    try:
        with FakeServer(os.path.join(fixture, "responses.json")) as server:
            env = fixture_env(tmp, server)

            def sanitize(text):
                return text.replace(server.url, FAKE_URL).replace(f"127.0.0.1:{server.port}",
                                                                 "fake-validin").replace(tmp, "<TMPDIR>")

            if os.access(script, os.X_OK):
                run_executable(script, fixture, env, sanitize)
                print()
                print("== REQUESTS ==")
                print_requests(server.requests, sanitize)
            else:
                run_lines(script, fixture, env, sanitize, server)
            print_unused(server)
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


def fixture_env(tmp, server):
    home = os.path.join(tmp, "home")
    bin_dir = os.path.join(tmp, "bin")
    os.makedirs(home)
    os.makedirs(bin_dir)
    shim = os.path.join(bin_dir, "validin")
    with open(shim, "w") as f:
        f.write(f'#!/bin/sh\nexec "{sys.executable}" -c '
                '"import sys; from validin.cli.main import main; sys.exit(main())" "$@"\n')
    os.chmod(shim, 0o755)

    env = {k: v for k, v in os.environ.items() if not k.startswith("VALIDIN_")}
    env.update({
        "HOME": home,
        "TMPDIR": tmp,
        "PATH": bin_dir + os.pathsep + env.get("PATH", ""),
        "VALIDIN_BASE_URL": server.url,
        "VALIDIN_API_KEY": API_KEY,
        # waits (rate limit, retry backoff, scan polling) advance a virtual clock instead
        "VALIDIN_TEST_FAKE_CLOCK": "1",
        "NO_COLOR": "1",
        "COLUMNS": "160",
        "LC_ALL": "C.UTF-8",
        "TZ": "UTC",
    })
    return env


def print_stream(label, text, sanitize):
    if not text:
        return
    print(f"[{label}]")
    text = sanitize(text)
    print(text, end="" if text.endswith("\n") else "\n")


def run_executable(script, fixture, env, sanitize):
    proc = subprocess.run([script], cwd=fixture, env=env, capture_output=True, text=True)
    print_stream("stdout", proc.stdout, sanitize)
    print_stream("stderr", proc.stderr, sanitize)
    print(f"[exit {proc.returncode}]")


def run_lines(script, fixture, env, sanitize, server):
    """Each command, then what it printed, its exit status and the requests it made."""
    with open(script) as f:
        lines = [line.rstrip("\n") for line in f]
    started = after_comment = False
    for line in lines:
        if not line.strip():
            continue
        if started and not after_comment:
            print()
        started = True
        if line.startswith("#"):
            print(line)
            after_comment = True
            continue
        after_comment = False
        print(f"$ {line}")
        seen = len(server.requests)
        proc = subprocess.run(line, shell=True, cwd=fixture, env=env, capture_output=True, text=True)
        print_stream("stdout", proc.stdout, sanitize)
        print_stream("stderr", proc.stderr, sanitize)
        print(f"[exit {proc.returncode}]")
        print("[requests]")
        print_requests(server.requests[seen:], sanitize)


def print_requests(requests, sanitize):
    if not requests:
        print("(none)")
    for req in requests:
        query = "&".join(f"{k}={v}" for k, v in req["query"])
        line = f"{req['method']} {req['path']}{'?' + query if query else ''} -> {req['status']}"
        if not req["matched"]:
            line += " (no fake response)"
        print(line)
        if req["authorization"] != f"Bearer {API_KEY}":
            print(f"  Authorization: {req['authorization']}")
        if req["body"] is not None:
            body = req["body"]
            text = json.dumps(body, indent=2, sort_keys=True) if not isinstance(body, str) else body
            for body_line in sanitize(text).splitlines():
                print(f"  {body_line}")


def print_unused(server):
    unused = server.unused_rules()
    if unused:
        print()
        print("== UNUSED RESPONSES ==")
        for rule in unused:
            print(f"{rule.method} {rule.path}: {rule.remaining} left")


if __name__ == "__main__":
    main()
