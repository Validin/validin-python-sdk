#!/usr/bin/env python3
"""`validin setup` runs onboarding only when stdin and stdout are terminals (no network).

A real TTY can't be given to a subprocess here, so render.is_tty and run_setup are patched
in-process. The non-terminal refusal is shown over a pipe in tests/cli/account_commands.cli.
"""

from harness import show
from validin.cli import onboarding, render
from validin.cli.main import main

called = []
render.is_tty = lambda stream: True
onboarding.run_setup = lambda *a, **k: called.append(True)

print("# in a terminal, setup hands off to the onboarding flow and exits 0")
show("exit", main(["setup"]))
show("run_setup called", called)
