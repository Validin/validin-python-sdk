"""`validin setup`: the one interactive command."""

from __future__ import annotations

import sys

from validin.cli import render
from validin.cli.config import ENV_API_KEY
from validin.cli.runner import EXIT_OK, EXIT_USAGE


def register(subparsers) -> None:
    p = subparsers.add_parser(
        "setup",
        help="Interactively save your API key and endpoint, and set up tab completion "
             "(needs a terminal).",
        description="Prompts for an API key (input hidden) and endpoint, verifies them against "
                    f"the API, and saves them to ~/.validin/config.json. Then offers tab completion "
                    "for bash, zsh or fish (rerun it to refresh). In scripts or agents, "
                    f"set {ENV_API_KEY} instead.",
    )
    p.set_defaults(setup=True)


def run(stdin=None, stdout=None, stderr=None) -> int:
    stdin, stdout, stderr = stdin or sys.stdin, stdout or sys.stdout, stderr or sys.stderr
    if not (render.is_tty(stdin) and render.is_tty(stdout)):
        render.write_fatal(
            {"code": "not_interactive", "status": None,
             "message": "`validin setup` is interactive and needs a terminal.",
             "hint": f"Set {ENV_API_KEY} (and optionally VALIDIN_BASE_URL) instead."},
            render.default_format(stdout), stderr,
        )
        return EXIT_USAGE

    from validin.cli.onboarding import run_setup

    run_setup()
    return EXIT_OK
