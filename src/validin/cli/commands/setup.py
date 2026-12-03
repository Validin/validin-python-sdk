"""`validin setup`: the one interactive command."""

from __future__ import annotations

import sys

from validin.cli import render
from validin._config import ENV_API_KEY, load_config
from validin.cli.config import output_format
from validin.cli.runner import EXIT_OK, EXIT_USAGE


def register(subparsers) -> None:
    p = subparsers.add_parser(
        "setup",
        help="Interactively save your API key, endpoint and output format, and set up tab completion "
             "(needs a terminal).",
        description="Verify your API key and endpoint, choose a default output format, "
                    "and save these settings to ~/.validin/config.json. You can also enable "
                    f"shell completion. For unattended setup, set {ENV_API_KEY} in the environment.",
    )
    p.set_defaults(setup=True)


def run(stdin=None, stdout=None, stderr=None) -> int:
    stdin, stdout, stderr = stdin or sys.stdin, stdout or sys.stdout, stderr or sys.stderr
    if not (render.is_tty(stdin) and render.is_tty(stdout)):
        render.write_fatal(
            {"code": "not_interactive", "status": None,
             "message": "`validin setup` is interactive and needs a terminal.",
             "hint": f"Set {ENV_API_KEY} (and optionally VALIDIN_BASE_URL) instead."},
            output_format(load_config()), stderr,
        )
        return EXIT_USAGE

    from validin.cli.onboarding import run_setup

    run_setup()
    return EXIT_OK
