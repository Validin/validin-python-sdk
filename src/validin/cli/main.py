"""Root CLI entry point."""

from __future__ import annotations

import argparse
import sys
from typing import List, Optional

from validin.cli import render
from validin._config import load_config
from validin.cli.config import output_format
from validin.cli.runner import EXIT_USAGE, Group, add_command, add_group, common_parent, execute


class _Parser(argparse.ArgumentParser):
    """argparse, but usage errors respect the output format (JSON for agents)."""

    def error(self, message: str) -> None:  # pragma: no cover - exercised via cli()
        fmt = _format_from_argv(sys.argv[1:])
        if fmt in ("json", "jsonl"):
            render.write_fatal({"code": "usage_error", "status": None, "message": message,
                                "hint": f"Run `{self.prog} --help`."}, fmt)
            sys.exit(EXIT_USAGE)
        super().error(message)


def _format_from_argv(argv: List[str]) -> str:
    for i, arg in enumerate(argv):
        if arg == "--json":
            return "json"
        if arg in ("-o", "--output") and i + 1 < len(argv):
            return argv[i + 1]
        if arg.startswith("--output="):
            return arg.split("=", 1)[1]
    return output_format(load_config())


def build_parser() -> argparse.ArgumentParser:
    import validin
    from validin.cli.commands import registry, setup

    parser = _Parser(
        prog="validin",
        description="Validin threat intelligence from the command line. "
                    "Choose your default output format with validin setup. "
                    "`validin commands --json` describes everything for scripts and agents.",
        epilog="examples:\n"
               "  validin setup\n"
               "  validin dns example.com\n"
               "  validin lookalikes acme.com -o list | validin reputation -\n"
               "  validin commands --json",
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    parser.add_argument("--version", action="version", version=validin.__version__)
    sub = parser.add_subparsers(dest="command", metavar="COMMAND", parser_class=_Parser)

    setup.register(sub)
    parent = common_parent()
    for entry in registry():
        if isinstance(entry, Group):
            add_group(sub, entry, parent)
        else:
            add_command(sub, entry, parent)
    return parser


def cli(argv: Optional[List[str]] = None) -> None:
    sys.exit(main(argv))


def main(argv: Optional[List[str]] = None) -> int:
    argv = sys.argv[1:] if argv is None else list(argv)
    if argv[:1] == ["__complete"]:  # hidden: called by the shell completion scripts
        from validin.cli.completion import run_complete
        return run_complete(argv[1:])

    parser = build_parser()
    args = parser.parse_args(argv)

    if args.command is None:
        parser.print_help()
        return 0
    try:
        if getattr(args, "setup", False):
            from validin.cli.commands import setup
            return setup.run()
        if getattr(args, "handler_command", None) is None:  # a group without its subcommand
            args.group_parser.print_help(sys.stderr)
            return EXIT_USAGE
        return execute(args)
    except KeyboardInterrupt:
        print("\nAborted.", file=sys.stderr)
        return 130
    except BrokenPipeError:  # e.g. `validin dns x | head -1`
        return 0
