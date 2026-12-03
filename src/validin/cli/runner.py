"""Shared command plumbing: one place for input, client, errors, output and exit codes.

A command is declared as a :class:`Command`: its options, which indicator
types it accepts, a handler ``(client, ctx) -> ResultSet`` and how its
results print as a table / list. :func:`execute` does everything else, so
every command behaves the same way for people and for agents.
"""

from __future__ import annotations

import argparse
import sys
from dataclasses import dataclass, field
from typing import Any, Callable, Iterable, Iterator, List, Optional, Sequence, TextIO

# `requests` is imported lazily (in execute): building the parser for --help
# and shell completion shouldn't pay ~100ms for it.
from validin.errors import ApiError, AuthError
from validin.indicator import Indicator, IndicatorType, infer_indicator_type
from validin.result_set import ResultSet
from validin.cli import render
from validin._config import ENV_API_KEY
from validin.cli.config import OUTPUT_FORMATS, resolve_settings

# Exit codes (documented in `validin commands`).
EXIT_OK = 0          # success, including zero results
EXIT_ERROR = 1       # the API or network failed the request
EXIT_USAGE = 2       # bad arguments or input
EXIT_AUTH = 3        # missing or rejected API key
EXIT_RATE_LIMIT = 4  # rate limited or out of quota
EXIT_PARTIAL = 5     # some indicators failed, others returned results

EXIT_CODES = {
    EXIT_OK: "success (including zero results)",
    EXIT_ERROR: "API or network error",
    EXIT_USAGE: "invalid arguments or input",
    EXIT_AUTH: "missing or rejected API key",
    EXIT_RATE_LIMIT: "rate limited or quota exhausted",
    EXIT_PARTIAL: "some indicators failed; the rest returned results",
}

# Options every command accepts; not echoed in the envelope's "query".
GLOBAL_DESTS = frozenset({"output", "api_key", "endpoint", "as_type", "indicators",
                          "command", "handler_command"})


class CliError(Exception):
    """A failure that stops the command: rendered on stderr with an exit code."""

    def __init__(self, code: str, message: str, exit_code: int, *, status: Optional[int] = None,
                 hint: Optional[str] = None):
        super().__init__(message)
        self.code = code
        self.message = message
        self.exit_code = exit_code
        self.status = status
        self.hint = hint

    def to_dict(self) -> dict:
        data = {"code": self.code, "status": self.status, "message": self.message}
        if self.hint:
            data["hint"] = self.hint
        return data


def usage_error(message: str, hint: Optional[str] = None) -> CliError:
    return CliError("usage_error", message, EXIT_USAGE, hint=hint)


# -- command declaration ------------------------------------------------------

class OpenChoices(tuple):
    """Known values for an option that also accepts others.

    Shell completion and `validin commands` list the known values, but argparse
    lets any value through (the API takes names beyond the documented lists).
    """

    def __contains__(self, item: object) -> bool:
        return True


@dataclass
class Option:
    flags: Sequence[str]
    help: str
    kwargs: dict = field(default_factory=dict)

    @property
    def dest(self) -> str:
        if "dest" in self.kwargs:
            return self.kwargs["dest"]
        long = next((f for f in self.flags if f.startswith("--")), self.flags[0])
        return long.lstrip("-").replace("-", "_")

    def describe(self) -> dict:
        action = self.kwargs.get("action")
        kind = "flag" if action == "store_true" else getattr(self.kwargs.get("type"), "__name__", "string")
        data = {"flags": list(self.flags), "type": kind, "help": self.help}
        if "choices" in self.kwargs:
            data["choices"] = list(self.kwargs["choices"])
            if isinstance(self.kwargs["choices"], OpenChoices):
                data["other_values_allowed"] = True
        if self.kwargs.get("default") not in (None, False):
            data["default"] = self.kwargs["default"]
        if self.kwargs.get("required"):
            data["required"] = True
        return data


@dataclass
class Positional:
    """A non-indicator positional argument (a query string, a target domain)."""

    name: str
    help: str
    # argparse nargs. None means exactly one argument.
    nargs: Optional[str] = None


@dataclass
class Command:
    name: str
    summary: str
    handler: Callable[[Any, "Context"], Any]
    options: List[Option] = field(default_factory=list)
    # Indicator types this command accepts; empty means it takes no indicators.
    indicator_types: Sequence[IndicatorType] = ()
    # One Positional or a list of them; they come before any indicators.
    positional: Any = None
    # Rewrites each raw indicator before typing, e.g. dropping a "*." prefix.
    normalize: Optional[Callable[[str], str]] = None
    columns: Sequence[str] = ()
    list_field: Any = None  # a field, or several to try in order (first present wins)
    fields: Sequence[str] = ()
    examples: Sequence[str] = ()
    needs_client: bool = True
    aliases: Sequence[str] = ()
    # Set when the command lives in a Group: "opendirs lookup".
    full_name: Optional[str] = None

    def __post_init__(self) -> None:
        self.full_name = self.full_name or self.name

    @property
    def positionals(self) -> List[Positional]:
        if self.positional is None:
            return []
        return list(self.positional) if isinstance(self.positional, (list, tuple)) else [self.positional]

    def describe(self) -> dict:
        data: dict = {"name": self.full_name, "summary": self.summary}
        if self.aliases:
            data["aliases"] = list(self.aliases)
        if self.indicator_types:
            data["indicators"] = {
                "types": [t.value for t in self.indicator_types],
                "multiple": True,
                "stdin": "omit indicators or pass '-' alone to read stdin, one per line",
            }
        if self.positionals:
            data["arguments"] = [{"name": p.name, "help": p.help, **({"multiple": True} if p.nargs in ("*", "+") else {})}
                                 for p in self.positionals]
        data["options"] = [o.describe() for o in self.options]
        data["output"] = {
            "fields": list(self.fields or self.columns),
            "table_columns": list(self.columns),
            "list_field": self.list_field,
        }
        data["examples"] = list(self.examples)
        return data


@dataclass
class Group:
    """A command with subcommands, e.g. ``validin opendirs lookup``."""

    name: str
    summary: str
    commands: List[Command]

    def __post_init__(self) -> None:
        for command in self.commands:
            command.full_name = f"{self.name} {command.name}"


@dataclass
class Context:
    args: argparse.Namespace
    settings: dict
    indicators: List[Indicator] = field(default_factory=list)
    input_errors: List[dict] = field(default_factory=list)
    stdin: Optional[TextIO] = None
    # The output format being rendered (table, json, jsonl, csv, list).
    fmt: Optional[str] = None
    # Where notes and warnings go (stderr unless a caller redirects it).
    err: Optional[TextIO] = None

    def read_text(self, path: Optional[str]) -> str:
        """Contents of a file argument; '-' reads stdin."""
        if path in (None, "-"):
            if self.stdin is None or render.is_tty(self.stdin):
                raise usage_error("Provide a file or pipe its contents to stdin.")
            return self.stdin.read()
        try:
            with open(path, encoding="utf-8") as f:
                return f.read()
        except OSError as exc:
            raise usage_error(f"Can't read {path}: {exc.strerror or exc}")

    def read_values(self, values: Sequence[str]) -> List[str]:
        """Positional values where '-' reads one per line from stdin ('#' lines skipped)."""
        if self.stdin is None:
            return [v for v in values if v != "-"]
        return _read_values(values, self.stdin)

    @property
    def targets(self) -> Any:
        """Indicators as the SDK wants them: always a list, so bulk handling applies."""
        return list(self.indicators)


# -- parser wiring ------------------------------------------------------------

def common_parent() -> argparse.ArgumentParser:
    """Flags every command accepts, placed after the command name."""
    parent = argparse.ArgumentParser(add_help=False)
    group = parent.add_argument_group("output and connection")
    group.add_argument("-o", "--output", choices=OUTPUT_FORMATS, default=None,
                       help="Output format (overrides the default saved by validin setup).")
    group.add_argument("--json", dest="output", action="store_const", const="json",
                       help="Shorthand for -o json.")
    group.add_argument("--api-key", default=None, metavar="KEY",
                       help=f"API key (default: ${ENV_API_KEY}, then the config file).")
    group.add_argument("--endpoint", default=None, metavar="URL",
                       help="API base URL (default: $VALIDIN_BASE_URL, then the config file).")
    return parent


def add_group(subparsers, group: Group, parent: argparse.ArgumentParser) -> None:
    p = subparsers.add_parser(group.name, help=group.summary, description=group.summary)
    sub = p.add_subparsers(dest=f"{group.name}_command", metavar="SUBCOMMAND")
    for command in group.commands:
        add_command(sub, command, parent)
    p.set_defaults(group_parser=p)


def add_command(subparsers, command: Command, parent: argparse.ArgumentParser) -> None:
    epilog = None
    if command.examples:
        epilog = "examples:\n" + "\n".join(f"  {e}" for e in command.examples)
    fields = command.fields or command.columns
    if fields:
        epilog = (epilog + "\n\n" if epilog else "") + "output fields: " + ", ".join(fields)

    p = subparsers.add_parser(
        command.name,
        aliases=list(command.aliases),
        help=command.summary,
        description=command.summary,
        epilog=epilog,
        parents=[parent],
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    for positional in command.positionals:
        extra = {"nargs": positional.nargs} if positional.nargs else {}
        p.add_argument(positional.name, help=positional.help, metavar=positional.name.upper(), **extra)
    if command.indicator_types:
        names = "|".join(t.value for t in command.indicator_types)
        p.add_argument("indicators", nargs="*", metavar="INDICATOR",
                       help=f"Indicators ({names}). Omit to read stdin, one per line; stdin is not read when indicators are given.")
        p.add_argument("--as", dest="as_type", default=None, metavar="TYPE",
                       choices=[t.value for t in command.indicator_types],
                       help="Treat every indicator as this type instead of inferring it.")
    for option in command.options:
        p.add_argument(*option.flags, help=option.help, **option.kwargs)
    p.set_defaults(handler_command=command)


# -- execution ----------------------------------------------------------------

def _stdin_values(stdin: TextIO) -> Iterator[str]:
    for line in stdin:
        value = line.strip()
        if value and not value.startswith("#"):
            yield value


def read_indicators(values: Sequence[str], stdin: TextIO) -> List[str]:
    # Never peek at stdin when arguments are given: in `while read x; do validin dns "$x"; done`
    # it holds the loop's input, and agents or cron may leave it open without ever closing it.
    if any(value != "-" for value in values):
        if "-" in values:
            raise usage_error("Indicators supplied on the command line and stdin. Use one input source.")
        return list(dict.fromkeys(values))
    return _read_values(values, stdin)


def _read_values(values: Sequence[str], stdin: TextIO) -> List[str]:
    out: List[str] = []
    if not values and render.is_tty(stdin):
        raise usage_error("Provide input as arguments or pipe it to stdin.")
    for value in values or ("-",):
        if value == "-":
            if render.is_tty(stdin):
                raise usage_error("'-' reads indicators from stdin, but stdin is a terminal.",
                                  hint="Pipe indicators in, e.g. `cat iocs.txt | validin dns -`.")
            out.extend(_stdin_values(stdin))
        else:
            out.append(value)
    # Keep order, drop exact duplicates.
    return list(dict.fromkeys(out))


def parse_indicators(raw: Sequence[str], allowed: Sequence[IndicatorType],
                     as_type: Optional[str], normalize: Optional[Callable[[str], str]] = None) -> tuple:
    indicators, errors = [], []
    for value in raw:
        if normalize:
            value = normalize(value)
        try:
            kind = IndicatorType(as_type) if as_type else infer_indicator_type(value)
            if not as_type and kind not in allowed and kind == IndicatorType.HASH and IndicatorType.STRING in allowed:
                # A hex-only value where hashes aren't taken is a text token (TXT record, verification code).
                kind = IndicatorType.STRING
            indicator = Indicator(value, kind)
        except ValueError as exc:
            errors.append({"indicator": value, "code": "invalid_indicator", "status": None,
                           "message": str(exc)})
            continue
        if indicator.type not in allowed:
            accepted = ", ".join(t.value for t in allowed)
            errors.append({"indicator": value, "code": "unsupported_indicator", "status": None,
                           "message": f"{indicator.type.value} indicators are not supported here "
                                      f"(accepted: {accepted})"})
            continue
        indicators.append(indicator)
    return indicators, errors


def make_client(settings: dict):
    if not settings.get("api_key"):
        raise CliError("no_api_key", "No API key configured.", EXIT_AUTH,
                       hint=f"Run `validin setup`, or set {ENV_API_KEY}.")
    from validin.client import Client
    return Client(api_key=settings["api_key"], base_url=settings["base_url"])


def api_error_to_cli(exc: ApiError) -> CliError:
    if isinstance(exc, AuthError):
        return CliError(exc.code, exc.message or "API key was rejected.", EXIT_AUTH, status=exc.status_code,
                        hint="Check the key with `validin ping`, or run `validin setup`.")
    if exc.status_code == 429:
        return CliError(exc.code, exc.message or "Rate limited.", EXIT_RATE_LIMIT, status=429,
                        hint="Wait and retry; `validin usage` shows remaining quota.")
    return CliError(exc.code, exc.message, EXIT_ERROR, status=exc.status_code)


def query_echo(ctx: Context, command: Command) -> dict:
    """The envelope's ``query``: the inputs and the options that were actually set."""
    query: dict = {}
    for positional in command.positionals:
        query[positional.name] = getattr(ctx.args, positional.name)
    if command.indicator_types:
        query["indicators"] = [i.value for i in ctx.indicators]
    for option in command.options:
        value = getattr(ctx.args, option.dest, None)
        if option.dest not in GLOBAL_DESTS and value not in (None, False, [], ""):
            query[option.dest] = value
    return query


def check_date_window(args: argparse.Namespace) -> None:
    """Refuse --lookback with --first-seen/--last-seen. The SDK lets lookback win and drops the
    dates, so accepting both would echo a date filter in `query` that was never applied."""
    if getattr(args, "lookback", None) is None:
        return
    dates = [flag for flag, dest in (("--first-seen", "first_seen"), ("--last-seen", "last_seen"))
             if getattr(args, dest, None)]
    if dates:
        raise usage_error(f"--lookback can't be combined with {' or '.join(dates)}.",
                          hint="Use --lookback for the last N days, or --first-seen/--last-seen for a date range.")


def to_result_set(result: Any) -> ResultSet:
    if isinstance(result, ResultSet):
        return result
    if isinstance(result, dict):
        return ResultSet(records=[result])
    return ResultSet(records=list(result or []))


def execute(args: argparse.Namespace, *, stdin: TextIO = None, out: TextIO = None,
            err: TextIO = None) -> int:
    import requests

    stdin, out, err = stdin or sys.stdin, out or sys.stdout, err or sys.stderr
    command: Command = args.handler_command
    settings = resolve_settings(api_key=args.api_key, endpoint=args.endpoint)
    fmt = args.output or settings["output_format"]

    try:
        check_date_window(args)
        ctx = Context(args=args, settings=settings, stdin=stdin, fmt=fmt, err=err)

        if command.indicator_types:
            raw = read_indicators(args.indicators, stdin)
            as_type = args.as_type
            if command.name == "registration" and args.field and not as_type:
                as_type = IndicatorType.STRING.value
            ctx.indicators, ctx.input_errors = parse_indicators(
                raw, command.indicator_types, as_type, command.normalize)
            if not ctx.indicators:
                if ctx.input_errors and len(ctx.input_errors) == 1:
                    only = ctx.input_errors[0]
                    raise CliError(only["code"], f"{only['indicator']}: {only['message']}", EXIT_USAGE)
                raise usage_error("No valid indicators given.")

        client = make_client(settings) if command.needs_client else None
        result = to_result_set(command.handler(client, ctx))
    except CliError as exc:
        render.write_fatal(exc.to_dict(), fmt, err)
        return exc.exit_code
    except ApiError as exc:
        cli_exc = api_error_to_cli(exc)
        render.write_fatal(cli_exc.to_dict(), fmt, err)
        return cli_exc.exit_code
    except ValueError as exc:  # SDK input validation
        render.write_fatal(usage_error(str(exc)).to_dict(), fmt, err)
        return EXIT_USAGE
    except requests.Timeout:
        render.write_fatal({"code": "timeout", "status": None,
                            "message": f"Timed out waiting for {settings['base_url']}."}, fmt, err)
        return EXIT_ERROR
    except requests.ConnectionError:
        render.write_fatal({"code": "connection_failed", "status": None,
                            "message": f"Could not connect to {settings['base_url']}.",
                            "hint": "Check the endpoint with `validin ping`."}, fmt, err)
        return EXIT_ERROR

    envelope = result.to_envelope(command=command.full_name, query=query_echo(ctx, command))
    envelope["errors"] = ctx.input_errors + envelope["errors"]
    envelope.update(result.metadata.get("envelope_extra") or {})
    # A handler can name a different list field for one mode (registration --field lists domains).
    list_field = result.metadata.get("list_field") or command.list_field
    render.render(envelope, fmt, columns=command.columns, list_field=list_field, out=out, err=err)

    if not envelope["errors"]:
        return EXIT_OK
    # Partial when at least one query went through, even if it found nothing.
    succeeded = len(ctx.indicators) - len(result.errors) if command.indicator_types else envelope["count"]
    return EXIT_PARTIAL if succeeded > 0 else EXIT_ERROR


def csv_list(value: Optional[str]) -> Optional[List[str]]:
    """Split ``A,NS , MX`` into ``["A", "NS", "MX"]``."""
    if not value:
        return None
    return [part.strip() for part in value.split(",") if part.strip()]


def split_option_values(values: Optional[Iterable[str]]) -> Optional[List[str]]:
    """Repeatable and comma-separated: ``--field a,b --field c`` -> ``[a, b, c]``."""
    if not values:
        return None
    out: List[str] = []
    for value in values:
        out.extend(csv_list(value) or [])
    return out or None
