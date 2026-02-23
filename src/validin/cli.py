import argparse
import json
import os
import re
import sys
from datetime import date, datetime, timezone
from pathlib import Path
from textwrap import dedent
from typing import Any, Callable, Dict, Iterable, List, Mapping, Optional

try:
    from importlib import metadata as importlib_metadata
except ImportError:  # Python <3.8
    importlib_metadata = None  # type: ignore

import requests

from .client import ValidinClient
from .response import ValidinResponse
from .indicator import Indicator, IndicatorType


DEFAULT_ENDPOINT = "https://api.validin.com"
CONFIG_FILENAME = "config.json"
SETUP_VIEW_FLAG = "__validin_setup_view__"
CONFIG_DEFAULTS = {
    "endpoint": DEFAULT_ENDPOINT,
    "api_key": None,
    "time_format": "iso8601",
}
LIVE_SCAN_DEFAULT_COUNTRIES = tuple(ValidinClient.LIVE_SCAN_DEFAULT_COUNTRIES)
LIVE_SCAN_DEFAULT_USER_AGENT = ValidinClient.LIVE_SCAN_DEFAULT_USER_AGENT
_VERSION_PACKAGE_NAMES = ("validin-python", "validin")
_JSON_KEY_PATTERN = re.compile(r'(^\s*)"([^"\\]*(?:\\.[^"\\]*)*)":', re.MULTILINE)

SEARCH_DESCRIPTION = dedent(
    """\
    Query Validin data sets.

    Data sources and primary options:
      dns         indicator (domain/IP/hash/string)
                  --indicator-type, --limit, --lookback, --first-seen, --last-seen,
                  --exclude-nx, --categories, --enrich, -L/--list, -H/--human_readable
      extra       indicator (domain/IP/string)
                  --indicator-type, --limit, --lookback, --first-seen, --last-seen,
                  --exclude-nx, --categories, --enrich, -L/--list, -H/--human_readable
      ptr         indicator (domain/IP)
                  --indicator-type, --limit, --enrich
      subdomains  domain indicator
                  --limit, --enrich, -L/--list, -H/--human_readable
      lookalikes  domain or regex target
                  --limit, --lookback, --depth, --similarity,
                  -L/--list, -H/--human_readable

    Run `validin search <data-source> --help` for detailed arguments.
    """
)


class _Ansi:
    RESET = "\033[0m"
    BOLD = "\033[1m"
    DIM = "\033[2m"
    RED = "\033[31m"
    GREEN = "\033[32m"
    YELLOW = "\033[33m"
    BLUE = "\033[34m"
    MAGENTA = "\033[35m"
    CYAN = "\033[36m"


_SEVERITY_STYLES = {
    "critical": (5, _Ansi.RED),
    "malicious": (5, _Ansi.RED),
    "high": (4, _Ansi.RED),
    "threat": (4, _Ansi.RED),
    "suspicious": (3, _Ansi.YELLOW),
    "medium": (3, _Ansi.YELLOW),
    "warning": (3, _Ansi.YELLOW),
    "low": (2, _Ansi.BLUE),
    "benign": (2, _Ansi.GREEN),
    "informational": (1, _Ansi.CYAN),
    "info": (1, _Ansi.CYAN),
    "unknown": (0, _Ansi.CYAN),
}



def _default_config_dir() -> Path:
    home = Path.home()
    base = Path(os.environ.get("XDG_CONFIG_HOME", home / ".config"))
    return base / "validin"


def _config_path() -> Path:
    env_override = os.environ.get("VALIDIN_CONFIG_FILE")
    if env_override:
        return Path(env_override).expanduser()
    return _default_config_dir() / CONFIG_FILENAME


def _load_config(path: Optional[Path] = None) -> Dict[str, Any]:
    path = path or _config_path()
    try:
        with path.open("r", encoding="utf-8") as handle:
            data = json.load(handle)
        if not isinstance(data, dict):
            return dict(CONFIG_DEFAULTS)
        merged = dict(CONFIG_DEFAULTS)
        merged.update(data)
        return merged
    except FileNotFoundError:
        return dict(CONFIG_DEFAULTS)
    except (OSError, json.JSONDecodeError):
        return dict(CONFIG_DEFAULTS)


def _save_config(config: Mapping[str, Any], path: Optional[Path] = None) -> Path:
    path = path or _config_path()
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("w", encoding="utf-8") as handle:
        json.dump(config, handle, indent=2)
        handle.write("\n")
    return path


def _build_parser() -> argparse.ArgumentParser:
    description = "Validin CLI."
    parser = argparse.ArgumentParser(
        prog="validin",
        description=description,
        usage="validin [OPTIONS] COMMAND [ARGS]...",
        formatter_class=argparse.RawTextHelpFormatter,
        add_help=False,
    )
    parser._optionals.title = "Options"
    parser.add_argument(
        "-h",
        "-?",
        "--help",
        action="help",
        default=argparse.SUPPRESS,
        help="Show this message and exit.",
    )
    parser.add_argument(
        "--endpoint",
        default=None,
        help="Base URL for the Validin API",
    )
    parser.add_argument(
        "--api-key",
        default=None,
        help="Validin API key",
    )
    subparsers = parser.add_subparsers(
        title="Commands",
        dest="command",
        metavar="COMMAND",
    )

    search_parser = subparsers.add_parser(
        "search",
        help="Query Validin data sets",
        description=SEARCH_DESCRIPTION,
        formatter_class=argparse.RawTextHelpFormatter,
    )
    search_subparsers = search_parser.add_subparsers(dest="resource", required=True)

    dns_parser = search_subparsers.add_parser(
        "dns",
        help="Query DNS history for an indicator",
    )
    dns_parser.add_argument(
        "indicator",
        help="Indicator value (domain, IP, or hash)",
    )
    dns_parser.add_argument(
        "--indicator-type",
        choices=["domain", "ip", "hash", "string"],
        help="Override the detected indicator type",
    )
    dns_parser.add_argument(
        "--limit",
        type=int,
        help="Limit number of records returned",
    )
    dns_parser.add_argument(
        "--lookback",
        type=int,
        help="Restrict the lookback window to N days",
    )
    dns_parser.add_argument(
        "--first-seen",
        help="Only include records observed after this timestamp",
    )
    dns_parser.add_argument(
        "--last-seen",
        help="Only include records observed before this timestamp",
    )
    dns_parser.add_argument(
        "--exclude-nx",
        action="store_true",
        help="Exclude NXDOMAIN records",
    )
    dns_parser.add_argument(
        "--categories",
        help="Comma-separated DNS categories to include (e.g., A,AAAA,NS)",
    )
    dns_parser.add_argument(
        "--enrich",
        action="store_true",
        help="Annotate results with threat intelligence metadata",
    )
    dns_parser.add_argument(
        "-L",
        "--list",
        action="store_true",
        help="List values instead of returning JSON (incompatible with --enrich or -H/--human_readable)",
    )
    dns_parser.add_argument(
        "-H",
        "--human_readable",
        dest="human",
        action="store_true",
        help="Render human-readable output for DNS results",
    )
    dns_parser.set_defaults(handler=_handle_dns_search, requires_client=True)

    extra_parser = search_subparsers.add_parser(
        "extra",
        help="Query extended DNS history for an indicator",
    )
    extra_parser.add_argument(
        "indicator",
        help="Indicator value (domain, IP, or string)",
    )
    extra_parser.add_argument(
        "--indicator-type",
        choices=["domain", "ip", "hash", "string"],
        help="Override the detected indicator type",
    )
    extra_parser.add_argument(
        "--limit",
        type=int,
        help="Limit number of records returned",
    )
    extra_parser.add_argument(
        "--lookback",
        type=int,
        help="Restrict the lookback window to N days",
    )
    extra_parser.add_argument(
        "--first-seen",
        help="Only include records observed after this timestamp",
    )
    extra_parser.add_argument(
        "--last-seen",
        help="Only include records observed before this timestamp",
    )
    extra_parser.add_argument(
        "--exclude-nx",
        action="store_true",
        help="Exclude NXDOMAIN records",
    )
    extra_parser.add_argument(
        "--categories",
        help="Comma-separated DNS categories to include (e.g., TXT,MX,SRV)",
    )
    extra_parser.add_argument(
        "--enrich",
        action="store_true",
        help="Annotate results with threat intelligence metadata",
    )
    extra_parser.add_argument(
        "-L",
        "--list",
        action="store_true",
        help="List values instead of returning JSON (incompatible with --enrich or -H/--human_readable)",
    )
    extra_parser.add_argument(
        "-H",
        "--human_readable",
        dest="human",
        action="store_true",
        help="Render human-readable output for extended DNS results",
    )
    extra_parser.set_defaults(handler=_handle_extra_search, requires_client=True)

    ptr_parser = search_subparsers.add_parser(
        "ptr",
        help="Find PTR records for a domain or IP address",
    )

    subs_parser = search_subparsers.add_parser(
        "subdomains",
        help="Enumerate known subdomains for a domain",
    )
    subs_parser.add_argument(
        "domain",
        help="Domain name to enumerate",
    )
    subs_parser.add_argument(
        "--limit",
        type=int,
        help="Maximum number of subdomains",
    )
    subs_parser.add_argument(
        "--enrich",
        action="store_true",
        help="Include intel annotations (incompatible with -L/--list)",
    )
    subs_parser.add_argument(
        "-L",
        "--list",
        action="store_true",
        help="Only print subdomain values (one per line)",
    )
    subs_parser.add_argument(
        "-H",
        "--human_readable",
        dest="human",
        action="store_true",
        help="Render subdomain results in human-readable form",
    )
    subs_parser.set_defaults(handler=_handle_subdomain_search, requires_client=True)
    lookalikes_parser = subparsers.add_parser(
        "lookalikes",
        help="Retrieve lookalike domains",
        description=dedent(
            """\
            Retrieve lookalike domains.

            Arguments:
              target                  Domain or regex to match
              --limit                 Maximum records (1-250)
              --lookback              Days to look back (1-90)
              --depth                 labels|subdomains|fqdns
              --similarity            Minimum similarity (1-4, domain-only)
              -L/--list               Print only values
              -H/--human_readable     Render human-readable output
            """
        ),
        formatter_class=argparse.RawTextHelpFormatter,
    )
    lookalikes_parser.add_argument(
        "target",
        help="Domain or regex to match lookalikes",
    )
    lookalikes_parser.add_argument(
        "--limit",
        type=int,
        help="Maximum records to return",
    )
    lookalikes_parser.add_argument(
        "--lookback",
        type=int,
        help="Days to look back",
    )
    lookalikes_parser.add_argument(
        "--depth",
        help="Search depth",
    )
    lookalikes_parser.add_argument(
        "--similarity",
        type=int,
        help="Minimum similarity score",
    )
    lookalikes_parser.add_argument(
        "-L",
        "--list",
        action="store_true",
        help="Only print domain values (one per line)",
    )
    lookalikes_parser.add_argument(
        "-H",
        "--human_readable",
        dest="human",
        action="store_true",
        help="Render lookalike results in human-readable form",
    )
    lookalikes_parser.set_defaults(handler=_handle_lookalikes_search, requires_client=True)

    setup_parser = subparsers.add_parser(
        "setup",
        help="Configure API key, endpoint, and preferences",
    )
    setup_sub = setup_parser.add_subparsers(dest="setup_command", required=True)

    setup_update = setup_sub.add_parser("update", help="Update configuration values")
    setup_update.add_argument(
        "--endpoint",
        help="Default API endpoint to use for future commands",
    )
    setup_update.add_argument(
        "--api-key",
        help="Default API key to use for future commands",
    )
    setup_update.add_argument(
        "--time-format",
        choices=["iso8601", "epoch"],
        dest="time_format_option",
        help="Preferred timestamp format for output",
    )
    setup_update.set_defaults(
        handler=_handle_setup_update,
        requires_client=False,
        parser=setup_update,
    )

    setup_view = setup_sub.add_parser("view", help="Display current configuration")
    setup_view.set_defaults(
        handler=_handle_setup_view,
        requires_client=False,
        parser=setup_view,
    )

    ping_parser = subparsers.add_parser("ping", help="Ping the Validin API")
    ping_parser.set_defaults(handler=_handle_ping, requires_client=True)

    usage_parent = argparse.ArgumentParser(add_help=False)
    usage_parent.add_argument(
        "-H",
        "--human_readable",
        dest="human",
        action="store_true",
        help="Render usage profile in human-readable form",
    )
    usage_parser = subparsers.add_parser(
        "profile-usage",
        help="View Validin daily usage profile",
        parents=[usage_parent],
        formatter_class=argparse.RawTextHelpFormatter,
    )
    usage_parser.set_defaults(handler=_handle_profile_usage, requires_client=True)
    usage_alias = subparsers.add_parser(
        "usage",
        help="Alias for profile-usage",
        parents=[usage_parent],
        formatter_class=argparse.RawTextHelpFormatter,
    )
    usage_alias.set_defaults(handler=_handle_profile_usage, requires_client=True)

    enrich_parser = subparsers.add_parser(
        "enrich",
        help="Fetch reputation details for a domain or IP",
        description=dedent(
            """\
            Fetch Validin reputation for a domain or IP.

            Arguments:
              indicator               Domain or IP to enrich
              --indicator-type        Force indicator interpretation (domain or ip)
              -H/--human_readable     Render a human-formatted summary
            """
        ),
        formatter_class=argparse.RawTextHelpFormatter,
    )
    enrich_parser.add_argument(
        "indicator",
        help="Indicator value (domain or IP)",
    )
    enrich_parser.add_argument(
        "--indicator-type",
        choices=["domain", "ip"],
        help="Force indicator type",
    )
    enrich_parser.add_argument(
        "-H",
        "--human_readable",
        dest="human",
        action="store_true",
        help="Render enrichment output in human-readable form",
    )
    enrich_parser.set_defaults(handler=_handle_enrich, requires_client=True)

    live_scan_parser = subparsers.add_parser(
        "live-scan",
        help="Start a live scan and retrieve results",
    )
    live_scan_sub = live_scan_parser.add_subparsers(dest="live_scan_command", required=True)

    live_start = live_scan_sub.add_parser(
        "start",
        help="Start a live scan for a URL",
    )
    live_start.add_argument(
        "url",
        help="URL to request from live vantage points",
    )
    live_start.add_argument(
        "--refer",
        default="",
        help="Optional Referer header to include during the scan request",
    )
    live_start.add_argument(
        "--user-agent",
        dest="user_agent",
        default=LIVE_SCAN_DEFAULT_USER_AGENT,
        help="Override the User-Agent header used for the live scan",
    )
    live_start.add_argument(
        "--countries",
        nargs="+",
        metavar="COUNTRY",
        help=(
            "Space-separated list of ISO country codes to use "
            f"(default: {' '.join(LIVE_SCAN_DEFAULT_COUNTRIES)})"
        ),
    )
    live_start.set_defaults(handler=_handle_live_scan_start, requires_client=True)

    live_results = live_scan_sub.add_parser(
        "results",
        help="Fetch the latest results for a live scan",
    )
    live_results.add_argument(
        "scan_id",
        help="Identifier returned from the live scan start request",
    )
    live_results.set_defaults(handler=_handle_live_scan_results, requires_client=True)

    live_crawl = live_scan_sub.add_parser(
        "crawl",
        help="Fetch crawl artifacts captured during the live scan",
    )
    live_crawl.add_argument(
        "scan_id",
        help="Identifier returned from the live scan start request",
    )
    live_crawl.set_defaults(handler=_handle_live_scan_crawl, requires_client=True)

    version_parser = subparsers.add_parser(
        "version",
        help="Show installed Validin package version",
    )
    version_parser.set_defaults(
        handler=_handle_version,
        requires_client=False,
    )

    return parser


def _handle_dns_search(args) -> ValidinResponse:
    if args.list and (args.enrich or getattr(args, "human", False)):
        raise SystemExit("-L/--list is incompatible with --enrich or -H/--human_readable for DNS search")

    params: Dict[str, Any] = {}
    if args.indicator_type:
        params["indicator_type"] = args.indicator_type
    if args.limit is not None:
        params["limit"] = args.limit
    if args.lookback is not None:
        params["lookback"] = args.lookback
    if args.first_seen:
        params["first_seen"] = args.first_seen
    if args.last_seen:
        params["last_seen"] = args.last_seen
    if args.exclude_nx:
        params["exclude_nx"] = True
    if args.categories:
        params["categories_include"] = [
            category.strip()
            for category in args.categories.split(",")
            if category.strip()
        ]
    if args.enrich:
        params["enrich"] = True

    response = args.client.get_dns_history(
        indicator=args.indicator,
        **params,
    )
    if args.list:
        _print_list_response(response)
        args.list_output_rendered = True
        return None
    return response


def _handle_extra_search(args) -> ValidinResponse:
    if args.list and (args.enrich or getattr(args, "human", False)):
        raise SystemExit("-L/--list is incompatible with --enrich or -H/--human_readable for extra search")

    params: Dict[str, Any] = {}
    if args.indicator_type:
        params["indicator_type"] = args.indicator_type
    if args.limit is not None:
        params["limit"] = args.limit
    if args.lookback is not None:
        params["lookback"] = args.lookback
    if args.first_seen:
        params["first_seen"] = args.first_seen
    if args.last_seen:
        params["last_seen"] = args.last_seen
    if args.exclude_nx:
        params["exclude_nx"] = True
    if args.categories:
        params["categories_include"] = [
            category.strip()
            for category in args.categories.split(",")
            if category.strip()
        ]
    if args.enrich:
        params["enrich"] = True

    response = args.client.get_extra_history(
        indicator=args.indicator,
        **params,
    )
    if args.list:
        _print_list_response(response)
        args.list_output_rendered = True
        return None
    return response


def _handle_ping(args):
    return args.client.ping()


def _handle_subdomain_search(args):
    if args.list and args.enrich:
        raise SystemExit("-L/--list is incompatible with --enrich for subdomain search")
    if args.list and getattr(args, "human", False):
        raise SystemExit("-L/--list cannot be used with -H/--human_readable output")

    response = args.client.get_subdomains(
        args.domain,
        limit=args.limit,
        enrich=args.enrich,
    )
    if args.list:
        _print_list_response(response)
        args.list_output_rendered = True
        return None
    if getattr(args, "human", False):
        _print_human_subdomains(response, color_enabled=_supports_color())
        args.list_output_rendered = True
        return None
    return response


def _handle_lookalikes_search(args):
    if args.list and getattr(args, "human", False):
        raise SystemExit("-L/--list cannot be used with -H/--human_readable output")

    response = args.client.get_lookalikes(
        args.target,
        limit=args.limit,
        lookback=args.lookback,
        depth=args.depth,
        similarity=args.similarity,
    )
    if args.list:
        _print_list_response(response)
        args.list_output_rendered = True
        return None
    if getattr(args, "human", False):
        _print_human_lookalikes(response, color_enabled=_supports_color())
        args.list_output_rendered = True
        return None
    return response


def _handle_profile_usage(args):
    return args.client.profile_usage()


def _handle_enrich(args):
    params = {}
    if args.indicator_type:
        params["indicator_type"] = args.indicator_type
    result = args.client.get_reputation(args.indicator, **params)
    return result


def _handle_live_scan_start(args):
    countries = _normalize_live_scan_countries(args.countries)
    return args.client.start_live_scan(
        find=args.url,
        refer=args.refer or "",
        user_agent=args.user_agent,
        countries=countries,
    )


def _handle_live_scan_results(args):
    return args.client.get_live_scan_results(args.scan_id)


def _handle_live_scan_crawl(args):
    return args.client.get_live_scan_crawl(args.scan_id)


def _handle_setup_update(args) -> Dict[str, Any]:
    config = dict(args.config or {})
    updates = {}
    if args.endpoint:
        updates["endpoint"] = args.endpoint.rstrip("/")
    if args.api_key:
        updates["api_key"] = args.api_key
    if getattr(args, "time_format_option", None):
        updates["time_format"] = args.time_format_option
    config_path = args.config_path
    if not updates:
        args.parser.error("Provide at least one option to update.")

    config.update(updates)
    path = _save_config(config, config_path)
    return {
        "status": "ok",
        "config_path": str(path),
        "saved": updates,
    }


def _handle_setup_view(args) -> Dict[str, Any]:
    config = dict(args.config or {})
    config_path = args.config_path
    return {
        SETUP_VIEW_FLAG: True,
        "config_path": str(config_path),
        "config": config,
    }


def _resolve_installed_version() -> tuple[str, str]:
    if importlib_metadata:
        package_error = getattr(importlib_metadata, "PackageNotFoundError", Exception)
        for candidate in _VERSION_PACKAGE_NAMES:
            try:
                return candidate, importlib_metadata.version(candidate)
            except package_error:
                continue
            except Exception:
                continue
    try:
        from . import __version__ as fallback_version
    except Exception:
        fallback_version = "unknown"
    return "validin", fallback_version


def _handle_version(args) -> Dict[str, str]:
    package_name, version = _resolve_installed_version()
    display_name = "validin"
    print(f"{display_name} {version}")
    args.list_output_rendered = True
    return {
        "package": display_name,
        "distribution": package_name,
        "version": version,
    }




def _emit_response(response: Any, *, args) -> None:
    human = getattr(args, "human", False)
    command = getattr(args, "command", None)
    setup_command = getattr(args, "setup_command", None)
    time_format = getattr(args, "time_format", CONFIG_DEFAULTS["time_format"])
    color_enabled = _supports_color()

    if (
        isinstance(response, Mapping)
        and response.get(SETUP_VIEW_FLAG)
        and command == "setup"
        and setup_command == "view"
    ):
        config_path = response.get("config_path")
        config_data = response.get("config")
        if config_path:
            print(f"# {config_path}")
        print(_format_json_output(config_data, color_enabled=color_enabled, time_format=time_format))
        return

    if human and command == "enrich":
        _print_human_enrich(response, color_enabled=color_enabled)
        return
    if human and command == "profile-usage":
        _print_human_profile_usage(
            response,
            color_enabled=color_enabled,
            time_format=time_format,
        )
        return
    if human and command == "search" and getattr(args, "resource", None) in {"dns", "extra"}:
        _print_human_dns(response, color_enabled=color_enabled)
        return

    if getattr(args, "list_output_rendered", False):
        return

    if isinstance(response, ValidinResponse):
        payload = response.to_dict()
    elif hasattr(response, "to_dict"):
        payload = response.to_dict()
    else:
        payload = response
    print(_format_json_output(payload, color_enabled=color_enabled, time_format=time_format))


def main(argv: Optional[List[str]] = None) -> int:
    parser = _build_parser()
    args = parser.parse_args(argv)

    if args.command is None:
        parser.print_help()
        return 0

    config_path = _config_path()
    config = _load_config(config_path)
    args.config = config
    args.config_path = config_path
    args.time_format = config.get("time_format", CONFIG_DEFAULTS["time_format"])

    handler: Optional[Callable[..., Any]] = getattr(args, "handler", None)
    if handler is None:
        parser.error("No handler configured for the requested command.")

    requires_client = getattr(args, "requires_client", True)
    # only for setup
    if not requires_client:
        response = handler(args)
        try:
            _emit_response(response, args=args)
        except BrokenPipeError:
            return 0
        return 0

    env_endpoint = os.environ.get("VALIDIN_API_ENDPOINT")
    env_api_key =  os.environ.get("VALIDIN_API_KEY")

    configured_api_key = config.get("api_key")
    if not configured_api_key:
        parser.error(
            "Validin CLI is not configured. Run 'validin setup --api-key <value> [--endpoint <url>]' first."
        )

    endpoint = (
        args.endpoint
        or env_endpoint
        or config.get("endpoint")
        or DEFAULT_ENDPOINT
    )
    api_key = args.api_key or env_api_key or configured_api_key

    args.endpoint = endpoint
    args.api_key = api_key
    args.client = ValidinClient(endpoint=endpoint, api_key=api_key)

    try:
        response = handler(args)
    except requests.HTTPError as exc:
        message = _format_http_error(exc)
        print(message, file=sys.stderr)
        return 1
    except requests.RequestException as exc:
        print(f"Request error: {exc}", file=sys.stderr)
        return 1

    try:
        _emit_response(response, args=args)
    except BrokenPipeError:
        return 0
    return 0


def _supports_color() -> bool:
    if os.environ.get("NO_COLOR"):
        return False
    term = os.environ.get("TERM", "")
    return sys.stdout.isatty() and term.lower() not in {"", "dumb"}


def _stylize(text: str, color_enabled: bool, *styles: str) -> str:
    if not styles or not color_enabled:
        return text
    prefix = "".join(styles)
    return f"{prefix}{text}{_Ansi.RESET}"


def _format_json_output(payload: Any, *, color_enabled: bool, time_format: str) -> str:
    def _default(value):
        if isinstance(value, datetime):
            if time_format == "epoch":
                return int(value.timestamp())
            return value.isoformat()
        if isinstance(value, date):
            dt_value = datetime.combine(value, datetime.min.time())
            if time_format == "epoch":
                return int(dt_value.timestamp())
            return dt_value.isoformat()
        return str(value)

    text = json.dumps(payload, indent=2, default=_default)
    if not color_enabled:
        return text

    def _replace(match) -> str:
        indent = match.group(1)
        key = match.group(2)
        colored_key = _stylize(key, color_enabled, _Ansi.CYAN)
        return f'{indent}"{colored_key}":'

    return _JSON_KEY_PATTERN.sub(_replace, text)


def _print_human_enrich(result: Any, *, color_enabled: bool) -> None:
    if not isinstance(result, Indicator):
        payload = result.to_dict() if hasattr(result, "to_dict") else result
        print(json.dumps(payload, indent=2, default=str))
        return

    color = lambda text, *styles: _stylize(text, color_enabled, *styles)
    _print_indicator_header(result, color)
    print()
    if result.type == IndicatorType.DOMAIN:
        _print_domain_details(result, color)
    elif result.type == IndicatorType.IP:
        _print_ip_details(result, color)
    else:
        _print_generic_indicator_details(result, color)
    print()
    _print_annotations_section(result.annotations, color)


def _print_human_profile_usage(payload: Any, *, color_enabled: bool, time_format: str) -> None:
    if not isinstance(payload, Mapping):
        print(
            _format_json_output(
                payload,
                color_enabled=color_enabled,
                time_format=time_format,
            )
        )
        return

    color = lambda text, *styles: _stylize(text, color_enabled, *styles)
    summary_title = "Validin Usage"
    print(color(summary_title, _Ansi.BOLD, _Ansi.CYAN))
    print(color("-" * len(summary_title), _Ansi.DIM))

    usage = payload.get("usage") or {}
    if usage:
        print()
        print(color("Daily Usage", _Ansi.BOLD))
        for day in sorted(usage.keys()):
            entries = _summarize_usage_entries(usage.get(day) or {})
            if not entries:
                continue
            day_label = _format_usage_day(day, time_format)
            total = _safe_sum(entries.values())
            line = f"  {color(day_label, _Ansi.BLUE)}: {color(str(total), _Ansi.GREEN)}"
            print(line)
            for endpoint, count in entries.items():
                print(f"    - {endpoint}: {color(str(count), _Ansi.GREEN)}")

    totals = payload.get("total_usage") or payload.get("totals") or {}
    remaining = payload.get("remaining") or {}
    if totals or remaining:
        print()
        if totals:
            print(color("Total Usage", _Ansi.BOLD))
            for label in ("daily", "monthly"):
                value = totals.get(label)
                if value is not None:
                    print(f"  {label.title()}: {color(str(value), _Ansi.GREEN)}")
        if remaining:
            if totals:
                print()
            print(color("Remaining", _Ansi.BOLD))
            for label in ("daily", "monthly"):
                value = remaining.get(label)
                if value is not None:
                    styled_value = _format_remaining_value(label, value, color_enabled)
                    print(f"  {label.title()}: {styled_value}")
            for key, label in (
                ("next_daily_reset", "Next daily reset"),
                ("next_monthly_reset", "Next monthly reset"),
            ):
                ts_value = remaining.get(key)
                if ts_value is not None:
                    timestamp = _format_human_timestamp(ts_value, time_format)
                    print(f"  {label}: {color(timestamp, _Ansi.GREEN)}")


def _normalize_live_scan_countries(values: Optional[Iterable[str]]) -> Optional[List[str]]:
    if not values:
        return None
    normalized: List[str] = []
    for entry in values:
        if entry in (None, "",):
            continue
        parts = str(entry).split(",")
        for part in parts:
            code = part.strip().upper()
            if code:
                normalized.append(code)
    return normalized or None


def _safe_sum(values: Iterable[Any]) -> int:
    total = 0
    for value in values:
        count = _coerce_positive_count(value)
        if count:
            total += count
    return total


def _coerce_positive_count(value: Any) -> Optional[int]:
    try:
        count = int(value)
    except (TypeError, ValueError):
        return None
    return count if count > 0 else None


def _format_usage_day(day: Any, time_format: str) -> str:
    if isinstance(day, (int, float)):
        return _format_human_timestamp(day, time_format)
    if isinstance(day, str) and day.isdigit() and len(day) == 8:
        try:
            dt_value = datetime.strptime(day, "%Y%m%d")
            if time_format == "epoch":
                return str(int(dt_value.replace(tzinfo=timezone.utc).timestamp()))
            return dt_value.date().isoformat()
        except ValueError:
            return day
    return str(day)


def _format_human_timestamp(value: Any, time_format: str) -> str:
    if time_format == "epoch":
        try:
            return str(int(float(value)))
        except (TypeError, ValueError):
            return str(value)
    # default iso8601
    try:
        ts = float(value)
    except (TypeError, ValueError):
        return str(value)
    try:
        dt = datetime.fromtimestamp(ts, tz=timezone.utc)
        return dt.replace(tzinfo=None).isoformat() + "Z"
    except (OverflowError, OSError, ValueError):
        return str(value)


def _print_list_response(response: Any, record_type: Optional[str] = None) -> None:
    if isinstance(response, ValidinResponse):
        values = response.records
        if isinstance(values, Mapping):
            types_to_print = (record_type,) if record_type else response.record_types()
            printed = False
            for record in response.iter_records(*types_to_print):
                value = getattr(record, "value", None) or getattr(record, "key", None)
                if value:
                    print(value)
                    printed = True
            if not printed:
                print("")
        return
    if isinstance(response, Mapping):
        values = response.get("records")
        if isinstance(values, Mapping):
            for items in values.values():
                _print_list_from_iterable(items)
        else:
            _print_list_from_iterable(values)
        return
    print(str(response))


def _print_list_from_iterable(items: Iterable[Any]) -> None:
    for item in items or []:
        if isinstance(item, Mapping):
            value = item.get("value") or item.get("key")
            if value:
                print(value)
        elif hasattr(item, "value"):
            print(getattr(item, "value"))


def _summarize_usage_entries(entries: Mapping[Any, Any]) -> Dict[str, int]:
    summary: Dict[str, int] = {}
    live_total = 0
    retro_total = 0
    for endpoint, value in entries.items():
        count = _coerce_positive_count(value)
        if not count:
            continue
        label = str(endpoint)
        normalized = label.lower()
        if normalized.startswith("yara-live"):
            live_total += count
            continue
        if normalized.startswith("yara-retro"):
            retro_total += count
            continue
        if normalized == "alerts":
            label = "Alerts"
        summary[label] = summary.get(label, 0) + count

    if live_total:
        summary["Live YARA Rules"] = summary.get("Live YARA Rules", 0) + live_total
    if retro_total:
        summary["YARA Retrohunting"] = summary.get("YARA Retrohunting", 0) + retro_total
    return summary


def _format_http_error(exc: requests.HTTPError) -> str:
    message = f"Validin API request failed: {exc}"
    response = getattr(exc, "response", None)
    if not response:
        return message
    data = response.json()
    detail = data['error']
    if detail:
        print(color('Error: ', _Ansi.BOLD, _Ansi.RED) + detail)

    return message

def _print_human_dns(response: Any, *, color_enabled: bool) -> None:
    if not isinstance(response, ValidinResponse):
        payload = response.to_dict() if hasattr(response, "to_dict") else response
        print(_format_json_output(payload, color_enabled=color_enabled, time_format="iso8601"))
        return

    color = lambda text, *styles: _stylize(text, color_enabled, *styles)
    title = f"DNS History for {response.query_key}"
    print(color(title, _Ansi.BOLD, _Ansi.CYAN))
    print(color("-" * len(title), _Ansi.DIM))

    for record_type in response.record_types():
        records = response.get(record_type)
        if not records:
            continue
        print()
        print(color(record_type, _Ansi.BOLD))
        for record in records:
            line = f"  - {getattr(record, 'value', record)}"
            first_seen = getattr(record, "first_seen", None)
            last_seen = getattr(record, "last_seen", None)
            if first_seen or last_seen:
                window = []
                if first_seen:
                    window.append(f"first: {first_seen}")
                if last_seen:
                    window.append(f"last: {last_seen}")
                line += f" ({'; '.join(window)})"
            print(line)
            if getattr(record, "annotations", None):
                for annotation in record.annotations:
                    label = getattr(annotation, "risk_category", "") or getattr(annotation, "category", "")
                    label = label or "info"
                    print(f"      {label}: {annotation.title or annotation.value}")
    if response.limited:
        print(color("----\n* Limited Results: {}".format(response.records_returned), _Ansi.RED, _Ansi.BOLD))

def _format_remaining_value(label: str, value: Any, color_enabled: bool) -> str:
    numeric = _coerce_positive_count(value)
    if numeric is None:
        numeric = 0
    if numeric == 0:
        return _stylize(str(numeric), color_enabled, _Ansi.RED, _Ansi.BOLD)
    threshold = 10 if label == "daily" else 50
    if numeric < threshold:
        return _stylize(str(numeric), color_enabled, _Ansi.YELLOW, _Ansi.BOLD)
    return _stylize(str(numeric), color_enabled, _Ansi.GREEN)
def _print_indicator_header(indicator: Indicator, colorize: Callable) -> None:
    title = "Validin Enrichment"
    print(colorize(title, _Ansi.BOLD, _Ansi.CYAN))
    print(colorize("-" * len(title), _Ansi.DIM))
    print(f"{colorize('Indicator', _Ansi.BOLD)}: {indicator.value} ({indicator.type.value})")
    severity_label, severity_color = _overall_severity(indicator.annotations)
    if severity_label:
        assessment = colorize(severity_label.upper(), severity_color, _Ansi.BOLD)
        print(f"{colorize('Assessment', _Ansi.BOLD)}: {assessment}")


def _print_domain_details(indicator: Indicator, colorize: Callable) -> None:
    tld = getattr(indicator, "tld", None)
    if tld:
        print(f"{colorize('TLD', _Ansi.BOLD)}: {tld}")
    etld = _stringify_indicator_value(getattr(indicator, "etld", None))
    if etld:
        print(f"{colorize('eTLD', _Ansi.BOLD)}: {etld}")
    e2ld = _stringify_indicator_value(getattr(indicator, "e2ld", None))
    if e2ld:
        print(f"{colorize('e2LD', _Ansi.BOLD)}: {e2ld}")
    wildcarded = getattr(indicator, "wildcarded", False)
    print(f"{colorize('Wildcard', _Ansi.BOLD)}: {'yes' if wildcarded else 'no'}")


def _print_ip_details(indicator: Indicator, colorize: Callable) -> None:
    version = "IPv6" if ":" in indicator.value else "IPv4"
    print(f"{colorize('Version', _Ansi.BOLD)}: {version}")
    cloud = getattr(indicator, "cloud", None)
    if cloud:
        print(f"{colorize('Cloud', _Ansi.BOLD)}: {cloud}")
    location = _format_location(getattr(indicator, "location", None))
    if location:
        print(f"{colorize('Location', _Ansi.BOLD)}: {location}")
    ownership = getattr(indicator, "ownership", None) or []
    if ownership:
        print(colorize("Ownership", _Ansi.BOLD) + ":")
        for entry in ownership[:3]:
            asn_value = _stringify_indicator_value(entry) or getattr(entry, "asn", None)
            owner = getattr(entry, "owner", None) or getattr(entry, "name", None)
            country = getattr(entry, "country", None)
            line = f"  - ASN {asn_value}" if asn_value else "  - ASN"
            if owner:
                line += f" ({owner})"
            if country:
                line += f" [{country}]"
            print(line)


def _print_generic_indicator_details(indicator: Indicator, colorize: Callable) -> None:
    print(f"{colorize('Type', _Ansi.BOLD)}: {indicator.type.value}")


def _print_annotations_section(annotations: Iterable[Any], colorize: Callable) -> None:
    print(colorize("Annotations", _Ansi.BOLD))
    if not annotations:
        print("  (none)")
        return
    for annotation in annotations:
        label, color, _score = _annotation_severity(annotation)
        header = colorize(f"[{label or 'info'}]", color)
        title = getattr(annotation, "title", "") or getattr(annotation, "category", "")
        line = f"  - {header}"
        if title:
            line += f" {title}"
        value_text = _format_annotation_value(getattr(annotation, "value", None))
        if value_text:
            first_line, *rest = value_text.splitlines()
            line += f": {first_line}"
            print(line)
            for extra in rest:
                print(f"    {extra}")
        else:
            print(line)
        description = getattr(annotation, "description", "")
        if description:
            print(f"    {description}")
        link = getattr(annotation, "link", "")
        if link:
            print(f"    Link: {link}")


def _format_location(location: Any) -> str:
    if not location:
        return ""
    if isinstance(location, Mapping):
        data = location
    else:
        data = {
            "city": getattr(location, "city", None),
            "state": getattr(location, "state", None),
            "country": getattr(location, "country", None),
            "latitude": getattr(location, "latitude", None),
            "longitude": getattr(location, "longitude", None),
        }
    parts = [data.get("city"), data.get("state"), data.get("country")]
    loc = ", ".join(part for part in parts if part)
    lat = data.get("latitude")
    lon = data.get("longitude")
    if lat not in (None, "") and lon not in (None, ""):
        coords = f"{lat},{lon}"
        loc = f"{loc} ({coords})" if loc else coords
    return loc


def _stringify_indicator_value(value: Any) -> str:
    if value in (None, "",):
        return ""
    if isinstance(value, Indicator):
        return value.value
    if hasattr(value, "value"):
        return getattr(value, "value")
    return str(value)


def _format_annotation_value(value: Any) -> str:
    if value in (None, "",):
        return ""
    if isinstance(value, Indicator):
        return value.value
    if isinstance(value, (list, tuple, set, Mapping)):
        try:
            return json.dumps(value, indent=2, default=str)
        except TypeError:
            return str(value)
    return str(value)


def _annotation_severity(annotation: Any) -> tuple[str, str, int]:
    label = (
        getattr(annotation, "risk_category", None)
        or getattr(annotation, "category", None)
        or ""
    ).strip() or "info"
    key = label.lower()
    style = _SEVERITY_STYLES.get(key)
    if not style and "malicious" in key:
        style = _SEVERITY_STYLES["malicious"]
    elif not style and "benign" in key:
        style = _SEVERITY_STYLES["benign"]
    elif not style and "suspicious" in key:
        style = _SEVERITY_STYLES["suspicious"]
    if not style:
        style = (1, _Ansi.CYAN)
    score, color = style
    return label, color, score


def _overall_severity(annotations: Iterable[Any]) -> tuple[Optional[str], Optional[str]]:
    best_label = None
    best_color = None
    best_score = -1
    for annotation in annotations or []:
        label, color, score = _annotation_severity(annotation)
        if score > best_score:
            best_label = label
            best_color = color
            best_score = score
    return best_label, best_color


if __name__ == "__main__":
    sys.exit(main())
def _print_human_subdomains(response: Any, *, color_enabled: bool) -> None:
    if not isinstance(response, ValidinResponse):
        payload = response.to_dict() if hasattr(response, "to_dict") else response
        print(_format_json_output(payload, color_enabled=color_enabled, time_format="iso8601"))
        return

    color = lambda text, *styles: _stylize(text, color_enabled, *styles)
    title = f"Subdomains for {response.query_key}"
    print(color(title, _Ansi.BOLD, _Ansi.CYAN))
    print(color("-" * len(title), _Ansi.DIM))

    count = 0
    for record in response.iter_records():
        value = getattr(record, "value", None)
        if not value:
            continue
        count += 1
        line = f"  {count:>3}. {value}"
        first_seen = getattr(record, "first_seen", None)
        last_seen = getattr(record, "last_seen", None)
        if first_seen or last_seen:
            window = []
            if first_seen:
                window.append(f"first: {first_seen}")
            if last_seen:
                window.append(f"last: {last_seen}")
            line += f" ({'; '.join(window)})"
        if getattr(record, "annotations", None):
            labels = []
            for annotation in record.annotations:
                label = getattr(annotation, "risk_category", "") or getattr(annotation, "category", "")
                if label:
                    labels.append(label)
            if labels:
                line += f" [{', '.join(labels)}]"
        print(line)

    if not count:
        print("  (no subdomains found)")
    if response.limited:
        print(color("----\n* Limited Results: {}".format(response.records_returned), _Ansi.RED, _Ansi.BOLD))


def _print_human_lookalikes(response: ValidinResponse, *, color_enabled: bool) -> None:
    color = lambda text, *styles: _stylize(text, color_enabled, *styles)
    title = f"Lookalikes for {response.query_key}"
    print(color(title, _Ansi.BOLD, _Ansi.CYAN))
    print(color("-" * len(title), _Ansi.DIM))

    count = 0
    for record in response.iter_records():
        key = record.key
        if not key:
            continue
        count += 1
        similarity = getattr(record, "similarity", None)
        line = f"  {count:>3}. {key}"
        if similarity is not None:
            line += f" (similarity: {similarity})"
        annotations = key.annotations or []
        tags = [ann.risk_category or ann.category for ann in annotations if (ann.risk_category or ann.category)]
        if tags and len(tags) > 0:
            line += f" [{', '.join(tags)}]"
        print(line)

    if not count:
        print("  (no lookalikes found)")
    if response.limited:
        print(color("----\n* Limited Results: {}".format(response.records_returned), _Ansi.RED, _Ansi.BOLD))
