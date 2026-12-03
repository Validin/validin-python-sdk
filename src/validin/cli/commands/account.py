"""Account and meta commands: ping, usage, version, commands."""

from __future__ import annotations

from validin.result_set import ResultSet
from validin.cli.runner import EXIT_CODES, Command, Option, common_parent

# -- ping -----------------------------------------------------------------------

def _mask(key):
    return f"...{key[-4:]}" if key and len(key) > 4 else ("****" if key else None)


def _ping(client, ctx):
    s = ctx.settings
    client.ping()  # a rejected key raises AuthError (exit 3)
    return {
        "status": "ok",
        "endpoint": s["base_url"],
        "endpoint_source": s["endpoint_source"],
        "api_key": _mask(s["api_key"]),
        "api_key_source": s["api_key_source"],
        "config_path": s["config_path"],
    }


PING = Command(
    name="ping",
    summary="Check the endpoint is reachable and the API key works; shows which config is in effect.",
    handler=_ping,
    columns=("status", "endpoint", "api_key", "api_key_source"),
    fields=("status", "endpoint", "endpoint_source", "api_key", "api_key_source", "config_path"),
    list_field="status",
    examples=("validin ping", "validin ping --json"),
)

# -- usage ----------------------------------------------------------------------

def _iso(value):
    return value.isoformat() if value is not None else None


def _usage(client, ctx):
    if ctx.args.by_path:
        per_path = client.usage().get("usage") or {}
        # Non-API meters (yara-live-*, alerts-*, bulk-*) are tracked separately
        # from the /api quota; zero rows are dropped.
        return ResultSet(records=[
            {"path": path, "daily": counts.get("daily"), "monthly": counts.get("monthly"),
             "counts_toward_quota": path.startswith("/api")}
            for path, counts in sorted(per_path.items(), key=lambda kv: (not kv[0].startswith("/api"), kv[0]))
            if isinstance(counts, dict) and (counts.get("daily") or counts.get("monthly"))
        ])
    q = client.quota()
    return {
        "daily_used": q["daily"]["used"],
        "daily_quota": q["daily"]["limit"],
        "daily_remaining": q["daily"]["remaining"],
        "monthly_used": q["monthly"]["used"],
        "monthly_quota": q["monthly"]["limit"],
        "monthly_remaining": q["monthly"]["remaining"],
        "other_metered_daily": q["other_metered"]["daily"],
        "other_metered_monthly": q["other_metered"]["monthly"],
        "next_daily_reset": _iso(q["next_daily_reset"]),
        "next_monthly_reset": _iso(q["next_monthly_reset"]),
    }


USAGE = Command(
    name="usage",
    summary="API quota: used, limit and remaining today and this month (--by-path breaks usage down).",
    handler=_usage,
    options=[Option(["--by-path"], "One row per metered path with non-zero usage; counts_toward_quota marks "
                                   "/api paths (YARA live, alerts and bulk are metered separately).",
                    {"action": "store_true"})],
    columns=("daily_used", "daily_quota", "daily_remaining", "monthly_used", "monthly_remaining",
             "path", "daily", "monthly", "counts_toward_quota"),
    fields=("daily_used", "daily_quota", "daily_remaining", "monthly_used", "monthly_quota", "monthly_remaining",
            "other_metered_daily", "other_metered_monthly", "next_daily_reset", "next_monthly_reset"),
    list_field="daily_remaining",
    examples=("validin usage", "validin usage --json", "validin usage --by-path -o csv"),
)

# -- version --------------------------------------------------------------------

def _version(client, ctx):
    import validin
    return {"version": validin.__version__}


VERSION = Command(
    name="version",
    summary="Installed validin-sdk version.",
    handler=_version,
    needs_client=False,
    columns=("version",),
    list_field="version",
    examples=("validin version",),
)

# -- commands -------------------------------------------------------------------

def _global_options():
    parent = common_parent()
    return [
        {"flags": list(a.option_strings), "help": a.help, **({"choices": list(a.choices)} if a.choices else {})}
        for a in parent._actions
    ]


def _commands(client, ctx):
    from validin.cli.commands import all_commands

    described = [c.describe() for c in all_commands()]
    described.append({
        "name": "setup",
        "summary": "Interactive: save an API key and endpoint to the config file and offer shell "
                   "tab completion. Needs a terminal; "
                   "agents should set VALIDIN_API_KEY instead.",
        "interactive": True,
    })
    return ResultSet(records=described, metadata={"envelope_extra": {"cli": {
        "usage": "validin COMMAND [ARGS] [-o table|json|jsonl|csv|list]",
        "global_options": _global_options(),
        "output_formats": {
            "table": "human columns; counts and errors on stderr",
            "json": "envelope {command, query, count, truncated, results, errors}; compact when piped",
            "jsonl": "one result object per line",
            "csv": "one result per row; nested values JSON-encoded",
            "list": "the command's list_field, one unique value per line (for piping)",
        },
        "default_format": "table on a terminal, json otherwise",
        "exit_codes": {str(k): v for k, v in EXIT_CODES.items()},
        "environment": {"VALIDIN_API_KEY": "API key", "VALIDIN_BASE_URL": "API endpoint"},
    }}})


COMMANDS_CMD = Command(
    name="commands",
    summary="Describe every command, option and output field (machine-readable with --json).",
    handler=_commands,
    needs_client=False,
    columns=("name", "summary"),
    list_field="name",
    examples=("validin commands", "validin commands --json"),
)

COMMANDS = [PING, USAGE, VERSION, COMMANDS_CMD]
