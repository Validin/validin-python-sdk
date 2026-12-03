"""`validin threat ...`: named threat groups, their reported indicators and reports."""

from __future__ import annotations

from validin.errors import ApiError
from validin.cli.runner import Command, Group, Option, Positional, csv_list, usage_error
from validin.result_set import ResultSet
from validin.threats_api import THREAT_CATEGORIES

GROUP_COLUMNS = ("key", "category", "total_indicators", "references_count", "aliases", "last_updated")
GROUP_FIELDS = ("key", "key_type", "type", "first_seen", "last_seen", "threat_key", "name", "category",
                "aliases", "indicator_counts", "total_indicators", "references_count",
                "description_references", "mitre_ttps", "activity_period", "activity", "last_updated")

THREAT_KEYS = Positional("threat_key", "Threat key(s), e.g. sdbot (see `validin threat list`); "
                                       "omit to read stdin, one per line.", nargs="*")


def _list(client, ctx):
    a = ctx.args
    categories = csv_list(a.category)
    if categories:
        unknown = sorted({c.lower() for c in categories} - set(THREAT_CATEGORIES))
        if unknown:
            raise usage_error(f"Unknown category: {', '.join(unknown)}.",
                              hint=f"Categories: {', '.join(THREAT_CATEGORIES)}.")
    result = client.threat_names(category=categories)
    if not a.search:
        return result
    needle = a.search.strip().lower()
    groups = [g for g in result if needle in g.threat_key.lower() or any(needle in alias.lower()
                                                                          for alias in g.aliases)]
    return ResultSet(records=groups, metadata={**result.metadata, "records_returned": len(groups)})


LIST = Command(
    name="list",
    summary="Every threat actor, group and malware family Validin tracks (thousands), with category, "
            "aliases and how many indicators and references each has.",
    handler=_list,
    options=[
        Option(["--category"], f"Only these categories, comma-separated ({', '.join(THREAT_CATEGORIES)}).",
               {"metavar": "LIST"}),
        Option(["--search"], "Only threats whose key or an alias contains this text (case-insensitive).",
               {"metavar": "TEXT"}),
    ],
    columns=GROUP_COLUMNS,
    fields=GROUP_FIELDS,
    list_field="key",
    examples=(
        "validin threat list --search lazarus",
        "validin threat list --category malware -o csv > families.csv",
        "validin threat list --json | jq -r '.results | sort_by(-.total_indicators)[:20][] | .key'",
    ),
)


def _keys(ctx):
    keys = [k for k in ctx.read_values(ctx.args.threat_key) if k.strip()]
    if not keys:
        raise usage_error("No threat keys given.")
    return keys


def _show(client, ctx):
    keys = _keys(ctx)
    if len(keys) == 1:
        return [client.threat_group(keys[0])]
    groups, errors = [], []
    for key in dict.fromkeys(keys):
        try:
            groups.append(client.threat_group(key))
        except ApiError as exc:
            if exc.code not in ("not_found", "bad_request"):
                raise  # auth, rate limit, server errors stop the command
            errors.append({"indicator": key, "code": exc.code, "status": exc.status_code, "message": exc.message})
    return ResultSet(records=groups, metadata={"errors": errors})


SHOW = Command(
    name="show",
    summary="One threat's summary: name, aliases, indicator counts by type, reference count, "
            "MITRE techniques and reporting activity over time.",
    handler=_show,
    positional=THREAT_KEYS,
    columns=("key", "name", "category", "total_indicators", "references_count", "aliases", "mitre_ttps",
             "last_updated"),
    fields=GROUP_FIELDS,
    list_field="key",
    examples=(
        "validin threat show sdbot",
        "validin threat show sdbot --json | jq '.results[0].activity'",
    ),
)

INDICATORS = Command(
    name="indicators",
    summary="Domains, IPs and other indicators publicly reported for a threat, with the date each "
            "was added.",
    handler=lambda client, ctx: client.threat_group_indicators(_keys(ctx)),
    positional=THREAT_KEYS,
    columns=("threat_key", "key", "key_type", "date_added"),
    fields=("key", "key_type", "type", "first_seen", "last_seen", "threat_key", "date_added"),
    list_field="key",
    examples=(
        "validin threat indicators sdbot",
        "validin threat indicators sdbot -o list | validin reputation -",
        "validin threat indicators sdbot --json | jq -r '.results[] | select(.key_type==\"domain\") | .key'",
    ),
)

REPORTS = Command(
    name="reports",
    summary="Links to public reports about a threat (blog posts, feeds, sample pages), newest first.",
    handler=lambda client, ctx: client.threat_group_reports(_keys(ctx)),
    positional=THREAT_KEYS,
    columns=("threat_key", "date", "source", "display_key", "url"),
    fields=("key", "key_type", "type", "first_seen", "last_seen", "threat_key", "url", "date", "source",
            "display_key"),
    list_field="url",
    examples=(
        "validin threat reports sdbot",
        "validin threat reports sdbot -o list",
    ),
)

GROUP = Group(
    name="threat",
    summary="Named threats: actors, groups and malware families, with their reported indicators "
            "and the reports behind them. Needs the bulk or projects role.",
    commands=[LIST, SHOW, INDICATORS, REPORTS],
)
