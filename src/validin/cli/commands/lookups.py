"""Indicator lookups: dns, reputation, subdomains, lookalikes."""

from __future__ import annotations

import argparse

from validin.indicator import IndicatorType
from validin.cli.runner import Command, Option, Positional, csv_list, split_option_values, usage_error

DOMAIN, IP, CIDR, STRING = IndicatorType.DOMAIN, IndicatorType.IP, IndicatorType.CIDR, IndicatorType.STRING

# -- shared options -------------------------------------------------------------

DEFAULT_LIMIT = 100
MAX_LIMIT = 20_000


def _limit_type(maximum):
    def parse(text):
        try:
            value = int(text)
        except ValueError:
            raise argparse.ArgumentTypeError(f"invalid int value: {text!r}")
        if not 0 <= value <= maximum:
            raise argparse.ArgumentTypeError(f"must be 0-{maximum} (0 means no limit)")
        return value
    parse.__name__ = "int"  # shown as the option type by `validin commands`
    return parse


def _limit(maximum=MAX_LIMIT):
    return Option(["--limit"], f"Maximum records per indicator (default {DEFAULT_LIMIT}, max {maximum}; "
                               "0 = no limit, return what the portal returns).",
                  {"type": _limit_type(maximum), "metavar": "N"})


def limit_arg(args):
    """Resolve --limit for the SDK: unset -> DEFAULT_LIMIT, 0 -> None (the portal's own default).

    The resolved value is written back so the envelope's query shows the limit applied.
    """
    if args.limit is None:
        args.limit = DEFAULT_LIMIT
    return args.limit or None


LOOKBACK = Option(["--lookback"], "Only records seen in the last N days (not with --first-seen/--last-seen).", {"type": int, "metavar": "DAYS"})
FIRST_SEEN = Option(["--first-seen"], "Only records first seen on or after this date (YYYY-MM-DD).",
                    {"metavar": "DATE"})
LAST_SEEN = Option(["--last-seen"], "Only records last seen on or before this date (YYYY-MM-DD).",
                   {"metavar": "DATE"})
ANNOTATE = Option(["--annotate"], "Attach reputation intel to each indicator in the results "
                                  "(adds key_intel / value_intel fields).", {"action": "store_true"})

HISTORY_FIELDS = ("key", "key_type", "type", "value", "value_type", "first_seen", "last_seen",
                  "key_intel", "value_intel")

# -- dns ------------------------------------------------------------------------

def _dns(client, ctx):
    a = ctx.args
    if a.extra and a.ptr:
        raise usage_error("--extra and --ptr are mutually exclusive.")
    common = dict(limit=limit_arg(a), lookback=a.lookback, first_seen=a.first_seen, last_seen=a.last_seen,
                  annotate=a.annotate or None, wildcard=a.wildcard or None)
    if a.ptr:
        if a.types or a.exclude_nx:
            raise usage_error("--types and --exclude-nx don't apply to --ptr lookups.")
        strings = [i.value for i in ctx.indicators if i.type == STRING]
        if strings:
            raise usage_error(f"--ptr needs domains, IPs or CIDRs, got: {', '.join(strings)}")
        return client.ptr_history(ctx.targets, **common)
    method = client.extra_history if a.extra else client.dns_history
    return method(ctx.targets, categories_include=csv_list(a.types), exclude_nx=a.exclude_nx or None, **common)


DNS = Command(
    name="dns",
    summary="DNS resolution history (A/AAAA/NS/CNAME...), extra records (--extra) or reverse PTR (--ptr).",
    handler=_dns,
    indicator_types=(DOMAIN, IP, CIDR, STRING),
    options=[
        Option(["--extra"], "Extra record types instead: TXT, MX, SOA, SRV, HTTPS...", {"action": "store_true"}),
        Option(["--ptr"], "Reverse DNS (PTR) history instead.", {"action": "store_true"}),
        Option(["--types"], "Only these record types, comma-separated (e.g. A,AAAA,NS).", {"metavar": "LIST"}),
        _limit(), LOOKBACK, FIRST_SEEN, LAST_SEEN,
        Option(["--exclude-nx"], "Drop NXDOMAIN observations.", {"action": "store_true"}),
        Option(["--wildcard"], "Include subdomains of a domain (or substring match for strings).",
               {"action": "store_true"}),
        ANNOTATE,
    ],
    columns=("key", "type", "value", "first_seen", "last_seen"),
    fields=HISTORY_FIELDS,
    list_field="value",
    examples=(
        "validin dns example.com",
        "validin dns 203.0.113.0/24 --types A --lookback 30 -o jsonl",
        "validin dns example.com --extra --types TXT,MX",
        "validin dns 8.8.8.8 --ptr -o list",
        "cat domains.txt | validin dns - --json",
    ),
)

# -- reputation -----------------------------------------------------------------

REPUTATION = Command(
    name="reputation",
    aliases=("enrich",),
    summary="Reputation score, verdict and threat-intel annotations for domains and IPs.",
    handler=lambda client, ctx: client.reputation(ctx.targets),
    indicator_types=(DOMAIN, IP),
    columns=("key", "key_type", "verdict", "score", "reasons"),
    fields=("key", "key_type", "type", "score", "verdict", "reasons", "informational", "annotations"),
    list_field="key",
    examples=(
        "validin reputation example.com",
        "validin reputation example.com 203.0.113.7 --json",
        "validin lookalikes acme.com -o list | validin reputation - -o table",
    ),
)

# -- subdomains -----------------------------------------------------------------

SUBDOMAINS = Command(
    name="subdomains",
    summary="Known subdomains of a registered domain. Results are alphabetical, so --limit cuts A-Z, "
            "not by recency; use --limit 0 for everything.",
    handler=lambda client, ctx: client.subdomains(ctx.targets, limit=limit_arg(ctx.args),
                                                  annotate=ctx.args.annotate or None),
    indicator_types=(DOMAIN,),
    normalize=lambda value: value[2:] if value.startswith("*.") else value,
    options=[_limit(), ANNOTATE],
    columns=("key", "value"),
    fields=("key", "key_type", "type", "value", "value_type", "value_intel"),
    list_field="value",
    examples=(
        "validin subdomains example.com",
        "validin subdomains example.com -o list | validin dns -",
    ),
)

# -- lookalikes -----------------------------------------------------------------

def _lookalikes(client, ctx):
    a = ctx.args
    return client.lookalikes(a.target, exclude=split_option_values(a.exclude), limit=limit_arg(a),
                             lookback=a.lookback, depth=a.depth, similarity=a.similarity)


LOOKALIKES = Command(
    name="lookalikes",
    summary="Newly registered domains that resemble a target domain (typosquats, brand abuse).",
    handler=_lookalikes,
    positional=Positional("target", "Domain to protect, e.g. acme.com, or a /regex/ pattern."),
    options=[
        _limit(250),
        Option(["--lookback"], "Newly observed by Validin in the last N days (1-90, default 3).", {"type": int, "metavar": "DAYS"}),
        Option(["--depth"], "Which labels to compare.", {"choices": ("labels", "subdomains", "fqdns")}),
        Option(["--similarity"], "Maximum edit distance (0-4, default 2); not for regex targets.",
               {"type": int, "metavar": "N"}),
        Option(["--exclude"], "Domains or keywords to leave out; repeatable or comma-separated.",
               {"action": "append", "metavar": "LIST"}),
    ],
    columns=("key", "match", "similarity", "first_seen", "registered", "registrar"),
    fields=("key", "key_type", "type", "first_seen", "last_seen", "keyword", "match", "similarity",
            "registrar", "registered", "recent_dns", "types"),
    list_field="key",
    examples=(
        "validin lookalikes acme.com --lookback 7",
        "validin lookalikes acme.com -o list | validin reputation -",
    ),
)

COMMANDS = [DNS, REPUTATION, SUBDOMAINS, LOOKALIKES]
