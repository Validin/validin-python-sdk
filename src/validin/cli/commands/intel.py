"""Infrastructure lookups: crawl, certs, registration, content, pivots, osint, context."""

from __future__ import annotations

import warnings

from validin.content import CONTENT_KINDS
from validin.indicator import IndicatorType
from validin.pivots_api import PIVOT_CATEGORIES, is_known_pivot_category, normalize_pivot_category
from validin.registration import REGISTRATION_FIELDS
from validin.cli import render
from validin.cli.commands.lookups import ANNOTATE, FIRST_SEEN, LAST_SEEN, LOOKBACK, _limit, limit_arg
from validin.result_set import ResultSet
from validin.cli.runner import Command, OpenChoices, Option, usage_error

DOMAIN, IP, CIDR, HASH, STRING = (IndicatorType.DOMAIN, IndicatorType.IP, IndicatorType.CIDR,
                                  IndicatorType.HASH, IndicatorType.STRING)

# -- crawl ----------------------------------------------------------------------

CRAWL = Command(
    name="crawl",
    summary="HTTP(S) responses Validin's crawler saw on a host, or every host that served a "
            "fingerprint (body/header/banner hash): titles, ports, banners, hashes. Searches the "
            "last 90 days unless --lookback or --first-seen is given. Rows aren't in date order, "
            "so --limit keeps an arbitrary subset; use --limit 0 for everything.",
    handler=lambda client, ctx: client.host_responses(ctx.targets, limit=limit_arg(ctx.args),
                                                      lookback=ctx.args.lookback,
                                                      first_seen=ctx.args.first_seen,
                                                      last_seen=ctx.args.last_seen,
                                                      annotate=ctx.args.annotate or None),
    indicator_types=(DOMAIN, IP, CIDR, HASH),
    options=[_limit(), LOOKBACK, FIRST_SEEN, LAST_SEEN, ANNOTATE],
    columns=("key", "response.host.value", "response.ip.value", "response.port", "response.response_line",
             "response.title", "response.body_hash", "last_seen"),
    fields=("key", "key_type", "type", "first_seen", "last_seen", "response", "key_intel"),
    list_field="response.ip.value",
    examples=(
        "validin crawl example.com",
        "validin crawl 203.0.113.0/24 --lookback 7 -o jsonl",
        "validin crawl example.com --json | jq -r '.results[].response.body_hash' | validin content -",
        "validin crawl fc742437c62fa1e248680e0035bafbc55923423b -o list   # IPs serving this body",
        "validin crawl e4c0c878065037deb4ae --as hash   # header_hash: not 32/40/64 hex, so say --as",
    ),
)

# -- certs ----------------------------------------------------------------------

def _group_certificates(rows):
    """One table row per certificate: a certificate is usually logged several
    times (precertificate and final certificate, in several CT logs)."""
    grouped = {}
    for row in rows:
        cert = row.get("certificate") or {}
        ident = (row.get("key"), cert.get("fingerprint_sha256") or cert.get("fingerprint") or id(row))
        group = grouped.get(ident)
        if group is None:
            grouped[ident] = dict(row, entries=1)
            continue
        group["entries"] += 1
        for name, pick in (("first_seen", min), ("last_seen", max)):
            values = [v for v in (group.get(name), row.get(name)) if v]
            group[name] = pick(values) if values else None
    # Newest certificate first within each queried domain, domains in query order.
    keys = list(dict.fromkeys(row.get("key") for row in rows))
    groups = sorted(grouped.values(), key=lambda g: (g.get("certificate") or {}).get("not_before") or "",
                    reverse=True)
    return sorted(groups, key=lambda g: keys.index(g.get("key")))


def _certs(client, ctx):
    a = ctx.args
    result = client.certificates(ctx.targets, wildcard=a.wildcard or None, limit=limit_arg(a),
                                 first_seen=a.first_seen, last_seen=a.last_seen, lookback=a.lookback)
    if ctx.fmt != "table":
        return result
    return ResultSet(records=_group_certificates(result.to_rows()),
                     metadata={**result.metadata, "errors": result.errors,
                               "limited": result.truncated})


CERTS = Command(
    name="certs",
    summary="Certificate Transparency history: certificates issued for a domain. Each certificate is "
            "usually logged several times (precertificate and final, across CT logs); the table shows one "
            "row per certificate with an ENTRIES count, other formats every log entry. --limit counts log "
            "entries before deduplication, so fewer certificates than --limit may come back.",
    handler=_certs,
    indicator_types=(DOMAIN,),
    options=[
        _limit(), LOOKBACK, FIRST_SEEN, LAST_SEEN,
        Option(["--wildcard"], "Include certificates for subdomains.", {"action": "store_true"}),
    ],
    columns=("key", "certificate.common_name", "certificate.cert_issuer", "certificate.not_before",
             "certificate.not_after", "certificate.fingerprint_sha256", "entries"),
    fields=("key", "key_type", "type", "first_seen", "last_seen", "certificate"),
    list_field="certificate.fingerprint_sha256",
    examples=(
        "validin certs example.com",
        "validin certs example.com --wildcard --lookback 30 -o csv",
    ),
)

# -- registration -------------------------------------------------------------

def _registration(client, ctx):
    a = ctx.args
    kinds = {i.type for i in ctx.indicators}
    if a.live:
        if a.field:
            raise usage_error("--field searches registration history, not --live.")
        if a.limit is not None or a.lookback or a.first_seen or a.last_seen or a.annotate or a.wildcard:
            raise usage_error("--limit, --lookback, --first-seen, --last-seen, --annotate and "
                              "--wildcard apply to history, not --live.")
        if STRING in kinds:
            raise usage_error("--live looks up domains, IPs and CIDRs, not free-text strings.")
        return client.live_registration(ctx.targets, mode=a.mode or "rdap", normalize=not a.raw)
    if a.mode is not None or a.raw:
        raise usage_error("--mode and --raw only apply with --live.")
    common = dict(limit=limit_arg(a), lookback=a.lookback, first_seen=a.first_seen, last_seen=a.last_seen,
                  annotate=a.annotate or None, wildcard=a.wildcard or None)
    if a.field:
        # A field search is a text search: send every value as typed, even one
        # that looks like a domain or an IP (a name server, a registrant email).
        field = a.field.strip().upper()
        with warnings.catch_warnings():
            warnings.simplefilter("ignore")  # unknown fields get a CLI note instead
            result = client.registration_history([i.value for i in ctx.indicators], field=field, **common)
        if field not in REGISTRATION_FIELDS and not len(result.aggregate()) and not result.errors:
            render.write_note(f"{field} isn't a known registration field, and unknown fields return no "
                              "records. Known fields: `validin commands --json` (registration --field).", ctx.fmt, ctx.err)
        # -o list prints the matching domains rather than the registrar.
        return ResultSet(records=result.records, metadata={**result.metadata, "list_field": "key"})
    if kinds & {IP, CIDR}:
        raise usage_error("Registration history covers domains and strings; for IPs use --live.")
    return client.registration_history(ctx.targets, **common)


REGISTRATION = Command(
    name="registration",
    summary="Registration (WHOIS/RDAP) history, or a live registry lookup with --live.",
    handler=_registration,
    indicator_types=(DOMAIN, IP, CIDR, STRING),
    options=[
        Option(["--live"], "Query the registry now instead of history (domains, IPs, CIDRs; "
                           "up to 30s, cached 24h).", {"action": "store_true"}),
        Option(["--mode"], "Live protocol (default rdap).", {"choices": ("rdap", "whois")}),
        Option(["--raw"], "Live: return the registry's raw RDAP JSON / WHOIS text (in raw fields).",
               {"action": "store_true"}),
        _limit(), LOOKBACK, FIRST_SEEN, LAST_SEEN,
        Option(["--wildcard"], "History: include subdomains.", {"action": "store_true"}),
        Option(["--field"], "History: find domains whose registration has this value in one field "
                            "(e.g. REGISTRANT_EMAIL, REGISTRAR); values are searched as text.",
               {"choices": OpenChoices(REGISTRATION_FIELDS), "metavar": "FIELD"}),
        ANNOTATE,
    ],
    # Empty columns are hidden, so domain rows show registrar fields and IP or
    # CIDR rows (live) show network fields.
    columns=("key", "type", "registration.server", "registration.registrar", "registration.registered",
             "registration.expires", "registration.nameservers", "registration.network",
             "registration.netname", "registration.org", "registration.country", "last_seen"),
    fields=("key", "key_type", "type", "first_seen", "last_seen", "registration"),
    list_field="registration.registrar.value",
    examples=(
        "validin registration example.com",
        "validin registration example.com --live",
        "validin registration 8.8.8.0/24 --live --mode whois --raw --json",
        "validin registration 'admin@example.com' --as string",
        "validin registration admin@example.com --field REGISTRANT_EMAIL -o list",
    ),
)

# -- content --------------------------------------------------------------------

def _content(client, ctx):
    a = ctx.args
    # Each kind is keyed by one hash length; reject the rest as bad input.
    length = 32 if CONTENT_KINDS[a.kind] == "md5" else 40
    algorithm = "MD5" if length == 32 else "SHA-1"
    valid = []
    for indicator in ctx.indicators:
        if len(indicator.value) == length:
            valid.append(indicator)
        else:
            ctx.input_errors.append({"indicator": indicator.value, "code": "invalid_indicator", "status": None,
                                     "message": f"{a.kind} content is looked up by {algorithm} "
                                                f"({length} hex characters)"})
    if not valid:
        raise usage_error(ctx.input_errors[0]["message"] + f"; got {ctx.input_errors[0]['indicator']}",
                          hint="--kind html and --kind cert take SHA-1 hashes; --kind favicon takes MD5.")
    ctx.indicators = valid
    return client.fetch_content(ctx.targets, kind=a.kind, date=a.date)


CONTENT = Command(
    name="content",
    summary="What a hash points at: the HTML behind a body hash (SHA-1) with its text, loaded resources "
            "and referenced hosts; a certificate by SHA-1 fingerprint (--kind cert); or a favicon by MD5 "
            "(--kind favicon). -o list prints the HTML, the PEM, or the base64 image.",
    handler=_content,
    indicator_types=(HASH,),
    options=[
        Option(["--kind"], "What the hash identifies (default html).",
               {"choices": ("html", "cert", "favicon"), "default": "html"}),
        Option(["--date"], "A day the hash was observed (YYYY-MM-DD).", {"metavar": "DATE"}),
    ],
    # Empty columns are hidden, so each kind shows its own.
    columns=("key", "kind", "resource_count", "indicator_count", "subject", "issuer", "not_after", "size", "html"),
    fields=("key", "key_type", "type", "kind", "hash", "html", "text", "resources", "indicators",
            "resource_count", "indicator_count", "subject", "issuer", "not_before", "not_after", "pem",
            "human_readable", "data_b64", "size"),
    list_field=("html", "pem", "data_b64"),
    examples=(
        "validin content 0123456789abcdef0123456789abcdef01234567",
        "validin content 0123456789abcdef0123456789abcdef01234567 -o list > page.html",
        "validin content 0123456789abcdef0123456789abcdef01234567 --json | jq -r '.results[].indicators[].host'",
        "validin content 2f461496d3ba4c6fad3ee550c123f94622ebc5b4 --kind cert -o list > cert.pem",
    ),
)

# -- pivots ---------------------------------------------------------------------

def _pivots(client, ctx):
    a = ctx.args
    category = None
    if a.category:
        try:
            category = normalize_pivot_category(a.category)
        except ValueError as exc:
            raise usage_error(str(exc))
        if any(i.type == CIDR for i in ctx.indicators):
            raise usage_error("--category isn't available for CIDR lookups.",
                              hint="Query the IPs one by one, or drop --category.")
    result = client.pivots(ctx.targets, category=category, limit=limit_arg(a), lookback=a.lookback,
                           first_seen=a.first_seen, last_seen=a.last_seen,
                           annotate=a.annotate or None, wildcard=a.wildcard or None)
    if category and not len(result.aggregate()) and not result.errors:
        unknown = sorted({i.type.value for i in ctx.indicators
                          if not is_known_pivot_category(category, i.type)})
        if unknown:
            render.write_note(f"{category} isn't a known pivot category for {', '.join(unknown)} lookups, "
                              "and unknown categories return no records. Known categories: "
                              "`validin commands --json` (pivots --category)."
                              + (" An IP takes only LOCATION_IP4 (hosts that redirect to it); drop "
                                 "--category to also see what the IP itself served."
                                 if {"ip", "cidr"} & set(unknown) else ""), ctx.fmt, ctx.err)
    return result


_ALL_PIVOT_CATEGORIES = tuple(sorted({c for cats in PIVOT_CATEGORIES.values() for c in cats}))

PIVOTS = Command(
    name="pivots",
    summary="Where a value was seen on other hosts: the IPs and hosts whose crawled responses contained it. "
            "A domain: pages linking to it, certificates naming it, redirects to it. A hash: hosts that "
            "served it. A string: hosts whose banner, title or certificate fields contain it. An IP: hosts "
            "that redirect to it, plus what the IP itself served (relation observed_on). The CATEGORY column "
            "says where it was seen; --category narrows to one (e.g. BODY_SHA1, CERT_DOMAIN).",
    handler=_pivots,
    indicator_types=(DOMAIN, IP, CIDR, HASH, STRING),
    options=[
        Option(["--category"], "Only where it was seen this way (e.g. BODY_SHA1, CERT_DOMAIN, ANCHORS_LINKS); "
                               "an IP takes only LOCATION_IP4.",
               {"choices": OpenChoices(_ALL_PIVOT_CATEGORIES), "metavar": "CATEGORY"}),
        _limit(), LOOKBACK, FIRST_SEEN, LAST_SEEN,
        Option(["--wildcard"], "Include subdomains of a domain.", {"action": "store_true"}),
        ANNOTATE,
    ],
    columns=("key", "category", "relation", "value", "value_type", "first_seen", "last_seen"),
    fields=("key", "key_type", "type", "category", "relation", "value", "value_type", "first_seen",
            "last_seen", "key_intel", "value_intel"),
    list_field="value",
    examples=(
        "validin pivots 203.0.113.7",
        "validin pivots example.com --category BODY_SHA1",
        "validin pivots fc742437c62fa1e248680e0035bafbc55923423b --category BODY_SHA1 -o list   # IPs and hosts serving it",
        "validin pivots 'nginx/1.18.0 (Ubuntu)' --as string --category SERVER --lookback 7",
        "validin pivots 203.0.113.7 --json | jq -r '.results[] | select(.category==\"HEADER_HASH\") | .value'",
    ),
)

# -- osint ----------------------------------------------------------------------

OSINT = Command(
    name="osint",
    summary="Open-source lists and feeds that included a domain, IP or CIDR (block lists, popularity "
            "rankings, cloud ranges...), with tags and when it was seen there. Public suffixes such as "
            "co.uk are refused.",
    handler=lambda client, ctx: client.osint_history(ctx.targets, limit=limit_arg(ctx.args),
                                                     lookback=ctx.args.lookback,
                                                     first_seen=ctx.args.first_seen,
                                                     last_seen=ctx.args.last_seen,
                                                     wildcard=ctx.args.wildcard or None),
    indicator_types=(DOMAIN, IP, CIDR),
    options=[
        _limit(), LOOKBACK, FIRST_SEEN, LAST_SEEN,
        Option(["--wildcard"], "Include subdomains of a domain.", {"action": "store_true"}),
    ],
    columns=("key", "source", "tags", "first_seen", "last_seen", "url"),
    fields=("key", "key_type", "type", "first_seen", "last_seen", "source", "url", "tags", "categories",
            "types"),
    list_field="source",
    examples=(
        "validin osint example.com",
        "validin osint 203.0.113.0/24 --lookback 30 -o jsonl",
        "validin osint example.com --json | jq -r '.results[].tags[]' | sort | uniq -c",
    ),
)

# -- context --------------------------------------------------------------------

CONTEXT = Command(
    name="context",
    summary="OSINT reputation annotations for many domains and IPs at once (1,000 per request): the "
            "feeds and lists each one is on. Faster than reputation for long lists, but there is no "
            "overall score or verdict. Needs the bulk role.",
    handler=lambda client, ctx: client.osint_context(ctx.targets),
    indicator_types=(DOMAIN, IP),
    columns=("key", "key_type", "reasons"),
    fields=("key", "key_type", "type", "score", "verdict", "reasons", "informational", "annotations"),
    list_field="key",
    examples=(
        "validin context example.com 203.0.113.7",
        "cat domains.txt | validin context - -o jsonl",
        "validin context - --json < iocs.txt | jq -r '.results[] | select(.annotations | length > 0) | .key'",
    ),
)

COMMANDS = [CRAWL, CERTS, REGISTRATION, CONTENT, PIVOTS, OSINT, CONTEXT]
