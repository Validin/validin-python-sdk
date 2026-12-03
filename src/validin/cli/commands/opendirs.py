"""`validin opendirs ...`: search and browse crawled open directories."""

from __future__ import annotations

import re
from pathlib import Path

from validin.indicator import IndicatorType
from validin.open_directories_api import OPEN_DIR_ENTRY_SORTS
from validin.cli.commands.lookups import ANNOTATE, FIRST_SEEN, LAST_SEEN, LOOKBACK, _limit, limit_arg
from validin.cli.runner import Command, Group, Option, Positional, split_option_values, usage_error

_SHA256 = re.compile(r"^[0-9a-f]{64}$")

DOMAIN, IP, CIDR, HASH = IndicatorType.DOMAIN, IndicatorType.IP, IndicatorType.CIDR, IndicatorType.HASH

CRAWL_COLUMNS = ("key", "url", "server", "num_files", "total_bytes", "first_seen")
CRAWL_FIELDS = ("key", "key_type", "type", "first_seen", "last_seen", "crawl_id", "url", "host", "ip",
                "port", "server", "num_dirs", "num_files", "total_bytes", "error")
WINDOW = [LOOKBACK, FIRST_SEEN, LAST_SEEN]


def _window(a):
    return dict(lookback=a.lookback, first_seen=a.first_seen, last_seen=a.last_seen)


# -- search -------------------------------------------------------------------

def _lookup(client, ctx):
    a = ctx.args
    if a.wildcard and any(i.type != DOMAIN for i in ctx.indicators):
        raise usage_error("--wildcard only applies to domains.")
    return client.open_directories(ctx.targets, wildcard=a.wildcard or None, limit=limit_arg(a),
                                   annotate=a.annotate or None, **_window(a))


LOOKUP = Command(
    name="lookup",
    summary="Open directories crawled on a domain, IP or CIDR, newest first.",
    handler=_lookup,
    indicator_types=(DOMAIN, IP, CIDR),
    options=[_limit(20000), *WINDOW,
             Option(["--wildcard"], "Include subdomains (domains only).", {"action": "store_true"}),
             ANNOTATE],
    columns=CRAWL_COLUMNS,
    fields=CRAWL_FIELDS,
    list_field="url",
    examples=("validin opendirs lookup evil.example", "validin opendirs lookup 203.0.113.0/24 --lookback 30"),
)

URL = Command(
    name="url",
    summary="Every capture of one exact http(s) URL (an index lookup; the URL is not fetched).",
    handler=lambda client, ctx: client.open_directories_by_url(ctx.args.url, limit=limit_arg(ctx.args)),
    positional=Positional("url", "Absolute http:// or https:// URL; trailing slashes matter."),
    options=[_limit(5000)],
    columns=("key", "kind", "size", "sha256", "first_seen"),
    fields=("key", "key_type", "type", "first_seen", "last_seen", "id", "kind", "crawl_id", "size",
            "sha256", "error"),
    list_field="id",
    examples=("validin opendirs url http://203.0.113.7:8000/payload.exe",),
)


def _query(client, ctx):
    a = ctx.args
    return client.query_open_directories(a.query, limit=limit_arg(a), include_files=a.files,
                                         include_fields=split_option_values(a.field),
                                         annotate=a.annotate or None, **_window(a))


QUERY = Command(
    name="query",
    summary="Search crawls with open_dir.* clauses, e.g. open_dir.file.ext = \"exe\" (waits up to 60s).",
    handler=_query,
    positional=Positional("query", 'Query, e.g. \'open_dir.file.ext = "exe"\'.'),
    options=[_limit(20000), *WINDOW,
             Option(["--files"], "Include up to 50 matching files per crawl (needs an open_dir.file.* "
                                 "clause).", {"action": "store_true"}),
             Option(["--field"], "Return only these crawl fields; repeatable or comma-separated.",
                    {"action": "append", "metavar": "LIST"}),
             ANNOTATE],
    columns=(*CRAWL_COLUMNS, "matched_files_total"),
    fields=(*CRAWL_FIELDS, "matched_files_total", "matched_files"),
    list_field="url",
    examples=("validin opendirs query 'open_dir.file.ext = \"exe\"' --lookback 7",
              "validin opendirs query 'open_dir.file.name = \"beacon.bin\"' --files --json"),
)


def _files(client, ctx):
    a = ctx.args
    return client.open_directory_files_by_hash(ctx.targets, limit=a.limit, **_window(a))


FILES = Command(
    name="files",
    summary="Captured files matching an MD5, SHA-1 or SHA-256, and where they were hosted.",
    handler=_files,
    indicator_types=(HASH,),
    options=[Option(["--limit"], "Maximum crawls to search (not files returned).",
                    {"type": int, "metavar": "N"}), *WINDOW],
    columns=("key", "host", "port", "path", "size", "first_seen"),
    fields=("key", "key_type", "type", "first_seen", "last_seen", "file_id", "crawl_id", "url", "host",
            "ip", "port", "path", "filename", "size", "mime_type", "md5", "sha1", "sha256"),
    list_field="url",
    examples=("validin opendirs files 44d88612fea8a8f36de82e1278abb02f",),
)

# -- browse -------------------------------------------------------------------

ID_HELP = "Crawl id (14 hex) or directory/file id (18 hex), from lookup/query/ls results."


def _ls(client, ctx):
    a = ctx.args
    return client.open_directory_entries(a.id, recursive=a.recursive, entry_type=a.type,
                                         sort=a.sort, order=a.order)


LS = Command(
    name="ls",
    summary="List a directory (a crawl id lists its starting directory); every page is fetched.",
    handler=_ls,
    positional=Positional("id", ID_HELP),
    options=[
        Option(["-R", "--recursive"], "Everything beneath the directory (capped at 10,000).",
               {"action": "store_true"}),
        Option(["--type"], "Only files or only directories.", {"choices": ("file", "dir")}),
        Option(["--sort"], "Sort key.", {"choices": OPEN_DIR_ENTRY_SORTS, "default": "name"}),
        Option(["--order"], "Sort order.", {"choices": ("asc", "desc"), "default": "asc"}),
    ],
    columns=("type", "key", "size", "mime_type", "sha256", "id"),
    fields=("key", "key_type", "type", "name", "id", "path", "url", "fetched", "size", "item_count",
            "mime_type", "md5", "sha1", "sha256", "last_modified"),
    list_field="id",
    examples=("validin opendirs ls 0123456789abcd",
              "validin opendirs ls 0123456789abcd -R --type file --sort size --order desc"),
)

SHOW = Command(
    name="show",
    summary="Metadata for one crawl, directory or file.",
    handler=lambda client, ctx: [client.get_open_directory(ctx.args.id)],
    positional=Positional("id", ID_HELP),
    columns=("type", "key", "url", "num_files", "size", "sha256", "first_seen"),
    # Crawl, directory or file fields, depending on the id (see lookup / ls / files).
    fields=("key", "key_type", "type", "first_seen", "last_seen", "url"),
    list_field="url",
    examples=("validin opendirs show 0123456789abcd0a1b",),
)


def _get(client, ctx):
    a = ctx.args
    save_to = Path(a.save).expanduser()

    def refuse_to_overwrite(target):
        if target.exists() and not a.force:
            raise usage_error(f"{target} already exists.", hint="Pass --force to overwrite.")

    # Check the destination before downloading whenever its name is already known: a file
    # path, or a directory with a SHA-256 given (the saved name is <sha256>.bin). Only a
    # directory with a file id, MD5 or SHA-1 has to wait for the content's SHA-256.
    requested = str(a.file).strip().lower()
    if not save_to.is_dir():
        refuse_to_overwrite(save_to)
    elif _SHA256.match(requested):
        refuse_to_overwrite(save_to / f"{requested}.bin")

    content = client.open_directory_file_content(a.file)
    target = save_to
    if save_to.is_dir():
        # Never reuse the remote filename: it is attacker-controlled.
        target = save_to / f"{content.sha256 or content.file_id or 'opendir-file'}.bin"
    refuse_to_overwrite(target)
    content.save(target)
    return [{**content.to_dict(), "saved_to": str(target)}]


GET = Command(
    name="get",
    summary="Download a captured file to disk (never to the terminal). Treat it as malware.",
    handler=_get,
    positional=Positional("file", "File id (18 hex) or MD5/SHA-1/SHA-256 (newest available capture)."),
    options=[
        Option(["-O", "--save"], "File or directory to write to; a directory gets <sha256>.bin.",
               {"metavar": "PATH", "required": True}),
        Option(["--force"], "Overwrite an existing file.", {"action": "store_true"}),
    ],
    columns=("key", "filename", "size", "truncated", "saved_to"),
    fields=("key", "key_type", "type", "file_id", "sha256", "filename", "size", "truncated", "saved_to"),
    list_field="saved_to",
    examples=("validin opendirs get 0123456789abcd00a1 -O samples/",
              "validin opendirs get 44d88612fea8a8f36de82e1278abb02f -O sample.bin"),
)

GROUP = Group(
    name="opendirs",
    summary="Open directories: search crawls, browse their listings, download captured files.",
    commands=[LOOKUP, URL, QUERY, FILES, LS, SHOW, GET],
)
