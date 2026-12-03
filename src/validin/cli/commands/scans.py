"""`validin scan ...`: live scans of a URL from Validin's crawlers."""

from __future__ import annotations

from validin.cli.runner import EXIT_ERROR, CliError, Command, Group, Option, Positional

SCAN_ID = Positional("scan_id", "Scan id from `validin scan start`.")
WAIT = Option(["--wait"], "Block until the scan finishes.", {"action": "store_true"})
TIMEOUT = Option(["--timeout"], "Seconds to wait with --wait.", {"type": float, "default": 120.0, "metavar": "S"})

JOB_COLUMNS = ("key", "status", "done")
JOB_FIELDS = ("key", "key_type", "type", "scan_id", "status", "done", "succeeded")


def _wait(job, timeout):
    try:
        return job.wait(timeout=timeout)
    except TimeoutError:
        raise CliError("timeout", f"Scan {job.scan_id} still running after {timeout:g}s.", EXIT_ERROR,
                       hint=f"Check later with `validin scan status {job.scan_id}`.") from None


def _start(client, ctx):
    a = ctx.args
    job = client.start_scan(a.url, countries=a.country, refer=a.refer, user_agent=a.user_agent)
    if a.project:
        client.add_scan_to_project(a.project, job)
    if a.wait:
        job = _wait(job, a.timeout)
    return [{**job.to_dict(), "url": a.url, "project_id": a.project}]


START = Command(
    name="start",
    summary="Scan a URL now from Validin's crawlers; returns a scan id (see `scan results`).",
    handler=_start,
    positional=Positional("url", "URL or host to fetch."),
    options=[
        Option(["--country"], "Scan from this country; repeatable (2-letter code).",
               {"action": "append", "metavar": "CC"}),
        Option(["--refer"], "Referer header to send.", {"metavar": "URL"}),
        Option(["--user-agent"], "User-Agent header to send.", {"metavar": "UA"}),
        Option(["-p", "--project"], "Also link the scan to this project.", {"metavar": "ID"}),
        WAIT, TIMEOUT,
    ],
    columns=(*JOB_COLUMNS, "url"),
    fields=(*JOB_FIELDS, "url", "project_id"),
    list_field="key",
    examples=("validin scan start https://evil.example/login --wait",
              "id=$(validin scan start evil.example -o list) && validin scan results $id --wait"),
)

STATUS = Command(
    name="status",
    summary="A scan's current status.",
    handler=lambda client, ctx: [client.get_scan(ctx.args.scan_id)],
    positional=SCAN_ID,
    columns=JOB_COLUMNS,
    fields=JOB_FIELDS,
    list_field="status",
    examples=("validin scan status 5f1e...",),
)


def _results(client, ctx):
    if ctx.args.wait:
        _wait(client.get_scan(ctx.args.scan_id), ctx.args.timeout)
    return client.get_scan_crawl_results(ctx.args.scan_id)


RESULTS = Command(
    name="results",
    summary="What the scan fetched: responses, certificates, redirects, hashes.",
    handler=_results,
    positional=SCAN_ID,
    options=[WAIT, TIMEOUT],
    columns=("key", "response.ip.value", "response.port", "response.title", "response.body_hash"),
    fields=("key", "key_type", "type", "first_seen", "last_seen", "response", "scan_id"),
    list_field="response.body_hash",
    examples=("validin scan results 5f1e... --wait --json",),
)


def _link(client, ctx):
    a = ctx.args
    if a.remove:
        client.remove_scan_from_project(a.project, a.scan_id)
    else:
        client.add_scan_to_project(a.project, a.scan_id)
    return [{"key": a.scan_id, "key_type": "scan_id", "type": "SCAN", "first_seen": None, "last_seen": None,
             "project_id": a.project, "action": "unlinked" if a.remove else "linked"}]


LINK = Command(
    name="link",
    summary="Link a scan to a project, or unlink it with --remove (the scan is kept).",
    handler=_link,
    positional=SCAN_ID,
    options=[Option(["-p", "--project"], "Project id.", {"required": True, "metavar": "ID"}),
             Option(["--remove"], "Unlink instead.", {"action": "store_true"})],
    columns=("key", "project_id", "action"),
    fields=("key", "key_type", "type", "project_id", "action"),
    list_field="key",
    examples=("validin scan link 5f1e... -p 1a2b3c",),
)

GROUP = Group(
    name="scan",
    summary="Live scans: fetch a URL now from Validin's crawlers and read what came back.",
    commands=[START, STATUS, RESULTS, LINK],
)
