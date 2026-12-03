"""`validin bulk ...`: list, inspect, rename and stop your bulk searches."""

from __future__ import annotations

from datetime import datetime, timezone

from validin.cli.runner import Command, Group, Option, Positional, usage_error

JOB = Positional("job", "Bulk search job id (see `validin bulk list`).")
JOB_COLUMNS = ("key", "name", "status", "total_indicators", "created")
JOB_FIELDS = ("key", "key_type", "type", "job_id", "name", "description", "status", "created", "total_indicators")


def _iso(epoch):
    if isinstance(epoch, (int, float)):
        return datetime.fromtimestamp(epoch, tz=timezone.utc).isoformat()
    return epoch


def _job_row(job, **extra):
    row = {"key": job.get("job_id"), "key_type": "bulk_job_id", "type": "BULK_JOB", "first_seen": None,
           "last_seen": None, "job_id": job.get("job_id")}
    for name in ("name", "description", "status", "total_indicators"):
        if name in job:
            row[name] = job[name]
    if "create_time" in job:
        row["created"] = _iso(job["create_time"])
    row.update(extra)
    return row


def _list(client, ctx):
    jobs = client.bulk_jobs()
    if ctx.args.status:
        jobs = [j for j in jobs if j.get("status") in ctx.args.status]
    return [_job_row(j) for j in jobs]


LIST = Command(
    name="list",
    summary="Your bulk searches, newest first.",
    handler=_list,
    options=[Option(["--status"], "Only jobs in this state; repeatable.",
                    {"action": "append", "choices": ("queued", "running", "done", "failed", "killed")})],
    columns=JOB_COLUMNS,
    fields=JOB_FIELDS,
    list_field="key",
    examples=("validin bulk list", "validin bulk list --status running -o list"),
)


def _status(client, ctx):
    status = dict(client.bulk_job_status(ctx.args.job))
    status.setdefault("job_id", ctx.args.job)
    extra = {k: status[k] for k in ("completed_indicators", "billed_queries", "result_counts") if k in status}
    return [_job_row(status, **extra)]


STATUS = Command(
    name="status",
    summary="One bulk search's state, progress and per-source result counts.",
    handler=_status,
    positional=JOB,
    columns=("key", "name", "status", "completed_indicators", "total_indicators"),
    fields=(*JOB_FIELDS, "completed_indicators", "billed_queries", "result_counts"),
    list_field="key",
    examples=("validin bulk status 0f1e2d3c-...",),
)


def _edit(client, ctx):
    a = ctx.args
    changes = {k: v for k, v in (("name", a.name), ("description", a.description)) if v is not None}
    if not changes:
        raise usage_error("Nothing to change.", hint="Pass --name and/or --description.")
    return [_job_row(client.edit_bulk_job(a.job, **changes), action="updated")]


EDIT = Command(
    name="edit",
    summary="Rename a bulk search or change its description ('' name resets it to \"Bulk Search\").",
    handler=_edit,
    positional=JOB,
    options=[Option(["--name"], "New name (up to 128 characters).", {"metavar": "TEXT"}),
             Option(["--description"], "New description (up to 1024 characters).", {"metavar": "TEXT"})],
    columns=("key", "action", "name", "description"),
    fields=(*JOB_FIELDS, "action"),
    list_field="key",
    examples=('validin bulk edit 0f1e2d3c-... --name "Seized domains, Nov"',),
)


def _kill(client, ctx):
    result = client.kill_bulk_job(ctx.args.job)
    return [_job_row(result, killed=result.get("killed"), action="killed" if result.get("killed") else "not_running")]


KILL = Command(
    name="kill",
    summary="Stop a queued or running bulk search; results found so far are kept.",
    handler=_kill,
    positional=JOB,
    columns=("key", "action", "status"),
    fields=(*JOB_FIELDS, "action", "killed"),
    list_field="key",
    examples=("validin bulk kill 0f1e2d3c-...",),
)

GROUP = Group(
    name="bulk",
    summary="Bulk searches: list them, check progress, rename and stop them.",
    commands=[LIST, STATUS, EDIT, KILL],
)
