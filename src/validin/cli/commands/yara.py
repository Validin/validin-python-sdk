"""`validin yara ...`: manage a project's YARA rules, run retrohunts, read matches."""

from __future__ import annotations

from validin.projects_api import YARA_NOTIFICATIONS, YARA_SOURCES
from validin.cli.commands.lookups import FIRST_SEEN, LAST_SEEN
from validin.cli.runner import Command, Group, Option, Positional, usage_error

PROJECT = Option(["-p", "--project"], "Project id that holds the rules.",
                 {"required": True, "metavar": "ID"})
RULE = Positional("rule", "Rule id (see `validin yara list`).")
SOURCE_FILE = Positional("file", "File with the full YARA source. Omit to read stdin.", nargs="?")
VERSION = Option(["--version"], "Rule version (default: the latest).", {"type": int, "metavar": "N"})
SOURCES = Option(["--source"], f"Content to match; repeatable ({', '.join(YARA_SOURCES)}; default: all).",
                 {"action": "append", "choices": YARA_SOURCES})

RULE_COLUMNS = ("key", "name", "latest_version", "tracked", "added_by")
RULE_FIELDS = ("key", "key_type", "type", "rule_id", "project_id", "name", "added_by", "created_at",
               "tracked", "latest_version", "versions", "source")
ACTION_COLUMNS = ("key", "action", "version")
ACTION_FIELDS = ("key", "key_type", "type", "rule_id", "project_id", "action", "version", "response")


def _action_row(ctx, action, rule_id=None, **extra):
    rule_id = rule_id or ctx.args.rule
    return {"key": rule_id, "key_type": "yara_rule_id", "type": "YARA_RULE", "first_seen": None,
            "last_seen": None, "rule_id": rule_id, "project_id": ctx.args.project, "action": action, **extra}


def _version(client, ctx):
    if ctx.args.version is not None:
        return ctx.args.version
    return client.get_yara_rule(ctx.args.project, ctx.args.rule).latest_version or 0


LIST = Command(
    name="list",
    summary="YARA rules in a project.",
    handler=lambda client, ctx: client.yara_rules(ctx.args.project),
    options=[PROJECT],
    columns=RULE_COLUMNS,
    fields=RULE_FIELDS,
    list_field="key",
    examples=("validin yara list -p 1a2b3c",),
)

SHOW = Command(
    name="show",
    summary="One rule: versions, tracking state and source (`-o list` prints just the source).",
    handler=lambda client, ctx: [client.get_yara_rule(ctx.args.project, ctx.args.rule)],
    positional=RULE,
    options=[PROJECT],
    columns=RULE_COLUMNS,
    fields=RULE_FIELDS,
    list_field="source",
    examples=("validin yara show r123 -p 1a2b3c", "validin yara show r123 -p 1a2b3c -o list > rule.yar"),
)


def _add(client, ctx):
    rule_id = client.add_yara_rule(ctx.args.project, ctx.read_text(ctx.args.file))
    return [_action_row(ctx, "created", rule_id=rule_id)]


ADD = Command(
    name="add",
    summary="Create a rule from a YARA source file.",
    handler=_add,
    positional=SOURCE_FILE,
    options=[PROJECT],
    columns=ACTION_COLUMNS,
    fields=ACTION_FIELDS,
    list_field="key",
    examples=("validin yara add rule.yar -p 1a2b3c -o list",),
)


def _edit(client, ctx):
    a = ctx.args
    rule_id = client.edit_yara_rule(a.project, a.rule, ctx.read_text(a.file),
                                    base_version=a.base_version, name=a.name)
    return [_action_row(ctx, "updated", rule_id=rule_id)]


EDIT = Command(
    name="edit",
    summary="Save new source as a new version of a rule.",
    handler=_edit,
    positional=[RULE, SOURCE_FILE],
    options=[PROJECT,
             Option(["--base-version"], "Version being edited (default: the latest).",
                    {"type": int, "metavar": "N"}),
             Option(["--name"], "Rule name (default: from the `rule <name>` line).", {"metavar": "NAME"})],
    columns=ACTION_COLUMNS,
    fields=ACTION_FIELDS,
    list_field="key",
    examples=("validin yara edit r123 rule.yar -p 1a2b3c",),
)


def _matches(client, ctx):
    a = ctx.args
    return client.yara_matches(a.project, a.rule, include_html=a.html, first_seen=a.first_seen,
                               last_seen=a.last_seen, sort_by=a.sort, sort_order=a.order)


MATCHES = Command(
    name="matches",
    summary="Content that matched a rule (every page is fetched).",
    handler=_matches,
    positional=RULE,
    options=[PROJECT, FIRST_SEEN, LAST_SEEN,
             Option(["--sort"], "Sort key (default: match_time).", {"choices": ("match_time", "response_date")}),
             Option(["--order"], "Sort order (default: asc).", {"choices": ("asc", "desc")}),
             Option(["--html"], "Include the matched HTML.", {"action": "store_true"})],
    columns=("key", "ip", "path", "title", "hash", "match_time"),
    fields=("key", "key_type", "type", "first_seen", "last_seen", "host", "ip", "response", "path",
            "title", "hash", "bytes_received", "response_date", "match_time", "row_ids", "html"),
    list_field="key",
    examples=("validin yara matches r123 -p 1a2b3c --first-seen 2026-11-01",
              "validin yara matches r123 -p 1a2b3c -o list | validin reputation -"),
)


def _retrohunt(client, ctx):
    a = ctx.args
    version = _version(client, ctx)
    response = client.run_yara_retrohunt(a.project, a.rule, version, lookback_hours=a.hours,
                                         notification=a.notify, sources=a.source)
    return [_action_row(ctx, "retrohunt_started", version=version, lookback_hours=a.hours,
                        response=dict(response))]


RETROHUNT = Command(
    name="retrohunt",
    summary="Scan up to 168 hours of history with a rule version.",
    handler=_retrohunt,
    positional=RULE,
    options=[PROJECT, VERSION,
             Option(["--hours"], "How far back to scan (1-168).", {"type": int, "default": 1, "metavar": "N"}),
             Option(["--notify"], "Notification when matches arrive.",
                    {"choices": YARA_NOTIFICATIONS, "default": "none"}),
             SOURCES],
    columns=(*ACTION_COLUMNS, "lookback_hours"),
    fields=(*ACTION_FIELDS, "lookback_hours"),
    list_field="key",
    examples=("validin yara retrohunt r123 -p 1a2b3c --hours 72 --notify alert",),
)


def _cancel(client, ctx):
    response = client.cancel_yara_retrohunt(ctx.args.project, ctx.args.rule, run_id=ctx.args.run_id)
    return [_action_row(ctx, "retrohunt_cancelled", run_id=ctx.args.run_id, response=dict(response))]


CANCEL = Command(
    name="cancel",
    summary="Cancel a rule's running retrohunts (or just --run-id).",
    handler=_cancel,
    positional=RULE,
    options=[PROJECT, Option(["--run-id"], "Only this run.", {"metavar": "ID"})],
    columns=ACTION_COLUMNS,
    fields=ACTION_FIELDS,
    list_field="key",
    examples=("validin yara cancel r123 -p 1a2b3c",),
)


def _track(client, ctx):
    a = ctx.args
    version = _version(client, ctx)
    response = client.track_yara_rule(a.project, a.rule, version, sources=a.source or YARA_SOURCES)
    return [_action_row(ctx, "tracking", version=version, response=dict(response))]


TRACK = Command(
    name="track",
    summary="Match new content against a rule version as it is crawled.",
    handler=_track,
    positional=RULE,
    options=[PROJECT, VERSION, SOURCES],
    columns=ACTION_COLUMNS,
    fields=ACTION_FIELDS,
    list_field="key",
    examples=("validin yara track r123 -p 1a2b3c",),
)


def _untrack(client, ctx):
    response = client.untrack_yara_rule(ctx.args.project, ctx.args.rule)
    return [_action_row(ctx, "untracked", response=dict(response))]


UNTRACK = Command(
    name="untrack",
    summary="Stop live matching for a rule.",
    handler=_untrack,
    positional=RULE,
    options=[PROJECT],
    columns=ACTION_COLUMNS,
    fields=ACTION_FIELDS,
    list_field="key",
    examples=("validin yara untrack r123 -p 1a2b3c",),
)

def _delete(client, ctx):
    if not ctx.args.yes:
        raise usage_error(f"Deleting rule {ctx.args.rule} removes all its versions, runs and matches, "
                          "and can't be undone.", hint="Re-run with --yes to confirm.")
    client.delete_yara_rule(ctx.args.project, ctx.args.rule)
    return [_action_row(ctx, "deleted")]


DELETE = Command(
    name="delete",
    summary="Delete a rule with all its versions, runs and matches (needs --yes).",
    handler=_delete,
    positional=RULE,
    options=[PROJECT, Option(["--yes"], "Confirm the deletion.", {"action": "store_true"})],
    columns=("key", "action"),
    fields=("key", "key_type", "type", "rule_id", "project_id", "action"),
    list_field="key",
    examples=("validin yara delete r123 -p 1a2b3c --yes",),
)


def _delete_matches(client, ctx):
    ids = []
    for value in ctx.read_values(ctx.args.row_id):
        try:
            ids.append(int(value))
        except ValueError:
            raise usage_error(f"Row IDs must be positive integers; got {value!r}.")
    if not ids:
        raise usage_error("No row IDs given.")
    deleted = client.delete_yara_matches(ctx.args.project, ctx.args.rule, ids)
    return [_action_row(ctx, "matches_deleted", requested=len(set(ids)), deleted=deleted)]


DELETE_MATCHES = Command(
    name="delete-matches",
    summary="Delete a rule's matches by row ID (the row_ids field of `validin yara matches --json`).",
    handler=_delete_matches,
    positional=[RULE, Positional("row_id", "Match row IDs; omit to read stdin, one per line.", nargs="*")],
    options=[PROJECT],
    columns=("key", "action", "requested", "deleted"),
    fields=("key", "key_type", "type", "rule_id", "project_id", "action", "requested", "deleted"),
    list_field="key",
    examples=("validin yara delete-matches r123 25296367 25292896 -p 1a2b3c",
              "validin yara matches r123 -p 1a2b3c --json | jq '.results[].row_ids[]' "
              "| validin yara delete-matches r123 - -p 1a2b3c"),
)

GROUP = Group(
    name="yara",
    summary="YARA rules in a project: write them, retrohunt, track live, read and prune matches.",
    commands=[LIST, SHOW, ADD, EDIT, DELETE, MATCHES, DELETE_MATCHES, RETROHUNT, CANCEL, TRACK, UNTRACK],
)
