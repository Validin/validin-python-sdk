"""`validin project ...`: create projects and manage the indicators in them."""

from __future__ import annotations

from validin.indicator import IndicatorType
from validin.project import PROJECT_TAGS, TLP_LEVELS
from validin.projects_api import ALERT_PREFERENCE_TYPES, SHARE_PERMISSIONS
from validin.result_set import ResultSet
from validin.cli.runner import Command, Group, Option, Positional, csv_list, usage_error

PROJECT_INDICATOR_TYPES = (IndicatorType.DOMAIN, IndicatorType.IP, IndicatorType.HASH, IndicatorType.STRING)
PROJECT = Positional("project", "Project id (see `validin project list`).")

PROJECT_COLUMNS = ("key", "name", "tlp", "indicators_count", "yara_rules_count", "last_modified")
PROJECT_FIELDS = ("key", "key_type", "type", "id", "name", "description", "author", "created",
                  "last_modified", "visibility", "tlp", "auto_alerts", "indicators_count",
                  "yara_rules_count", "tags")
INDICATOR_FIELDS = ("key", "key_type", "type", "project_id", "action", "note", "tags")

TAG_OPTION = dict(action="append", choices=PROJECT_TAGS, metavar="TAG")
TAG_HELP = f"one of: {', '.join(PROJECT_TAGS)} (quote tags with spaces)"


def _indicator_rows(ctx, action, **extra):
    return [{"key": i.value, "key_type": i.type.value, "type": "PROJECT_INDICATOR", "first_seen": None,
             "last_seen": None, "project_id": ctx.args.project, "action": action, **extra}
            for i in ctx.indicators]


# -- projects -------------------------------------------------------------------

LIST = Command(
    name="list",
    summary="Projects you can see.",
    handler=lambda client, ctx: client.list_projects(),
    columns=PROJECT_COLUMNS,
    fields=PROJECT_FIELDS,
    list_field="key",
    examples=("validin project list", "validin project list -o list"),
)

SHOW = Command(
    name="show",
    summary="One project's details.",
    handler=lambda client, ctx: [client.get_project(ctx.args.project)],
    positional=PROJECT,
    columns=PROJECT_COLUMNS,
    fields=PROJECT_FIELDS,
    list_field="key",
    examples=("validin project show 1a2b3c",),
)


def _tlp(value):
    return None if value == "none" else value


def _create(client, ctx):
    a = ctx.args
    project = client.create_project(a.name, a.description or "")
    if a.tlp:
        project = client.edit_project(project.id, tlp=_tlp(a.tlp))
    return [project]


CREATE = Command(
    name="create",
    summary="Create a project.",
    handler=_create,
    positional=Positional("name", "Project name."),
    options=[Option(["--description"], "Project description.", {"metavar": "TEXT"}),
             Option(["--tlp"], "Traffic Light Protocol level.", {"choices": TLP_LEVELS})],
    columns=PROJECT_COLUMNS,
    fields=PROJECT_FIELDS,
    list_field="key",
    examples=('validin project create "Campaign X" --tlp AMBER -o list',),
)


def _edit(client, ctx):
    a = ctx.args
    changes = {}
    if a.name is not None:
        changes["name"] = a.name
    if a.description is not None:
        changes["description"] = a.description
    if a.tlp is not None:
        changes["tlp"] = _tlp(a.tlp)
    if a.auto_alerts is not None:
        changes["auto_alerts"] = a.auto_alerts == "on"
    if not changes:
        raise usage_error("Nothing to change.", hint="Pass --name, --description, --tlp or --auto-alerts.")
    return [client.edit_project(a.project, **changes)]


EDIT = Command(
    name="edit",
    summary="Rename a project or change its description, TLP or automatic alerts.",
    handler=_edit,
    positional=PROJECT,
    options=[
        Option(["--name"], "New name.", {"metavar": "TEXT"}),
        Option(["--description"], "New description.", {"metavar": "TEXT"}),
        Option(["--tlp"], "TLP level; 'none' clears it.", {"choices": (*TLP_LEVELS, "none")}),
        Option(["--auto-alerts"], "Daily alerts on new activity.", {"choices": ("on", "off")}),
    ],
    columns=PROJECT_COLUMNS,
    fields=PROJECT_FIELDS,
    list_field="key",
    examples=("validin project edit 1a2b3c --tlp RED --auto-alerts on",),
)


def _delete(client, ctx):
    if not ctx.args.yes:
        raise usage_error(f"Deleting project {ctx.args.project} can't be undone.",
                          hint="Re-run with --yes to confirm.")
    client.delete_project(ctx.args.project)
    return [{"key": ctx.args.project, "key_type": "project_id", "type": "PROJECT", "first_seen": None,
             "last_seen": None, "action": "deleted"}]


DELETE = Command(
    name="delete",
    summary="Delete a project and everything in it (needs --yes).",
    handler=_delete,
    positional=PROJECT,
    options=[Option(["--yes"], "Confirm the deletion.", {"action": "store_true"})],
    columns=("key", "action"),
    fields=("key", "key_type", "type", "action"),
    list_field="key",
    examples=("validin project delete 1a2b3c --yes",),
)

# -- indicators -----------------------------------------------------------------

def _indicators(client, ctx):
    result = client.project_indicators(ctx.args.project)
    if ctx.args.tag:
        wanted = set(ctx.args.tag)
        result = ResultSet(records=[r for r in result if wanted & set(r.tags)], metadata=result.metadata)
    if ctx.args.alerting:
        result = ResultSet(records=[r for r in result if r.alert], metadata=result.metadata)
    return result


INDICATORS = Command(
    name="indicators",
    summary="Indicators saved in a project, with tags, notes and alert state.",
    handler=_indicators,
    positional=PROJECT,
    options=[Option(["--tag"], f"Only indicators with this tag; repeatable ({TAG_HELP}).", TAG_OPTION),
             Option(["--alerting"], "Only indicators with alerts.", {"action": "store_true"})],
    columns=("key", "key_type", "tags", "note", "alert", "added"),
    fields=("key", "key_type", "type", "first_seen", "last_seen", "added_by", "added", "alert", "note", "tags"),
    list_field="key",
    examples=("validin project indicators 1a2b3c",
              "validin project indicators 1a2b3c --tag confirmed -o list | validin dns -"),
)


def _add(client, ctx):
    a = ctx.args
    client.add_to_project(a.project, ctx.targets, note=a.note or "", tags=a.tag)
    return _indicator_rows(ctx, "added", note=a.note, tags=a.tag or [])


ADD = Command(
    name="add",
    summary="Add indicators to a project, optionally with a note and tags.",
    handler=_add,
    positional=PROJECT,
    indicator_types=PROJECT_INDICATOR_TYPES,
    options=[Option(["--note"], "Note for every added indicator.", {"metavar": "TEXT"}),
             Option(["--tag"], f"Tag for every added indicator; repeatable ({TAG_HELP}).", TAG_OPTION)],
    columns=("key", "key_type", "action", "tags"),
    fields=INDICATOR_FIELDS,
    list_field="key",
    examples=("validin project add 1a2b3c evil.example 203.0.113.7 --tag suspected",
              "validin lookalikes acme.com -o list | validin project add 1a2b3c - --tag unconfirmed"),
)


def _remove(client, ctx):
    client.remove_from_project(ctx.args.project, ctx.targets)
    return _indicator_rows(ctx, "removed")


REMOVE = Command(
    name="remove",
    summary="Remove indicators from a project.",
    handler=_remove,
    positional=PROJECT,
    indicator_types=PROJECT_INDICATOR_TYPES,
    columns=("key", "key_type", "action"),
    fields=INDICATOR_FIELDS,
    list_field="key",
    examples=("validin project remove 1a2b3c evil.example",),
)


def _update(client, ctx):
    a = ctx.args
    if not (a.tag or a.untag or a.note is not None):
        raise usage_error("Nothing to change.", hint="Pass --tag, --untag or --note.")

    def update(indicator):
        if a.tag:
            client.add_indicator_tags(a.project, indicator, a.tag)
        if a.untag:
            client.remove_indicator_tags(a.project, indicator, a.untag)
        if a.note is not None:
            client.set_indicator_note(a.project, indicator, a.note)
        return {"key": indicator.value, "key_type": indicator.type.value, "type": "PROJECT_INDICATOR",
                "first_seen": None, "last_seen": None, "project_id": a.project, "action": "updated",
                "tags_added": a.tag or [], "tags_removed": a.untag or [], "note": a.note}

    # Per-indicator calls: one failing (e.g. not in the project) doesn't stop the rest.
    return client._run_bulk_query(ctx.targets, update)


UPDATE = Command(
    name="update",
    summary="Tag, untag or set the note on indicators already in a project.",
    handler=_update,
    positional=PROJECT,
    indicator_types=PROJECT_INDICATOR_TYPES,
    options=[Option(["--tag"], f"Add this tag; repeatable ({TAG_HELP}).", TAG_OPTION),
             Option(["--untag"], "Remove this tag; repeatable.", TAG_OPTION),
             Option(["--note"], "Replace the note ('' clears it).", {"metavar": "TEXT"})],
    columns=("key", "action", "tags_added", "tags_removed", "note"),
    fields=("key", "key_type", "type", "project_id", "action", "tags_added", "tags_removed", "note"),
    list_field="key",
    examples=('validin project update 1a2b3c evil.example --tag confirmed --untag suspected',
              'validin project update 1a2b3c 203.0.113.7 --note "C2, seen in campaign X"'),
)

# -- scans & alerts -------------------------------------------------------------

def _scans(client, ctx):
    return [{"key": s.get("scan_id") or s.get("id"), "key_type": "scan_id", "type": "SCAN",
             "first_seen": None, "last_seen": None, **s} for s in client.project_scans(ctx.args.project)]


SCANS = Command(
    name="scans",
    summary="Live scans linked to a project (link more with `validin scan start --project`).",
    handler=_scans,
    positional=PROJECT,
    columns=("key", "find", "status"),
    fields=("key", "key_type", "type", "scan_id"),
    list_field="key",
    examples=("validin project scans 1a2b3c",),
)


def _alerts(client, ctx):
    a = ctx.args
    if a.dates and a.date:
        raise usage_error("--date and --dates are mutually exclusive.")
    if a.dates:
        return [dict(d) for d in client.project_alert_dates(a.project)]
    day = a.date
    if day is None:
        # /alerts/latest mislabels its date, so find the newest day ourselves.
        dates = client.project_alert_dates(a.project)
        if not dates:
            return []
        day = str(dates[0].get("date"))
    payload = client.project_alerts(a.project, day)
    return [{"date": payload.get("date", day), **(alert if isinstance(alert, dict) else {"value": alert})}
            for alert in payload.get("results") or []]


ALERTS = Command(
    name="alerts",
    summary="A project's alerts for its newest alert day, or for --date; --dates lists the days.",
    handler=_alerts,
    positional=PROJECT,
    options=[Option(["--date"], "Alerts for this UTC day (YYYY-MM-DD).", {"metavar": "DATE"}),
             Option(["--dates"], "List the days that have alerts instead.", {"action": "store_true"})],
    columns=("date", "alert_rowid", "key", "type", "value"),
    # Alert rows are passed through as the API stores them, plus their "date".
    fields=("date", "alert_rowid", "alert_id"),
    list_field="key",
    examples=("validin project alerts 1a2b3c", "validin project alerts 1a2b3c --dates",
              "validin project alerts 1a2b3c --date 2026-11-13 --json"),
)


def _row(key, key_type, row_type, **extra):
    return {"key": key, "key_type": key_type, "type": row_type, "first_seen": None, "last_seen": None, **extra}


def _parse_prefs(values):
    prefs = {}
    for value in values:
        source, sep, types = value.partition("=")
        if not sep or not source.strip():
            raise usage_error(f"--set {value!r} isn't SOURCE=TYPE[,TYPE...].",
                              hint=f"Sources: {', '.join(ALERT_PREFERENCE_TYPES)}. e.g. --set dns=A,NS")
        prefs.setdefault(source.strip(), []).extend(csv_list(types) or [])
    return prefs


def _alert_prefs(client, ctx):
    a = ctx.args
    if a.set and a.clear:
        raise usage_error("--set and --clear are mutually exclusive.")
    if a.set or a.clear:
        prefs = client.set_project_alert_preferences(a.project, {} if a.clear else _parse_prefs(a.set))
    else:
        prefs = client.project_alert_preferences(a.project)
    return [_row(source, "alert_source", "ALERT_PREFERENCE", project_id=a.project, source=source, types=list(types))
            for source, types in (prefs or {}).items()]


ALERT_PREFS = Command(
    name="alert-prefs",
    summary="Show a project's alert preferences (change types that alert, by source), or replace them with --set.",
    handler=_alert_prefs,
    positional=PROJECT,
    options=[Option(["--set"], "SOURCE=TYPE[,TYPE...]; repeatable. Replaces all preferences: sources left out "
                               f"raise no alerts. Sources: {', '.join(ALERT_PREFERENCE_TYPES)}.",
                    {"action": "append", "metavar": "SOURCE=TYPES"}),
             Option(["--clear"], "Turn every alert type off.", {"action": "store_true"})],
    columns=("source", "types"),
    fields=("key", "key_type", "type", "project_id", "source", "types"),
    list_field="key",
    examples=("validin project alert-prefs 1a2b3c",
              "validin project alert-prefs 1a2b3c --set dns=A,AAAA,NS --set subdomains=new"),
)


def _unalert(client, ctx):
    removed = client.stop_alerting(ctx.args.project, ctx.targets)
    return ResultSet(records=_indicator_rows(ctx, "alerting_off"),
                     metadata={"envelope_extra": {"removed": removed}})


UNALERT = Command(
    name="unalert",
    summary="Stop alerting on indicators; they stay in the project.",
    handler=_unalert,
    positional=PROJECT,
    indicator_types=PROJECT_INDICATOR_TYPES,
    columns=("key", "key_type", "action"),
    fields=INDICATOR_FIELDS,
    list_field="key",
    examples=("validin project unalert 1a2b3c evil.example",
              "validin project indicators 1a2b3c --alerting -o list | validin project unalert 1a2b3c -"),
)


def _int_values(ctx, values, what):
    out = []
    for value in ctx.read_values(values):
        try:
            number = int(value)
        except ValueError:
            raise usage_error(f"{what} must be positive integers; got {value!r}.")
        if number <= 0:
            raise usage_error(f"{what} must be positive integers; got {value!r}.")
        out.append(number)
    if not out:
        raise usage_error(f"No {what} given.")
    return out


def _delete_alerts(client, ctx):
    rowids = _int_values(ctx, ctx.args.alert_rowid, "alert row IDs")
    deleted = client.delete_project_alerts(ctx.args.project, rowids)
    return [_row(ctx.args.project, "project_id", "PROJECT_ALERTS", action="deleted",
                 requested=len(rowids), deleted=deleted)]


DELETE_ALERTS = Command(
    name="delete-alerts",
    summary="Delete alert records by alert_rowid (from `validin project alerts --json`).",
    handler=_delete_alerts,
    positional=[PROJECT, Positional("alert_rowid", "alert_rowid values; omit to read stdin, one per line.", nargs="*")],
    columns=("key", "action", "requested", "deleted"),
    fields=("key", "key_type", "type", "action", "requested", "deleted"),
    list_field="key",
    examples=("validin project delete-alerts 1a2b3c 3589 3590",
              "validin project alerts 1a2b3c --json | jq '.results[].alert_rowid' "
              "| validin project delete-alerts 1a2b3c -"),
)

# -- members & sharing (enterprise) -------------------------------------------

MEMBER_COLUMNS = ("key", "name", "edit", "alert")
MEMBER_FIELDS = ("key", "key_type", "type", "user_id", "name", "edit", "alert")


def _member_row(member, **extra):
    return _row(member.get("user_id"), "user_id", "PROJECT_MEMBER", user_id=member.get("user_id"),
                name=member.get("name"), edit=member.get("edit"), alert=member.get("alert"), **extra)


MEMBERS = Command(
    name="members",
    summary="People a project is shared with, and their permissions (enterprise).",
    handler=lambda client, ctx: [_member_row(m) for m in client.project_members(ctx.args.project)],
    positional=PROJECT,
    columns=MEMBER_COLUMNS,
    fields=MEMBER_FIELDS,
    list_field="key",
    examples=("validin project members 1a2b3c",),
)


def _share(client, ctx):
    a = ctx.args
    users = ctx.read_values(a.user)
    if not users:
        raise usage_error("No users given.")
    shared = client.share_project(a.project, users, permission=a.permission, alert=a.alert,
                                  notify=a.notify, message=a.message)
    return [_row(a.project, "project_id", "PROJECT_SHARE", action="shared", users=users,
                 permission=a.permission, alert=a.alert, notified=a.notify, newly_shared=shared)]


SHARE = Command(
    name="share",
    summary="Share a project with existing users by user_id or email (enterprise). "
            "Current members keep their permissions.",
    handler=_share,
    positional=[PROJECT, Positional("user", "user_id or email; omit to read stdin, one per line.", nargs="*")],
    options=[Option(["--permission"], "Permission for the new members (default: view).",
                    {"choices": SHARE_PERMISSIONS, "default": "view"}),
             Option(["--alert"], "Send them the project's alerts.", {"action": "store_true"}),
             Option(["--notify"], "Notify and email each newly added member.", {"action": "store_true"}),
             Option(["--message"], "Message for the notification email.", {"metavar": "TEXT"})],
    columns=("key", "action", "permission", "newly_shared"),
    fields=("key", "key_type", "type", "action", "users", "permission", "alert", "notified", "newly_shared"),
    list_field="key",
    examples=("validin project share 1a2b3c analyst@example.com --permission add-indicators",
              'validin project share 1a2b3c 3f2e1d0c-... --notify --message "Campaign X infra"'),
)


def _unshare(client, ctx):
    a = ctx.args
    if bool(a.user) == bool(a.leave):
        raise usage_error("Pass a USER to remove, or --leave to remove yourself.")
    removed = client.leave_project(a.project) if a.leave else client.unshare_project(a.project, a.user)
    return [_member_row({"user_id": removed.get("user_id"), "edit": removed.get("edit")},
                        project_id=a.project, action="left" if a.leave else "removed")]


UNSHARE = Command(
    name="unshare",
    summary="Remove a member from a project, or --leave it yourself (enterprise).",
    handler=_unshare,
    positional=Positional("project", "Project id (see `validin project list`)."),
    options=[Option(["--user"], "user_id or email of the member to remove.", {"metavar": "USER"}),
             Option(["--leave"], "Remove yourself instead.", {"action": "store_true"})],
    columns=("key", "action", "edit"),
    fields=(*MEMBER_FIELDS, "project_id", "action"),
    list_field="key",
    examples=("validin project unshare 1a2b3c --user analyst@example.com",
              "validin project unshare 1a2b3c --leave"),
)


def _permission(client, ctx):
    a = ctx.args
    result = client.set_member_permission(a.project, a.user, a.level)
    return [_member_row({"user_id": result.get("user_id"), "edit": (result.get("permissions") or {}).get("edit")},
                        project_id=a.project, action="updated")]


PERMISSION = Command(
    name="permission",
    summary="Change a member's permission level (enterprise).",
    handler=_permission,
    positional=[PROJECT, Positional("user", "user_id or email of the member."),
                Positional("level", f"New level: {', '.join(SHARE_PERMISSIONS)}.")],
    columns=("key", "action", "edit"),
    fields=(*MEMBER_FIELDS, "project_id", "action"),
    list_field="key",
    examples=("validin project permission 1a2b3c analyst@example.com view",),
)

# -- resources ----------------------------------------------------------------

RESOURCE_FIELDS = ("key", "key_type", "type", "url", "note", "added_by", "time", "project_id")


def _resource_row(project_id, url, **extra):
    return _row(url, "url", "PROJECT_RESOURCE", url=url, project_id=project_id, **extra)


def _resources(client, ctx):
    from datetime import datetime, timezone

    rows = []
    for r in client.project_resources(ctx.args.project):
        when = r.get("time")
        if isinstance(when, (int, float)):
            when = datetime.fromtimestamp(when, tz=timezone.utc).isoformat()
        rows.append(_resource_row(ctx.args.project, r.get("url"), note=r.get("note"),
                                  added_by=r.get("added_by"), time=when))
    return rows


RESOURCES = Command(
    name="resources",
    summary="Reference links saved to a project, with their notes.",
    handler=_resources,
    positional=PROJECT,
    columns=("key", "note", "added_by", "time"),
    fields=RESOURCE_FIELDS,
    list_field="key",
    examples=("validin project resources 1a2b3c", "validin project resources 1a2b3c -o list"),
)

URL = Positional("url", "http or https URL.")


def _resource_add(client, ctx):
    a = ctx.args
    client.add_project_resource(a.project, a.url, a.note)
    return [_resource_row(a.project, a.url, note=a.note, action="added")]


RESOURCE_ADD = Command(
    name="resource-add",
    summary="Save a reference link to a project.",
    handler=_resource_add,
    positional=[PROJECT, URL],
    options=[Option(["--note"], "Note about the link.", {"metavar": "TEXT"})],
    columns=("key", "action", "note"),
    fields=(*RESOURCE_FIELDS, "action"),
    list_field="key",
    examples=('validin project resource-add 1a2b3c https://example.com/report --note "Vendor write-up"',),
)


def _resource_note(client, ctx):
    a = ctx.args
    result = client.set_project_resource_note(a.project, a.url, a.note)
    return [_resource_row(a.project, a.url, note=result.get("note", a.note), action="updated")]


RESOURCE_NOTE = Command(
    name="resource-note",
    summary="Replace a reference link's note ('' clears it).",
    handler=_resource_note,
    positional=[PROJECT, URL, Positional("note", "New note.")],
    columns=("key", "action", "note"),
    fields=(*RESOURCE_FIELDS, "action"),
    list_field="key",
    examples=('validin project resource-note 1a2b3c https://example.com/report "Updated analysis"',),
)


def _resource_delete(client, ctx):
    urls = ctx.read_values(ctx.args.url)
    if not urls:
        raise usage_error("No URLs given.")
    # The API only returns a count, so look first to say which URLs were there, and send only those.
    existing = {r.get("url") for r in client.project_resources(ctx.args.project)}
    present = [u for u in urls if u in existing]
    deleted = client.delete_project_resources(ctx.args.project, present) if present else 0
    return ResultSet(records=[_resource_row(ctx.args.project, u, action="deleted" if u in existing else "not_found")
                              for u in urls],
                     metadata={"envelope_extra": {"deleted": deleted}})


RESOURCE_DELETE = Command(
    name="resource-delete",
    summary="Delete reference links from a project; links it doesn't have are ignored.",
    handler=_resource_delete,
    positional=[PROJECT, Positional("url", "URLs to delete; omit to read stdin, one per line.", nargs="*")],
    columns=("key", "action"),
    fields=(*RESOURCE_FIELDS, "action"),
    list_field="key",
    examples=("validin project resource-delete 1a2b3c https://example.com/report",
              "validin project resources 1a2b3c -o list | validin project resource-delete 1a2b3c -"),
)

GROUP = Group(
    name="project",
    summary="Projects: create, share and annotate them; manage their indicators, alerts and links.",
    commands=[LIST, SHOW, CREATE, EDIT, DELETE, INDICATORS, ADD, REMOVE, UPDATE, SCANS, ALERTS, ALERT_PREFS,
              UNALERT, DELETE_ALERTS, MEMBERS, SHARE, UNSHARE, PERMISSION, RESOURCES, RESOURCE_ADD,
              RESOURCE_NOTE, RESOURCE_DELETE],
)
