---
name: validin-projects
description: Track indicators and run YARA in Validin projects. Covers creating projects, adding, tagging and annotating indicators, reading project alerts, writing and versioning YARA rules, retrohunting history, live tracking, and reading matches. Uses `validin project` and `validin yara`. Triggers include "add to project", "track these indicators", "tag as confirmed", "project alerts", "monitor these domains", "YARA rule", "retrohunt", "YARA matches", "track this rule".
---

# Projects and YARA

Projects are shared with the user's team, and every change here is visible to them. Confirm before creating, editing, deleting, sharing or bulk-changing anything unless the user asked for exactly that change. `project delete` and `yara delete` need `--yes` and cannot be undone; never pass `--yes` on your own initiative.

## Projects

```bash
validin project list --json
validin project show <project> --json
validin project create "Campaign X" --description "..." --tlp AMBER -o list   # prints the new id
validin project edit <project> --auto-alerts on
```

## Indicators

```bash
validin project add <project> evil.example 203.0.113.7 --tag suspected --note "phish kit, seen 2026-11-30"
validin lookalikes acme.com -o list | validin project add <project> - --tag unconfirmed
validin project update <project> evil.example --tag confirmed --untag suspected
validin project update <project> evil.example --note ""       # clear the note
validin project indicators <project> --tag confirmed -o list
validin project indicators <project> --alerting --json
validin project remove <project> benign.example
```

- Tags (fixed set): `ground truth`, `confirmed`, `unconfirmed`, `rejected`, `suspected`, `compromised`. Quote `"ground truth"`.
- Projects hold domains, IPs, hashes and strings, not CIDRs.
- Write notes that say why the indicator is there and how it was found (the pivot), so teammates can audit it.
- Tag carefully. Use `confirmed` only with evidence, and use `suspected` / `unconfirmed` for pivot output that hasn't been reviewed.

## Alerts

```bash
validin project alerts <project> --json             # newest alert day
validin project alerts <project> --dates -o list    # days that have alerts
validin project alerts <project> --date 2026-11-29 --json
validin project alert-prefs <project> --json                       # change types that alert, by source
validin project alert-prefs <project> --set dns=A,AAAA,NS --set subdomains=new   # replaces all of them
validin project unalert <project> evil.example                     # stop alerting; indicator stays
validin project delete-alerts <project> 3589 3590                  # alert_rowid from `alerts --json`
```

- `alert-prefs --set` replaces the whole set; sources left out stop alerting. Show the user the current preferences before changing them.
- `unalert` keeps the indicator in the project; `delete-alerts` erases alert history records. Both change what the team sees. Confirm first.

## Sharing (enterprise accounts)

```bash
validin project members <project> --json                           # user_id, name, edit, alert
validin project share <project> analyst@example.com --permission view   # default view; edit|add-indicators|view
validin project permission <project> <user_id> add-indicators
validin project unshare <project> --user <user_id>                 # or --leave to remove yourself
```

- Sharing gives people access to everything in the project. Never share, unshare or change permissions without the user asking for that exact change. `share --notify` emails each new member.

## Resources (reference links)

```bash
validin project resources <project> --json
validin project resource-add <project> https://vendor.example/report --note "Vendor write-up"
validin project resource-note <project> https://vendor.example/report "Updated analysis"
validin project resource-delete <project> https://vendor.example/report
```

## Scans in a project

```bash
validin scan start https://evil.example --wait -p <project>
validin scan link <scan_id> -p <project>            # --remove to unlink
validin project scans <project> --json
```

## YARA over Validin's crawled content

Rules live in a project. Writing, retrohunting and tracking need an account with YARA access; listing rules and reading matches do not.

```bash
validin yara list -p <project> --json
validin yara add rule.yar -p <project> -o list                  # → rule id ('-' reads stdin)
validin yara show <rule> -p <project> -o list > rule.yar        # current source
validin yara edit <rule> rule.yar -p <project>                  # saves a new version
validin yara retrohunt <rule> -p <project> --hours 168          # 1-168h of history, latest version
validin yara track <rule> -p <project>                          # match new content as it's crawled
validin yara matches <rule> -p <project> --first-seen 2026-11-01 --json
validin yara matches <rule> -p <project> -o list | validin reputation -
validin yara untrack <rule> -p <project>
validin yara cancel <rule> -p <project>                         # stop running retrohunts
validin yara delete-matches <rule> 25296367 -p <project>        # row IDs from the match's row_ids
validin yara delete <rule> -p <project> --yes                   # rule, versions, runs and matches; permanent
```

- Match records carry `host`, `ip`, `path`, `title`, `hash`, `response_date`, `match_time` and `row_ids` (for `delete-matches`).
- `yara delete` needs `--yes` and can't be undone; never pass `--yes` on your own initiative. Add `--html` for the matched HTML, which is large; use it only when needed.
- Build rules from real samples. Collect HTML with `validin crawl` and `validin content` (see `validin-web`), write strings that are specific to the kit, then retrohunt a short window first to measure false positives before tracking.
- `retrohunt --notify alert|alert_and_email` and `track` create ongoing notifications for the team. Confirm first.

## Conventions

Output envelope, exit codes, stdin piping and cost rules are in the `validin-cli` skill. The exact flags are in `validin project <subcommand> --help` and `validin yara <subcommand> --help`.
