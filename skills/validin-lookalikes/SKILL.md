---
name: validin-lookalikes
description: Find recently observed brand lookalikes, typosquats, combosquats, and regex domain matches with Validin. Use for impersonation discovery and triage; resemblance alone does not establish phishing or authorize monitoring writes.
---

# Lookalike domains

```bash
validin lookalikes acme.com --lookback 7 --json
validin lookalikes acme.com --depth labels --similarity 2 -o list
validin lookalikes acme.com --exclude acme.net,acmecorp --lookback 30 -o list
validin lookalikes "/^(acme|acmebank)-(login|verify|secure)\./" --lookback 14 -o list   # regex target
```

| Option | Meaning |
|---|---|
| `--lookback N` | registered in the last N days (1-90) |
| `--depth labels\|subdomains\|fqdns` | what to compare: single labels, the brand inside a subdomain, or whole names |
| `--similarity 0-4` | edit-distance threshold; not for regex targets |
| `--exclude` | domains or keywords to drop (your own domains, known partners); repeatable or comma-separated |
| `--limit N` | 1-250 |

A slash-delimited target (`/…/`) is a regex over new registrations, which suits multi-brand or keyword hunts (for example delivery, telecom and bank brands on cheap TLDs).

Each result: `key` (the lookalike), `keyword`, `match`, `similarity`, `first_seen` (when it appeared).

## Triage workflow

```bash
validin lookalikes acme.com --lookback 7 -o list > new.txt
validin reputation - --json < new.txt                 # verdicts and annotations
validin dns - --types A --json < new.txt              # observed resolutions and hosting history
validin crawl - --lookback 7 --json < new.txt         # what do they serve (titles, body hashes)?
validin registration - --json < new.txt               # registrar / NS / date clusters
```

Prioritize lookalikes that resolve, serve a login-like title or a body hash shared with a known kit, and cluster with other lookalikes on registrar, nameservers or IP. Parking and missing DNS do not prove safety or intent; report them as unresolved when relevant.

If monitoring is requested, use overlapping lookback windows and deduplicate against prior observations to reduce gaps from missed runs. Add reviewed candidates to a project only within authorized scope (see [projects](../validin-projects/SKILL.md)).

## Conventions

Output envelope, exit codes, stdin piping and cost rules are in [CLI conventions](../validin-cli/SKILL.md). The exact flags are in `validin lookalikes --help`.
