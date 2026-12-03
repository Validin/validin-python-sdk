---
name: validin-lookalikes
description: Newly registered domains that imitate a brand or domain (typosquats, combosquats, brand-in-subdomain), including regex hunts over new registrations. Uses `validin lookalikes`. Use for brand protection, phishing and smishing discovery, and monitoring. Triggers include "lookalike domains", "typosquats", "domains impersonating", "brand abuse", "new phishing domains for", "newly registered domains like", "brand monitoring".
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
validin dns - --types A --json < new.txt              # live? where hosted?
validin crawl - --lookback 7 --json < new.txt         # what do they serve (titles, body hashes)?
validin registration - --json < new.txt               # registrar / NS / date clusters
```

Prioritize lookalikes that resolve, serve a login-like title or a body hash shared with a known kit, and cluster with other lookalikes on registrar, nameservers or IP. Parked domains with no DNS stay on watch and need no action.

For monitoring, run daily with `--lookback 1` and add confirmed hits to a project (see `validin-projects`) so they alert.

## Conventions

Output envelope, exit codes, stdin piping and cost rules are in the `validin-cli` skill. The exact flags are in `validin lookalikes --help`.
