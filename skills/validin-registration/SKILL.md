---
name: validin-registration
description: Domain and IP registration data (WHOIS/RDAP) from Validin. Covers registration history snapshots, live registry lookups, and reverse searches for every domain whose registration fields contain an email, name or organization. Uses `validin registration`. Triggers include "WHOIS", "RDAP", "who registered", "registrar", "registration date", "when was this registered", "domains registered by this email", "reverse WHOIS", "IP owner", "netblock owner".
---

# Registration (WHOIS / RDAP)

## History

```bash
validin registration example.com --json
validin registration example.com --limit 5 --lookback 365 --json
validin registration example.com --wildcard --json      # include subdomains
```

Each result's `registration` has `domain`, `registrar`, `nameservers`, `status`, `registered`, `expires`, `updated`, `changed`, `deleted`, `transfer` and `snapshot_date`. Diff snapshots to spot transfers, registrar changes, nameserver moves and re-registration after expiry.

## Reverse search on registration fields

```bash
validin registration "admin@evil-registrant.example" --as string --json
validin registration "Evil Holdings LLC" --as string -o list
validin registration admin@evil-registrant.example --field REGISTRANT_EMAIL -o list   # one field only
validin registration "Evil Holdings LLC" --field REGISTRANT_ORG --lookback 90 --json
```

`--as string` searches all registration fields for the value. Each result's `type` names the field that matched, e.g. `tech_email` or `registrant_email`. `--field` searches one field (e.g. `REGISTRANT_EMAIL`, `REGISTRANT_ORG`, `REGISTRAR`, `TECH_EMAIL`; `validin commands --json` lists all 89), sends the value as text whatever it looks like, and lists the matching domains with `-o list`. An unknown field name returns nothing, with a note on stderr. `--field` is history only, not `--live`. Privacy-proxy emails and registrar abuse contacts match huge numbers of unrelated domains. Check the result size, and treat a large set as noise rather than attribution.

## Live registry lookup

```bash
validin registration example.com --live --json            # RDAP now (up to 30s; cached 24h)
validin registration 203.0.113.7 --live --json            # IPs and CIDRs: live only
validin registration example.com --live --mode whois --raw --json   # raw WHOIS text in the JSON
```

Use `--live` for current state, or for IP and netblock ownership. History has no IP data.

## Interpreting registration data

- **Freshness:** a domain registered days before it appears in phishing or C2 is a strong signal. Compare `registered` with first DNS and first crawl dates.
- **Bulk-registration clusters:** the same registrar plus the same nameservers plus registration dates within hours, across lookalike domains, points to one campaign. Fan out with `validin registration - --json` over the candidate list and group by `registrar` and `nameservers`.
- **Redaction:** most gTLD registrant data is redacted. Do not conclude anything from "REDACTED", and don't pivot on it.

## Conventions

Output envelope, exit codes, stdin piping and cost rules are in the `validin-cli` skill. The exact flags are in `validin registration --help`.
