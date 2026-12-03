---
name: validin-threats
description: Look up named actors and malware families in the Validin threat catalogue, retrieve reported indicators, and inspect supporting reports. Use for known-threat intelligence and source attribution; catalogue membership does not establish current activity.
---

# Threat groups

These commands need the bulk or projects role. Distinguish a missing/rejected key (exit 3) from `forbidden` access to this feature. Fix authentication only for the former; report the required role for the latter.

## Find the threat key

```bash
validin threat list --search lazarus -o table          # matches keys and aliases, case-insensitive
validin threat list --category malware -o list         # malicious, malware or suspicious; comma-separated
validin threat list --json | jq -r '.results | sort_by(-.total_indicators)[:20][] | [.key, .total_indicators] | @tsv'
```

`list` downloads the whole catalogue (thousands of entries) in one request, and filters it locally. Rows carry `key` (the threat key), `category`, `aliases`, `indicator_counts` (`dom`, `ip4`, `ip6`, `raw`), `total_indicators`, `references_count` and `last_updated`. Annotation titles in `reputation` / `context` reasons, such as "sdbot (Malware)", usually name a threat key.

## Summary, indicators and reports

```bash
validin threat show sdbot -o table                      # name, aliases, counts, MITRE techniques
validin threat show sdbot --json | jq '.results[0].activity'   # indicators reported per period
validin threat indicators sdbot -o list                 # every reported indicator, one per line
validin threat indicators sdbot --json | jq -r '.results[] | select(.key_type=="domain") | .key'
validin threat reports sdbot -o table                   # source, date and URL of each report
```

- Keys are case-insensitive, and several can be given at once (or `-` for stdin). An unknown key is an error row (`not_found`), and the rest still return (exit 5).
- `indicators` rows have `key` and `key_type` (`domain`, `ip`, or `string` for other values), plus `date_added`. The summary's counts can differ slightly from the indicator list, so report the list's count when you use it.
- `reports` rows have `url`, `date`, `source` and `display_key`. Cite them when you state an attribution.

## Using the indicators

- Reported indicators span years. Check `date_added`, and inspect recent observations with `dns`, `crawl` or `pivots`. Historical results cannot confirm that a service is live now.
- Triage in bulk before expanding: `validin threat indicators <key> -o list | validin context - -o jsonl`, then follow the domains and IPs that still resolve or serve content (see `validin-investigate`).
- An indicator's presence on a list is the reporter's claim, not Validin's verdict. Say who reported it.

## Conventions

Output envelope, exit codes, stdin piping and cost rules are in [CLI conventions](../validin-cli/SKILL.md). The exact flags are in `validin threat --help`.
