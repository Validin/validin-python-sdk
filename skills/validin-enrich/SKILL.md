---
name: validin-enrich
description: Triage domain and IP reputation with Validin verdicts, reasons, OSINT history, and bulk context. Use for IOC enrichment or the sources behind a risk assessment; hash-to-host pivots belong to the web or open-directory skills.
---

# Reputation and enrichment

```bash
validin reputation <domain|ip> [<domain|ip> ...] --json
validin enrich evil.example                     # same command
cat iocs.txt | validin reputation - -o jsonl    # bulk; one result per line
validin lookalikes acme.com -o list | validin reputation - -o table
```

Accepts domains and IPs only. For hashes use `validin crawl <hash>` or `validin opendirs files <hash>`.

## Output fields

- `score` (number) and `verdict` (string). Observed verdicts include `low_risk` and `unknown`. `unknown` (with the default score) means Validin has little on the indicator, which is common for freshly registered domains. It is not a clean bill of health.
- `reasons`: the titles of the evidence behind the verdict (threat-feed, block-list and ad-block-list hits), with popularity ranks and pivot counts left out. Empty when there is no evidence.
- `annotations`: a list of `{category, risk_cat, title, description, value}`. These explain the score. `risk_cat` values include `malicious`, `suspicious`, `popularity` and `val_popularity` (estimated pivot count, i.e. how many things share this value).
- `informational.structure`: `fqdn`, `e2ld` (registered domain), `etld`.

## How to read it

- Report the verdict together with its `reasons`. Don't give a bare number, and don't invent a numeric threshold.
- High `popularity` or `val_popularity` (millions of pivots) marks shared infrastructure: CDNs, big hosters, parking. Do not pivot through those values; they connect unrelated things.
- `unknown` on a domain registered days ago that resembles a brand is a reason to investigate (registration, DNS, crawl), not to dismiss it.
- In pivots, `--annotate` on `dns`, `subdomains`, `crawl`, `registration` and `opendirs` attaches the same intel inline (`key_intel` / `value_intel`). That is cheaper than a separate reputation pass.

## OSINT history: which lists and feeds, and when

```bash
validin osint evil.example --json
validin osint 203.0.113.0/24 --lookback 30 -o jsonl
validin osint evil.example --json | jq -r '.results[] | [.source, (.tags|join(",")), .first_seen, .last_seen] | @tsv'
```

Each row is one list or feed (`source`, `url`) with `tags` such as `category/malicious` or `type/phishing` (also split into `categories` and `types`) and the window it was listed. This answers "when was it first flagged, and by whom", which `reputation` doesn't. Popularity lists (`category/informational`) appear too, and they are context rather than evidence. Public suffixes such as `co.uk` are refused (an error row).

## Bulk context for long lists

```bash
cat iocs.txt | validin context - -o jsonl                  # 1,000 indicators per request
validin context - --json < iocs.txt | jq -r '.results[] | select(.reasons | length > 0) | .key'
```

`context` returns the same `annotations` and `reasons` as `reputation`, in far fewer requests, but no `score` or `verdict` (rows have `type: OSINT_CONTEXT`). Use it to sift hundreds of indicators, then run `reputation` on the ones with reasons. It needs the bulk role; if the key is valid but bulk-role access is denied, use a scoped `reputation` pass only when its higher request cost fits the task. Missing or rejected credentials require fixing authentication, not a fallback loop.

## Conventions

Output envelope, exit codes, stdin piping and cost rules are in [CLI conventions](../validin-cli/SKILL.md). The exact flags are in `validin reputation --help`.
