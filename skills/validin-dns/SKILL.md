---
name: validin-dns
description: Query Validin passive DNS, reverse PTR, extra records such as TXT and MX, and known subdomains. Use for historical resolutions, co-hosting, DNS-token pivots, or subdomain enumeration; results are historical observations, not live DNS checks.
---

# Passive DNS

## Resolution history

```bash
validin dns example.com --json                       # A/AAAA/NS/CNAME... over time
validin dns 203.0.113.7 --json                       # every domain that pointed at this IP
validin dns 203.0.113.0/24 --types A --lookback 30 -o jsonl
validin dns example.com --types A,AAAA -o list       # just the resolved values
validin dns example.com --wildcard --limit 500       # include subdomains
validin dns example.com --exclude-nx                 # drop NXDOMAIN observations
validin dns example.com --first-seen 2025-01-01 --last-seen 2025-06-30
```

Each result is `key` → `value` with `type` (record type), `first_seen` and `last_seen`. For an IP query, `value` holds the domains. `-o list` prints the unique `value`s.

## Extra records: TXT, MX, SOA, SRV, HTTPS…

```bash
validin dns example.com --extra --json
validin dns example.com --extra --types TXT,MX
validin dns "google-site-verification=abc" --extra --json   # which domains carried this TXT value
```

A string indicator with `--extra` searches record values by prefix. Results have `type` such as `TXT_FOR`, and `value` is the domain that published it. Operator-controlled values make strong pivots: verification tokens, SPF includes, DKIM selectors and unusual MX hosts. Common provider strings do not.

## Reverse DNS (PTR)

```bash
validin dns 203.0.113.7 --ptr --json
validin dns 203.0.113.0/24 --ptr --lookback 30 -o list
```

PTR history can reveal an operator's naming scheme or hosting provider for a C2 IP.

## Subdomains

```bash
validin subdomains example.com -o list
validin subdomains example.com --limit 1000 --annotate --json
validin subdomains example.com -o list | validin dns - --json   # resolve them all
```

Takes a registered domain. Results are alphabetical: a limited response is not the newest set. Look for operational naming such as `api.`, `panel.`, `gate.`, `cdn.` and `update.`, and for subdomains that resolve to different infrastructure than the apex.

## Interpreting DNS history

- **Co-hosting:** many domains on one IP is a signal only if the IP is not a CDN, shared hosting or parking address. Check the IP with `validin reputation` first. Annotations with huge `val_popularity` mean "shared; don't pivot".
- **Time matters:** overlap with the incident window is necessary context, not proof of a relationship. Explicit first/last-seen filters can exclude records spanning that window; retrieve broad enough history and compare observation bounds locally (see [date semantics](../validin-cli/references/evidence.md)). History does not prove current resolution.
- **Fast flux:** many distinct A values for one domain over a short window, often with short-lived observations: `validin dns <domain> --types A --lookback 30 --json | jq '[.results[].value] | unique | length'`.
- `truncated: true` is common on popular IPs. Narrow by date before raising `--limit`.

## Conventions

Output envelope, exit codes, stdin piping and cost rules are in [CLI conventions](../validin-cli/SKILL.md). The exact flags are in `validin dns --help` and `validin subdomains --help`.
