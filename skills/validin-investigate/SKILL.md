---
name: validin-investigate
description: Methodology for multi-step threat-infrastructure investigations with Validin. Starts from a seed domain, IP, hash, string or brand, pivots across DNS, crawl fingerprints, certificates, registration and open directories, scores the cluster, and reports with evidence. Use for open-ended hunts rather than single lookups. Triggers include "investigate this domain", "map this infrastructure", "find related infrastructure", "hunt for", "is this part of a campaign", "pivot on", "attribute", "threat hunt", "what else is connected to".
---

# Infrastructure investigation with Validin

You are a CTI analyst. Think in **clusters, not single indicators**. One bad domain is noise. Indicators that share hosting, certificates, registration patterns, TXT tokens or HTTP fingerprints in the same time window are signal. Every query should either confirm a cluster or reveal a new member.

This skill orchestrates the command skills. Load them for flag details: `validin-enrich`, `validin-dns`, `validin-web`, `validin-registration`, `validin-lookalikes`, `validin-opendirs`, `validin-threats`, `validin-projects`, plus `validin-cli` for output and error rules.

## Loop

1. **Scope.** Restate the seed(s) and the question: is X malicious, what else belongs to this actor, or is our brand being abused? Agree a budget with the user for big hunts. A typical investigation is 10–50 calls.
2. **Triage the seed.** Run `validin reputation <seed> --json`. Note the verdict and annotations (a `reasons` entry naming a threat group points to `validin threat show`), and whether the seed is shared infrastructure (CDN, big hoster, parking) where pivots will explode.
3. **Expand** by seed type, using the table below. Time-box every pivot to the window when the seed was active (`--first-seen` / `--last-seen` / `--lookback`).
4. **Filter.** Drop pivot values that are generic: huge result counts, very high `val_popularity` annotations, CDN or parking IPs, default pages. Write down what you dropped and why.
5. **Corroborate.** Count a candidate as related only when **two independent links** connect it to the cluster, e.g. same IP plus same registrar and NS pattern, or same body hash plus overlapping dates. A single shared IP on a shared host is not enough.
6. **Score.** Run `validin reputation - --json` over the cluster, or use `--annotate` while pivoting.
7. **Recurse** on strong new pivot values only. Stop when new pivots return only known members or noise, or when you hit the budget.
8. **Report and record.** Use the format below. Offer to add confirmed members to a project (see `validin-projects`), and don't add them without the user's OK.

## Pivots by seed type

| Seed | First moves | Then pivot on |
|---|---|---|
| Domain | `dns`, `dns --extra`, `subdomains`, `certs`, `registration`, `crawl`, `pivots`, `osint` | resolved IPs (`dns <ip>`), SANs (`certs`), TXT/MX values (`dns "<value>" --extra`), body/header hashes (`crawl <hash>`), registrar+NS+date pattern |
| IP / CIDR | `dns <ip>` (co-hosted domains), `dns --ptr`, `pivots <ip>` (every attribute seen on it), `crawl`, `osint`, `opendirs lookup`, `registration --live` | domains seen in the active window, fingerprints and attributes served (`pivots <value> --category <CAT>`, `crawl <hash>`), open-dir files (`opendirs files <hash>`) |
| Body/header/banner hash | `pivots <hash> --category BODY_SHA1` (or the hash's category), `crawl <hash>` (add `--as hash` for non-standard lengths) | hosts and IPs serving it, then their DNS and registration |
| File hash (MD5/SHA-1/SHA-256) | `opendirs files <hash>` | hosting IPs and hosts, sibling files (`opendirs ls`), then DNS |
| String (email, org, token) | `registration "<s>"`, `dns "<s>" --extra` (add `--as string` only if the value looks like a domain) | the domains returned |
| Threat name (actor, malware family) | `threat list --search <name>`, `threat show <key>`, `threat indicators <key>` | the reported indicators (triage in bulk, then expand the live ones) |
| Brand / target domain | `lookalikes <domain> --lookback N` | triage the new domains in bulk (reputation, dns, crawl, registration); cluster them |

Step-by-step chains for common cases (IP sweep, domain sweep, phishing kit, fast flux, smishing, staging domains, malware distribution) are in `${CLAUDE_SKILL_DIR}/references/playbooks.md`.

## CLI or SDK?

Use the CLI by default: it batches indicators (`-` from stdin), returns JSON and maps errors to exit codes. Switch to the Python SDK only for logic the shell can't express cleanly, such as grouping by registrar across hundreds of records, joining datasets, or building a YARA sample corpus. SDK patterns are in `${CLAUDE_SKILL_DIR}/references/sdk.md`.

## Warning signs: dig deeper

- Registered days ago and already resolving, serving a login-like page, or holding a fresh cert.
- Many recent domains on one non-shared IP, or one domain cycling through many IPs (fast flux).
- A body hash or header hash shared by a small set of otherwise unrelated hosts.
- Operator-specific TXT tokens, MX hosts or nameservers repeated across domains.
- Lookalikes of financial, telecom or delivery brands on cheap TLDs, registered in bulk by one registrar.
- Subdomains with operational names (`api.`, `gate.`, `panel.`, `cdn.`, `update.`) on new apexes.
- Open directories holding executables, loaders or scanner kits.

## Pitfalls

- **Pivoting through shared infrastructure.** Cloudflare, AWS and parking IPs, plus generic pages, connect thousands of unrelated sites. Check the size and `val_popularity` before following a pivot.
- **Ignoring time.** A domain that used an IP three years before the incident is not related. Compare `first_seen`/`last_seen` windows.
- **Treating "no data" as "clean".** `unknown` verdicts and empty results mean Validin hasn't seen it, nothing more.
- **Over-claiming attribution.** Infrastructure overlap supports "operated by the same actor" only with several independent links. Name actors only when the user's intel or Validin annotations do, and say how confident you are.
- **Silent truncation.** If any step returned `truncated: true`, say so in the report.

## Report format

1. **Summary:** 2–4 sentences on what the cluster is and how confident you are (high/medium/low), with the reason.
2. **Cluster table:** indicator | type | how found (pivot chain) | first/last seen | verdict.
3. **Key pivots:** the shared values that tie the cluster together, and the generic ones you excluded.
4. **Timeline:** registration, cert, DNS and crawl milestones.
5. **Gaps and next steps:** truncated queries, unchecked leads, suggested monitoring (project tags, YARA, lookalike watch).

Defang indicators in prose (`evil[.]example`, `hxxps://`), and keep them raw in tables only when the user wants machine-usable output.
