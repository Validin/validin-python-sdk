# Validin Python SDK

A Python SDK for the Validin API, designed to enable large-scale monitoring and enrichment workflows.

## Requirements

- Python 3.9+
- A Validin API key

## Installation

```bash
pip install validin-sdk
```

```python
from validin import Client
```

## Configuration

Run `validin setup` once to save your API key and endpoint. Python scripts running as the same user can then call `Client()`. For CI or a one-off session, set environment variables:

```bash
export VALIDIN_API_KEY="your-api-key"
```

Enterprise users must also set their endpoint:

```bash
export VALIDIN_BASE_URL="https://your-enterprise-endpoint.example.com"
```

You can also pass these directly to the client:

```python
from validin import Client

client = Client(api_key="your-api-key", base_url="https://your-enterprise-endpoint.example.com")
```

For each setting, the SDK checks constructor arguments, environment variables, then the saved config. The fallback endpoint is `https://app.validin.com`.

## Data and Privacy

The SDK, the `validin` CLI and the agent skills talk to one server: the Validin API at
`https://app.validin.com`, or the endpoint you configure. Requests use
HTTPS. Nothing is sent anywhere else, and there is no telemetry or usage reporting.

**Sent to the Validin API**, only as part of the request you make:

- your API key, in the `Authorization: Bearer` header of every request
- the indicators and search terms you query: domains, IPs, CIDRs, hashes, free-text strings
  and query expressions
- what you submit or change: domains sent for a live scan, project names, notes, tags and
  indicators, and YARA rules
- the client's default `python-requests` User-Agent

A live scan asks Validin to fetch the domains you submit. The fetch comes from Validin's
infrastructure, not your machine. The SDK never contacts the hosts it looks up.

**Stored on your machine:**

- `validin setup` saves your API key, endpoint and default output format to `~/.validin/config.json`. The file is
  readable only by you (mode `0600`) in a directory only you can open (`0700`). Setting
  `VALIDIN_API_KEY` instead keeps the key out of that file.
- Shell completion, if you enable it, writes a completion script and adds one line to your
  shell's rc file.
- `validin opendirs get --save` writes a captured file only where you tell it to. Treat those
  files as potentially malicious.

How Validin handles the data it receives is covered by the Validin terms and privacy policy:
<https://validin.com/terms/>.

## Quick Start

Monitor a DNS TXT record query and add new results to a project:

```python
from validin import Client

client = Client()

results = client.extra_history("anthropic-domain-verification*", lookback=1)
client.add_to_project("YOUR_PROJECT_ID", results.values)
```

For more advanced workflows, see the [`examples/`](examples/) directory.

## Command-Line Tool

Installing the package also installs a `validin` command:

```bash
validin setup                 # save your API key
validin dns example.com
validin lookalikes acme.com -o list | validin reputation
validin pivots example.com    # where a value was seen on other hosts (links, certs, redirects...)
validin threat show sdbot     # named threats, their indicators and reports
validin commands --json       # every command, option and output field
```

Omit the indicators to read them from a pipe or file, as in `validin dns < domains.txt`. When you give indicators as arguments, stdin is not read, so the CLI works inside `while read` loops.

The CLI uses the format you choose in `validin setup` for terminals, pipes and redirected files.
The default is `table`. Use `--json` or `-o FORMAT` to override it for one command.
Scripts that read JSON should request it explicitly, for example `validin dns example.com --json | jq .count`.

### Shell completion

Tab-complete commands, subcommands, options and option values (`--mode`, `--tag`, `-o`, ...)
in bash, zsh and fish. `validin setup` offers to turn it on for the shell in `$SHELL`: it saves the
script (`~/.validin/completion.<shell>`, or fish's completions directory) and adds one `source`
line to `~/.bashrc` / `~/.zshrc`. Rerun `validin setup` to enable it later or refresh it.

Completions are computed by the installed `validin` itself, so they stay current after upgrades.

## AI Agent Skills

[`skills/`](skills/) teaches AI coding agents to hunt with the `validin` CLI. Each skill is a
self-contained `SKILL.md`:

| Skill | Covers |
|---|---|
| `validin-cli` | install, auth, output envelope, exit codes, piping, cost and safety rules |
| `validin-enrich` | reputation, verdicts and annotations (`reputation` / `enrich`), OSINT history and bulk context |
| `validin-dns` | passive DNS, extra records, PTR, TXT-token hunts, subdomains |
| `validin-web` | crawl history, fingerprint pivots (`crawl <hash>`, `pivots`), page content, certificates, live scans |
| `validin-registration` | WHOIS/RDAP history, live lookups, reverse search on registration fields |
| `validin-lookalikes` | typosquat and brand-abuse discovery and triage |
| `validin-opendirs` | open directories, file-hash hosting, safe sample download |
| `validin-projects` | projects, tags, alerts and YARA rules |
| `validin-threats` | named threat actors and malware families, their indicators and reports |
| `validin-investigate` | end-to-end investigation methodology and pivot playbooks |

**Claude Code** (this repo is a plugin marketplace):

```bash
claude plugin marketplace add Validin/validin-python-sdk
claude plugin install validin@validin
```

**Codex CLI** — Validin has not been published to the public OpenAI plugin directory.
To install all ten skills from this checkout, run these commands from the repository root
(tested with Codex CLI 0.173.0).

```bash
codex plugin marketplace add .
codex plugin add validin@validin
```

**Other agents** (Cursor, Windsurf, Cline, ...): the skills are plain Markdown. Point your
agent's rules file or `AGENTS.md` at `skills/<name>/SKILL.md`.

The skills need the CLI installed (`pip install validin-sdk==0.2.0`) and access to a saved API key or `VALIDIN_API_KEY` in the agent's environment.

## Core Concepts

### Indicators

An `Indicator` represents a queryable entity: a domain, IP address, hash, or raw string. The SDK automatically infers the type from a string, so you can pass raw strings directly to any client method:

```python
client.dns_history("example.com")       # inferred as domain
client.dns_history("1.1.1.1")           # inferred as IP
client.extra_history("some-txt-value*") # inferred as string (wildcard)
```

### ResultSet

A `ResultSet` is the container returned by every query method. It provides:

- **Iteration** — loop over individual records (`for record in results`)
- `.keys` — deduplicated list of `Indicator` objects from each record (the domains/IPs represented)
- `.keys_str` — string values of `.keys`
- `.values` — deduplicated list of record values
- `.to_rows()` — convert all records to a list of dictionaries
- `.aggregate()` — flatten nested bulk results into a single deduplicated ResultSet

### Records

Each query method returns a `ResultSet` containing typed record objects. Available record types:

- `DNSRecord`
- `CertificateRecord`
- `HostResponseRecord`
- `ScanRecord`
- `EnrichedIndicator` (from reputation lookups)
- `AnnotationRecord` (nested inside `EnrichedIndicator`)
- `LookalikeRecord`
- `RegistrationRecord`
- `YaraMatchRecord`
- `Content`

### Enriched Indicators

An `EnrichedIndicator` is a subclass of `Indicator` that carries reputation and annotation data directly on the indicator itself. You encounter enriched indicators in two places:

**1. Enrichment lookups** — `client.enrich()` returns a `ResultSet` where each record is an `EnrichedIndicator` with `score`, `verdict`, and `annotations`:

```python
results = client.enrich("example.com")
enriched = results[0]

print(enriched.value)        # "example.com"
print(enriched.score)        # 0
print(enriched.verdict)      # "benign"
print(enriched.annotations)  # tuple of AnnotationRecord objects
print(enriched.to_rows())    # annotations flattened to list of dicts
```

For bulk enrichment, use `.keys` to iterate the `EnrichedIndicator` objects:

```python
results = client.enrich(["example.com", "1.1.1.1", "google.com"])
for enriched in results.keys:
    print(f"{enriched.value}: score={enriched.score}, verdict={enriched.verdict}")
    print(enriched.to_rows())
```

**2. History queries with `annotate=True`** — When you pass `annotate=True` to `dns_history()`, `extra_history()`, `host_responses()`, or `registration_history()`, the `key` and `value` fields on returned records are upgraded from plain `Indicator` to `EnrichedIndicator` when the API provides intel data:

```python
results = client.dns_history("example.com", annotate=True)
for record in results:
    if isinstance(record.value, EnrichedIndicator):
        print(f"{record.value.value} has {len(record.value.annotations)} annotations")
        print(record.value.informational)
```

Since `EnrichedIndicator` is a subclass of `Indicator`, enriched indicators work everywhere a plain indicator does — you can pass them directly to `add_to_project()`, use them as input to other queries, or access `.value` and `.type` as usual.

### Bulk Queries and Aggregation

Any method that supports bulk queries can also accept a list of indicators instead of a single value:

```python
results = client.enrich(["example.com", "1.1.1.1", "google.com"])
```

When you pass a list, the SDK:

- Rate-limits requests to 5 queries/second
- Retries transient failures (408, 429, 500, 502, 503, 504) with exponential backoff
- Keeps going when one indicator fails (not found, rejected, invalid) and records it in
  `results.errors` as `{"indicator", "code", "status", "message"}`
- Stops and raises `ApiError` on 401 (bad key) and on 429 once retries run out, since every
  remaining query would fail the same way

The returned `ResultSet` contains one child `ResultSet` per indicator. To flatten all results into a single deduplicated list, call `.aggregate()`:

```python
results = client.dns_history(["example.com", "google.com", "cloudflare.com"])

# Iterate per-indicator results
for child_result_set in results:
    print(child_result_set.query_key, len(child_result_set))

# Or flatten into one deduplicated set
all_records = results.aggregate()
print(all_records.to_rows())
```

## Available Methods

### `client.dns_history(indicator)`

DNS record history for a domain, IP, or string.


| Indicator Type | API Route                              |
| -------------- | -------------------------------------- |
| Domain         | `/api/axon/domain/dns/history/:domain` |
| IP             | `/api/axon/ip/dns/history/:ip`         |
| String         | `/api/axon/string/dns/history`         |


Supports bulk queries. Options: `limit`, `first_seen`, `last_seen`, `lookback`, `annotate`, `wildcard`, `categories_include`, `exclude_nx`.

---

### `client.extra_history(indicator)`

Extended DNS record history (TXT, SPF, etc.) for a domain, IP, or string.


| Indicator Type | API Route                            |
| -------------- | ------------------------------------ |
| Domain         | `/api/axon/domain/dns/extra/:domain` |
| IP             | `/api/axon/ip/dns/extra/:ip`         |
| String         | `/api/axon/string/dns/extra2`        |


Supports bulk queries. Options: `limit`, `first_seen`, `last_seen`, `lookback`, `annotate`, `wildcard`, `categories_include`, `exclude_nx`.

---

### `client.host_responses(indicator)`

HTTP crawl/response history for a domain, IP, CIDR, or hash. For free-text searches
of titles, banners, or other response fields, use `client.pivots()` instead.


| Indicator Type | API Route                                |
| -------------- | ---------------------------------------- |
| Domain         | `/api/axon/domain/crawl/history/:domain` |
| IP             | `/api/axon/ip/crawl/history/:ip`         |
| Hash           | `/api/axon/hash/crawl/history/:hash`     |
| CIDR           | `/api/axon/ip/crawl/history/:ip/:cidr`    |


Supports bulk queries. Options: `limit`, `lookback`, `annotate`.

---

### `client.enrich(indicator)`

Enrich a domain or IP with reputation score, verdict, and annotations. Returns a `ResultSet` of `EnrichedIndicator` objects (one per queried indicator), each carrying `score`, `verdict`, `annotations`, and `informational` fields.

Also available as `client.reputation()` (alias).


| Indicator Type | API Route                                   |
| -------------- | ------------------------------------------- |
| Domain         | `/api/axon/domain/reputation/quick/:domain` |
| IP             | `/api/axon/ip/reputation/quick/:ip`         |


Supports bulk queries. No additional options.

---

### `client.lookalikes(target)`

Find newly registered lookalike domains matching a domain or regex pattern.


| Target Type | API Route                       |
| ----------- | ------------------------------- |
| Domain      | `/api/lookalike/domain/:domain` |
| Regex       | `/api/lookalike/regex`          |


Does not support bulk queries. Options: `exclude`, `limit` (1–250), `lookback` (1–90 days), `depth` (`labels`, `subdomains`, `fqdns`), `similarity` (0–4, domain targets only).

Regex targets can be passed as a compiled `re.Pattern` or a slash-delimited string:

```python
client.lookalikes("/^(t-mobile|att|verizon)\.([a-z]{5,6})\.(icu|cc)$/")
```

---

### `client.certificates(indicator)`

Historic certificate transparency matches for a domain.


| Indicator Type | API Route                              |
| -------------- | -------------------------------------- |
| Domain         | `/api/axon/domain/certificates/:domain` |


Supports bulk queries. Options: `wildcard`, `limit` (1–20000), `first_seen`, `last_seen`, `lookback`, `time_format` (`unix` or `iso`).

---

### `client.ptr_history(indicator)`

Historic PTR/hostname records for a domain or IP.


| Indicator Type | API Route                              |
| -------------- | -------------------------------------- |
| Domain         | `/api/axon/domain/dns/hostname/:domain` |
| IP             | `/api/axon/ip/dns/hostname/:ip`         |


Supports bulk queries. Options: `limit`, `first_seen`, `last_seen`, `lookback`, `annotate`, `time_format` (`unix` or `iso`), and `wildcard` for domain queries only.

---

### `client.start_scan(find)`

Start an enterprise live HTTP/S scan and return a `ScanJob`.


| API Route                      |
| ----------------------------- |
| `/api/axon/live/scan/start`   |


Does not support bulk queries. Options: `countries`, `refer`, `user_agent`.

---

### `client.get_scan(scan_id)`

Fetch live scan status and return a `ScanJob`.


| API Route                                  |
| ------------------------------------------ |
| `/api/axon/live/scan/results/:scan_id`     |


Does not support bulk queries.

---

### `client.scan(find)`

Convenience wrapper around `start_scan()`. By default it waits for completion and returns a `ResultSet` of `ScanRecord` objects. Pass `wait=False` to get a `ScanJob` immediately.


| API Route                                             |
| ----------------------------------------------------- |
| `/api/axon/live/scan/start` -> poll results -> crawl  |


Options: `countries`, `refer`, `user_agent`, `wait`, `poll_interval`, `timeout`.

---

### `client.registration_history(indicator)`

WHOIS/RDAP registration history for a domain or string.


| Indicator Type | API Route                                       |
| -------------- | ----------------------------------------------- |
| Domain         | `/api/axon/domain/registration/history/:domain` |
| String         | `/api/axon/string/registration/history2`        |


Supports bulk queries. Options: `limit`, `first_seen`, `last_seen`, `lookback`, `annotate`, `wildcard`, `include_fields`.

`field="REGISTRANT_EMAIL"` (or any name in `validin.REGISTRATION_FIELDS`) searches that one field as
text via `/api/axon/string/registration/history2/:FIELD`, and the result keys are the matching domains.
Values are sent as typed, even ones that look like domains. An unknown field name gives a warning
(the API answers it with no records).

---

### `client.yara_matches(project_id, rule_id)`

Fetch YARA rule match results from a project. Auto-paginates all results by default.


| API Route                                              |
| ------------------------------------------------------ |
| `/api/project/:project_id/yara/rules/:rule_id/matches` |


Does not support bulk queries. Options: `page`, `page_size` (provide both for manual pagination), `include_html`, `first_seen`, `last_seen`.

---

### `client.fetch_content(indicator)`

Fetch stored HTML content by body hash.


| API Route                                |
| ---------------------------------------- |
| `/api/axon/hash/content/html/sha1/:hash` |


Supports bulk queries. Accepts a hash string, `Indicator`, or `HostResponse` object with a `body_hash`.

---

### `client.pivots(indicator, category=None)`

Where a value was seen on other hosts: the IPs (`relation="ip"`) and hosts (`relation="host"`) whose
crawled responses contained it, as `PivotRecord` objects. `category` says where it was seen:

- **Domain:** pages linking to it (`ANCHORS_LINKS`, `JS_LINKS`...), certificates naming it (`CERT_DOMAIN`),
  redirects to it (`LOCATION_DOMAIN`).
- **Hash:** hosts that served it (`BODY_SHA1`, `HEADER_HASH`...).
- **String:** hosts whose server banner, title or certificate fields contain it.
- **IP or CIDR:** hosts that redirect to it (`LOCATION_IP4`, from the `Location:` header). IPs also get
  rows for what the IP's own responses contained (`relation="observed_on"`: server banner, title,
  hashes...), which you can pivot on next.

Feed a row's `value` back in to pivot again.


| Indicator Type | API Route                                                           |
| -------------- | ------------------------------------------------------------------- |
| Domain         | `/api/axon/domain/pivots/:domain[/:category]`                       |
| IP             | `/api/axon/ip/pivots/:ip`, or `/api/axon/ip/pivots2/:ip/:category` |
| CIDR           | `/api/axon/ip/pivots/:cidr` (no category)                           |
| Hash           | `/api/axon/hash/pivots/:hash[/:category]`                           |
| String         | `/api/axon/string/pivots2[/:category]`                              |


Supports bulk queries. Options: `category`, `limit`, `first_seen`, `last_seen`, `lookback`, `annotate`,
`wildcard`. Categories are case-insensitive and accept the `HOST-X` / `X-IP` forms. Known names per
type are in `validin.PIVOT_CATEGORIES`. An IP takes only `LOCATION_IP4` (redirects to it). An unknown category returns
no records rather than an error. An even-length string of 18 or more hexadecimal characters is inferred as a hash.

---

### `client.osint_history(indicator)` / `client.osint_context(indicators)`

`osint_history` returns the open-source lists and feeds (block lists, popularity rankings, cloud
ranges...) that included a domain, IP or CIDR, as `OsintRecord` objects with `source`, `url`, `tags`
and first/last seen. Public suffixes such as `co.uk` are refused by the API (`ApiError`, code
`bad_request`). Supports bulk queries. Options: `limit`, `first_seen`, `last_seen`, `lookback`,
`wildcard`.

`osint_context` returns reputation annotations for many domains and IPs in one POST per 1,000, as
`EnrichedIndicator` objects with `annotations` and `reasons`. Unlike `enrich()`, it gives no overall
`score` or `verdict`.


| Method          | API Route                                                            |
| --------------- | -------------------------------------------------------------------- |
| `osint_history` | `/api/axon/domain/osint/history/:domain`, `/api/axon/ip/osint/history/:ip` |
| `osint_context` | `POST /api/axon/bulk/osint/context`                                  |

---

### Threat groups

Named threats (actors, groups and malware families). These need the bulk or projects role.


| Method                               | API Route                                   |
| ------------------------------------ | ------------------------------------------- |
| `threat_names(category=None)`        | `/api/threat/names`                         |
| `threat_group(threat_key)`           | `/api/threat/group/:threat_key/summary`     |
| `threat_group_indicators(threat_key)`| `/api/threat/group/:threat_key/indicators`  |
| `threat_group_reports(threat_key)`   | `/api/threat/group/:threat_key/reports`     |


`threat_names` returns `ThreatGroup` objects (category, aliases, indicator counts). `category` filters
to `malicious`, `malware` or `suspicious`. `threat_group` adds the name, MITRE techniques and
`activity` (indicators reported per period). Indicators are `ThreatIndicator` objects whose `key` is
a typed `Indicator`, and reports are `ThreatReport` objects (`url`, `date`, `source`). The indicator
and report methods take a list of keys for bulk lookups. An unknown key raises `ApiError` with code
`not_found`.

---

### `client.submit_domains(domains)`

Submit domains for Validin to start scanning. This can't be undone. Duplicates are dropped, and values
that aren't domains are returned in `invalid` without being sent. The rest go 10,000 per request.
Returns `{"requested", "valid", "accepted", "requests", "invalid"}`, where `accepted` is what the API
took. Needs full API access.


| API Route                            |
| ------------------------------------ |
| `POST /api/axon/submissions/domains` |

---

### `client.add_to_project(project_id, indicators)`

Add indicators to a Validin project.


| API Route                                 |
| ----------------------------------------- |
| `/api/project/:project_id/indicators/add` |


Accepts a single indicator or a list. Options: `note`, `tags`.

## Examples

Example scripts are in the `examples/` directory:

- `**lookalike_monitor.py**` — Regex lookalike search for telecom smishing domains, filter by registrar, add to project.
- `**dns_txt_record_monitor.py**` — Monitor a DNS TXT record wildcard query and add results to a project.
- `**bulk_indicator_enrichment.py**` — Bulk enrichment lookup across multiple indicators.
- `**ingest_yara_matches.py**` — Fetch all YARA rule matches for a project and print aggregated results.
- `**sample_host_responses.py**` — Bulk host response history with HTML content download.

## Error Handling

The SDK raises `ApiError` for HTTP failures and `ValidinError` as a base exception class:

```python
from validin import Client
from validin_sdk.errors import ApiError, ValidinError

client = Client()

try:
    results = client.dns_history("example.com")
except ApiError as e:
    print(f"HTTP {e.status_code}: {e.message}")
except ValidinError as e:
    print(f"SDK error: {e}")
```

## API Coverage

The SDK currently covers **89 of 100** API endpoints.

| Status | Method | Endpoint | Summary | SDK Method |
|:------:|:------:|----------|---------|------------|
| | | **Bulk** | | |
| ✅ | POST | `/api/axon/bulk/osint/context` | Bulk OSINT Context | `osint_context()` |
| | | **Domain** | | |
| ✅ | GET | `/api/axon/domain/certificates/{domain}` | Domain Certificates | `certificates()` |
| ✅ | GET | `/api/axon/domain/crawl/history/{domain}` | Domain Crawl History | `host_responses()` |
| ✅ | GET | `/api/axon/domain/dns/extra/{domain}` | Domain DNS Extra | `extra_history()` |
| ✅ | GET | `/api/axon/domain/dns/history/{domain}` | Domain DNS History | `dns_history()` |
| ❌ | GET | `/api/axon/domain/dns/history/{domain}/A` | Domain DNS History - A | |
| ❌ | GET | `/api/axon/domain/dns/history/{domain}/AAAA` | Domain DNS History - AAAA | |
| ❌ | GET | `/api/axon/domain/dns/history/{domain}/NS` | Domain DNS History - NS | |
| ❌ | GET | `/api/axon/domain/dns/history/{domain}/NS_FOR` | Domain DNS History - NS_FOR | |
| ✅ | GET | `/api/axon/domain/dns/hostname/{domain}` | Domain DNS Hostname | `ptr_history()` |
| ✅ | GET | `/api/axon/domain/osint/history/{domain}` | Domain OSINT History | `osint_history()` |
| ✅ | GET | `/api/axon/domain/pivots/{domain}` | Domain Pivots | `pivots()` |
| ✅ | GET | `/api/axon/domain/pivots/{domain}/{category}` | Domain Pivots - Category | `pivots(category=...)` |
| ✅ | GET | `/api/axon/domain/registration/history/{domain}` | Domain Registration History | `registration_history()` |
| ✅ | GET | `/api/axon/domain/registration/live/{domain}` | Domain Registration Live | `live_registration()` |
| ✅ | GET | `/api/axon/domain/reputation/quick/{domain}` | Domain Reputation Quick | `enrich()` |
| ✅ | GET | `/api/axon/domain/subdomains/{domain}` | Domain Subdomains | `subdomains()` |
| ✅ | GET | `/api/lookalike/domain/{domain}` | Lookalike Domain | `lookalikes()` |
| ✅ | GET | `/api/lookalike/regex` | Lookalike Regex | `lookalikes()` |
| ❌ | GET | `/api/v2/domain/combined/connections/{domain}` | V2 Domain Combined Connections | |
| | | **Hash** | | |
| ✅ | GET | `/api/axon/hash/content/certificate/sha1/{hash}` | Hash Content Certificate (SHA1) | `fetch_content(kind="cert")` |
| ✅ | GET | `/api/axon/hash/content/favicon/md5/{hash}` | Hash Content Favicon (MD5) | `fetch_content(kind="favicon")` |
| ✅ | GET | `/api/axon/hash/content/html/sha1/{hash}` | Hash Content HTML (SHA1) | `fetch_content()` |
| ✅ | GET | `/api/axon/hash/crawl/history/{hash}` | Hash Crawl History | `host_responses()` |
| ✅ | GET | `/api/axon/hash/pivots/{hash}` | Hash Pivots | `pivots()` |
| ✅ | GET | `/api/axon/hash/pivots/{hash}/{category}` | Hash Pivots - Category | `pivots(category=...)` |
| | | **IP** | | |
| ✅ | GET | `/api/axon/ip/crawl/history/{ip}` | IP Crawl History | `host_responses()` |
| ✅ | GET | `/api/axon/ip/crawl/history/{ip}/{cidr}` | IP Crawl History - (CIDR) | `host_responses()` |
| ✅ | GET | `/api/axon/ip/dns/extra/{ip}` | IP DNS Extra | `extra_history()` |
| ✅ | GET | `/api/axon/ip/dns/extra/{ip}/{cidr}` | IP DNS Extra - (CIDR) | `extra_history()` |
| ✅ | GET | `/api/axon/ip/dns/history/{ip}` | IP DNS History | `dns_history()` |
| ✅ | GET | `/api/axon/ip/dns/history/{ip}/{cidr}` | IP DNS History - (CIDR) | `dns_history()` |
| ✅ | GET | `/api/axon/ip/dns/hostname/{ip}` | IP DNS Hostname | `ptr_history()` |
| ✅ | GET | `/api/axon/ip/dns/hostname/{ip}/{cidr}` | IP DNS Hostname - (CIDR) | `ptr_history()` |
| ✅ | GET | `/api/axon/ip/osint/history/{ip}` | IP OSINT History | `osint_history()` |
| ✅ | GET | `/api/axon/ip/osint/history/{ip}/{cidr}` | IP OSINT History - (CIDR) | `osint_history()` |
| ✅ | GET | `/api/axon/ip/pivots/{ip}` | IP Pivots | `pivots()` |
| ✅ | GET | `/api/axon/ip/pivots/{ip}/{cidr}` | IP Pivots - (CIDR) | `pivots()` |
| ✅ | GET | `/api/axon/ip/pivots2/{ip}/{category}` | IP Pivots - Category | `pivots(category=...)` |
| ✅ | GET | `/api/axon/ip/registration/live/{ip}` | IP Registration Live | `live_registration()` |
| ✅ | GET | `/api/axon/ip/registration/live/{ip}/{cidr}` | CIDR Registration Live | `live_registration()` |
| ✅ | GET | `/api/axon/ip/reputation/quick/{ip}` | IP Reputation Quick | `enrich()` |
| | | **Open Directories** (beta) | | |
| ✅ | GET | `/api/axon/domain/opendirs/{domain}` | Open Directories - Domain | `open_directories()` |
| ✅ | GET | `/api/axon/ip/opendirs/{ip}` | Open Directories - IP | `open_directories()` |
| ✅ | GET | `/api/axon/ip/opendirs/{ip}/{cidr}` | Open Directories - CIDR | `open_directories()` |
| ✅ | GET | `/api/axon/opendirs/url` | Open Directories - URL | `open_directories_by_url()` |
| ✅ | GET | `/api/axon/opendirs/query` | Open Directories - Query | `query_open_directories()` |
| ✅ | GET | `/api/axon/opendirs/file/hash/{hash}` | Open Directories - File Hash | `open_directory_files_by_hash()` |
| ✅ | GET | `/api/axon/opendirs/file/hash/{hash}/content` | Open Directories - File Content by Hash | `open_directory_file_content()` |
| ✅ | GET | `/api/axon/opendirs/file/{id}/content` | Open Directories - File Content | `open_directory_file_content()` |
| ✅ | GET | `/api/axon/opendirs/{id}` | Open Directories - Document | `get_open_directory()` |
| ✅ | GET | `/api/axon/opendirs/{id}/entries` | Open Directories - Entries | `open_directory_entries()` |
| | | **Projects** | | |
| ✅ | GET | `/api/project/list` | Project List | `list_projects()` |
| ✅ | POST | `/api/project/add` | Project - Create Project | `create_project()` |
| ✅ | GET | `/api/project/{project_id}` | Project Details | `get_project()` |
| ✅ | POST | `/api/project/{project_id}/edit` | Project - Edit Project | `edit_project()` |
| ✅ | POST | `/api/project/{project_id}/delete` | Project - Delete Project | `delete_project()` |
| ✅ | GET | `/api/project/{project_id}/alerts/dates` | Project - List Dates that have Alerts | `project_alert_dates()` |
| ✅ | GET | `/api/project/{project_id}/alerts/latest` | Project - Latest Alerts | `latest_project_alerts()` |
| ✅ | GET | `/api/project/{project_id}/alerts/{date}` | Project - Alerts for Date | `project_alerts()` |
| ✅ | GET | `/api/project/{project_id}/indicators` | Project - List Indicators | `project_indicators()` |
| ✅ | POST | `/api/project/{project_id}/indicators/add` | Project - Add Indicators | `add_to_project()`, `add_project_indicators()` |
| ✅ | POST | `/api/project/{project_id}/indicators/add_note` | Project - Add Note to Indicators | `set_indicator_note()` |
| ✅ | POST | `/api/project/{project_id}/indicators/delete` | Project - Delete Indicators | `remove_from_project()` |
| ✅ | POST | `/api/project/{project_id}/indicators/tags/add` | Project - Add Tags to Indicators | `add_indicator_tags()` |
| ✅ | POST | `/api/project/{project_id}/indicators/tags/delete` | Project - Delete Tags from Indicators | `remove_indicator_tags()` |
| ✅ | GET | `/api/project/{project_id}/scans` | Project - List Scans | `project_scans()` |
| ✅ | POST | `/api/project/{project_id}/scans/add` | Project - Add Scan | `add_scan_to_project()` |
| ✅ | POST | `/api/project/{project_id}/scans/delete` | Project - Delete Scan | `remove_scan_from_project()` |
| ✅ | GET | `/api/project/{project_id}/yara/rules` | Project - List Yara Rules | `yara_rules()` |
| ✅ | POST | `/api/project/{project_id}/yara/rules/add` | Project - Add YARA Rule | `add_yara_rule()` |
| ✅ | POST | `/api/project/{project_id}/yara/rules/edit` | Project - Edit YARA Rule | `edit_yara_rule()` |
| ✅ | GET | `/api/project/{project_id}/yara/rules/{rule_id}` | Project - Get YARA Rule | `get_yara_rule()` |
| ✅ | GET | `/api/project/{project_id}/yara/rules/{rule_id}/matches` | Project - List Matches for YARA rule | `yara_matches()` |
| ✅ | POST | `/api/project/{project_id}/yara/rules/{rule_id}/{version}/schedule` | Project - Run Historical YARA Scan | `run_yara_retrohunt()` |
| ✅ | POST | `/api/project/{project_id}/yara/rules/{rule_id}/cancel` | Project - Cancel Historical YARA Scan | `cancel_yara_retrohunt()` |
| ✅ | POST | `/api/project/{project_id}/yara/rules/{rule_id}/{version}/track` | Project - Start Live YARA Tracking | `track_yara_rule()` |
| ✅ | POST | `/api/project/{project_id}/yara/rules/{rule_id}/untrack` | Project - Stop Live YARA Tracking | `untrack_yara_rule()` |
| | | **Scans** | | |
| ✅ | GET | `/api/axon/live/scan/results/{scan_id}` | Live Scan Results | `get_scan()` |
| ✅ | GET | `/api/axon/live/scan/results/{scan_id}/crawl` | Live Scan Results - Crawl | `scan()`, `get_scan_crawl_results()` |
| ✅ | POST | `/api/axon/live/scan/start` | Live Scan Start | `start_scan()`, `scan()` |
| | | **String** | | |
| ✅ | GET | `/api/axon/string/dns/extra2` | String DNS Extra History | `extra_history()` |
| ✅ | GET | `/api/axon/string/dns/history` | String DNS History | `dns_history()` |
| ✅ | GET | `/api/axon/string/pivots2` | String Pivots | `pivots()` |
| ✅ | GET | `/api/axon/string/pivots2/{category}` | String Pivots - Category | `pivots(category=...)` |
| ✅ | GET | `/api/axon/string/registration/history2` | String Registration History | `registration_history()` |
| ✅ | GET | `/api/axon/string/registration/history2/{field}` | String Registration History - Category | `registration_history(field=...)` |
| | | **Threats** | | |
| ✅ | GET | `/api/threat/group/{threat_key}/indicators` | Threat Group - List Indicators | `threat_group_indicators()` |
| ✅ | GET | `/api/threat/group/{threat_key}/reports` | Threat Group - List Reports | `threat_group_reports()` |
| ✅ | GET | `/api/threat/group/{threat_key}/summary` | Threat Group - Summary | `threat_group()` |
| ❌ | GET | `/api/threat/indicators/recent` | Recent Threat Indicators | |
| ✅ | GET | `/api/threat/names` | Threat Names | `threat_names()` |
| ❌ | GET | `/api/threat/reports/recent` | Recent Threat Reports | |
| | | **Utilities** | | |
| ❌ | GET | `/api/axon/advanced/query` | Advanced Query | |
| ✅ | POST | `/api/axon/submissions/domains` | Submissions Domains | `submit_domains()` |
| ❌ | GET | `/api/paths` | Paths | |
| ✅ | GET | `/api/ping` | Ping | `ping()` |
| ❌ | GET | `/api/profile/token` | Profile Token | |
| ✅ | GET | `/api/profile/usage` | Profile Usage | `usage()` |
| ❌ | GET | `/api/profile/usage/daily` | Profile Usage Daily | |

## Migration notes for the CLI and SDK expansion (unreleased)

This update changes several SDK return shapes. Update consumers of `to_dict()`
and saved JSON fixtures before upgrading:

- `YaraMatchRecord.to_dict()` uses lower snake case: for example, `Host` becomes
  `host`, `Bytes Received` becomes `bytes_received`, and `HTML` becomes `html`.
- `Content.to_dict()` returns fields for its content kind: decoded `html` for
  HTML, `pem` and certificate fields for certificates, or `data_b64` for favicons.
  Code needing the original base64 HTML should read `content.result` directly.
- `Registration.found` and its serialized field are removed. Handle lookup
  failures through API errors and inspect the returned records and registration
  fields rather than relying on that flag.
- `ScanRecord.type` is now `SCAN_RESULT`, replacing `scan`.
- `CertificateObservation.to_dict()` omits `type` and `time`; those attributes
  remain accessible on the object. `HostResponse.to_dict()` omits `type`;
  its `time` field remains. Use the enclosing record's type for record dispatch.
- `host_responses()` accepts domains, IPs, CIDRs, and hashes.
  Free-text strings raise `ValueError`. Use `pivots()` for text searches.
- Bulk lookups report per-indicator API failures, including 404s, in
  `ResultSet.errors` instead of silently skipping missing indicators.
  Authentication and rate-limit failures still stop the batch.
- Domain inference now requires a valid multi-label name; single words are
  strings. Internationalized domains normalize to punycode, and network ranges
  use the new `IndicatorType.CIDR` type.

The package version remains `0.1.0` on this development branch; these notes
describe unreleased changes, not a newly published version.

## Development

Install the checkout using a current pip and the build backend declared in
`pyproject.toml` (setuptools 64 or newer):

```bash
python -m pip install --upgrade pip
python -m pip install -e .
```

`pyproject.toml` defines the modern build. `setup.py` and `setup.cfg` retain
editable-install support for older pip/setuptools versions using `setup.py develop`.
Keep the compatibility metadata and dependencies in `setup.cfg` in sync with
`pyproject.toml`; both read the version from `validin.__version__`.

The tests are baseline fixtures that run the SDK and the `validin` command against a local
fake Validin API, then compare their output with saved baselines:

```bash
tests/baseline          # run every fixture
tests/baseline -b PATH  # create or update a fixture's baseline
```

See [tests/README.md](tests/README.md) for how fixtures and the fake API work.

## License

MIT
