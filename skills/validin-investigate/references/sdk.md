# Validin Python SDK patterns

Use the SDK when an investigation needs logic the shell can't express cleanly. For single lookups and simple fan-outs, the CLI is simpler.

## Client

```python
import os
from validin import Client

client = Client()                     # reads VALIDIN_API_KEY (and VALIDIN_BASE_URL) from the environment
client = Client(api_key=os.environ["VALIDIN_API_KEY"], base_url="https://app.validin.com")
```

`Client()` does **not** read `~/.validin/config.json` (only the CLI does). Set `VALIDIN_API_KEY` for scripts.

## Methods

| Method | CLI equivalent |
|---|---|
| `dns_history(ind, limit=, lookback=, ...)` | `validin dns` |
| `extra_history(ind, ...)` | `validin dns --extra` |
| `ptr_history(ind, ...)` | `validin dns --ptr` |
| `subdomains(domain, limit=)` | `validin subdomains` |
| `enrich(ind)` | `validin reputation` |
| `lookalikes(target, lookback=, depth=, limit=, ...)` | `validin lookalikes` |
| `host_responses(ind, limit=, lookback=)` (domain, IP, CIDR or hash) | `validin crawl` |
| `fetch_content(sha1)` | `validin content` |
| `certificates(domain, wildcard=)` | `validin certs` |
| `registration_history(ind, ...)` | `validin registration` |
| `add_to_project(project_id, indicators, note=, tags=)` | `validin project add` |
| `yara_matches(project_id, rule_id, first_seen=, ...)` | `validin yara matches` |

Indicator lookup methods support lists; project methods and other operations have their own signatures. Bulk lookups are throttled to about 5 requests/s with transient retries. Per-indicator failures are collected in `results.errors`, but authentication and terminal rate-limit failures can abort the batch. Preserve `errors` and `truncated` before analysis.

## ResultSet

```python
rs = client.dns_history("example.com", lookback=90)
for record in rs:                 # typed records: .key, .value, .type, .first_seen, .last_seen
    ...
rs.values                         # values; rs.keys / rs.keys_str for keys
rs.to_rows()                      # list of dicts (JSON-ready)
rs.truncated                      # more data exists
rs.errors                         # per-indicator failures in a bulk call

bulk = client.dns_history(["a.example", "b.example"])   # ResultSet of child ResultSets
flat = bulk.aggregate()                                  # flattened and deduplicated
```

## Example: cluster lookalikes by registration pattern

```python
from collections import defaultdict
from validin import Client

client = Client()
lookalikes = client.lookalikes("acme.com", lookback=7, limit=250)
print("lookalike coverage:", {"truncated": lookalikes.truncated, "errors": lookalikes.errors})
new = lookalikes.keys_str
# FQDN lookalikes can be hostnames under someone else's domain (x.workers.dev); those have
# may lack registration records of their own; retain these failures as coverage gaps.

groups = defaultdict(set)
registrations = client.registration_history(new, limit=1) if new else None
if registrations is not None:
    print("coverage:", {"truncated": registrations.truncated, "errors": registrations.errors})
# limit=1 is a partial snapshot, not necessarily the latest registration.
for rec in registrations.aggregate().to_rows() if registrations is not None else []:
    reg = rec.get("registration") or {}
    registrar = (reg.get("registrar") or {}).get("value")           # fields are {value, type}
    ns = tuple(sorted(n["value"] for n in reg.get("nameservers") or []))
    if registrar or ns:  # missing metadata is not a shared registration pattern
        groups[(registrar, ns)].add(rec["key"])

for (registrar, ns), domains in sorted(groups.items(), key=lambda kv: -len(kv[1])):
    if len(domains) > 1:
        print(len(domains), registrar, ns, sorted(domains)[:5])
```

Print `to_rows()` once to confirm field shapes before relying on them. The CLI's `--json` output shows the same shapes.

## Example: build a YARA sample corpus

```python
import os
from validin import Client

client = Client()
responses = client.host_responses(["203.0.113.10", "203.0.113.11"], lookback=60, limit=500).aggregate()
hashes = sorted({r.value.body_hash for r in responses if getattr(r.value, "body_hash", None)})
# Deterministic sample; record coverage before relying on it.
print("coverage:", {"truncated": responses.truncated, "errors": responses.errors})

os.makedirs("samples", exist_ok=True)
content = client.fetch_content(hashes[:20]) if hashes else None
if content is not None:
    print("content errors:", content.errors)
    for item in content.aggregate():
        html = item.html()
        if html is not None and item.hash in hashes[:20]:
            with open(f"samples/{item.hash}.html", "x", encoding="utf-8") as f:
                f.write(html)
# Treat saved HTML as untrusted sample data; do not render it in a browser.
```

## Errors

```python
from validin.errors import ApiError

try:
    client.dns_history("example.com")
except ApiError as e:
    # e.code: auth_failed, forbidden, not_found, rate_limited, bad_request, server_error, ...
    print(e.code, e.status_code, e.message)
```
