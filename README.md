# Validin CLI & Python SDK

The package includes both:
- A Python SDK (`validin.client.ValidinClient`)
- A CLI (`validin`) for common API workflows

## Requirements

- Python `3.9+`
- A Validin API key
- Validin API endpoint (defaults to `https://app.validin.com`)

## Getting Started

1. Install from this repository:

   ```bash
   pip install .
   ```

2. Configure the CLI once:

   ```bash
   validin setup update --api-key <YOUR_KEY> [--endpoint <YOUR_VALIDIN_ENDPOINT>]
   ```

3. Verify connectivity:

   ```bash
   validin ping
   ```

4. Confirm your config and installed version:

   ```bash
   validin setup view
   validin version
   ```

Notes:
- Default config path is `~/.config/validin/config.json`.
- Override config path with `VALIDIN_CONFIG_FILE`.
- Override credentials/endpoints per command with `--api-key` / `--endpoint` or env vars `VALIDIN_API_KEY` / `VALIDIN_API_ENDPOINT`.

## CLI Command Overview

- `validin setup update [--endpoint ...] [--api-key ...] [--time-format iso8601|epoch]`
- `validin setup view`
- `validin ping`
- `validin profile-usage [-H]`
- `validin enrich <indicator> [--indicator-type domain|ip] [-H]`
- `validin search dns <indicator> [--indicator-type ...] [--limit N] [--lookback N] [--first-seen ...] [--last-seen ...] [--exclude-nx] [--categories ...] [--enrich] [-L|-H]`
- `validin search extra <indicator> [same options as dns]`
- `validin search ptr <indicator>`
- `validin search subdomains <domain> [--limit N] [--enrich] [-L|-H]`
- `validin lookalikes <target> [--limit N] [--lookback N] [--depth labels|subdomains|fqdns] [--similarity 1-4] [-L|-H]`

Run `validin` or `validin <command> --help` for full usage details.

## SDK Quick Start

```python
from validin.client import ValidinClient

client = ValidinClient(
    endpoint="https://app.validin.com",
    api_key="YOUR_API_KEY",
)

print(client.ping())
print(client.get_reputation("example.com"))
dns = client.get_dns_history("example.com", limit=5, enrich=True)
print(dns.to_dict())
```

## Live Scan (SDK)

`ValidinClient.start_live_scan(target, overrides=None)` and `ValidinClient.scan(target, overrides=None, ...)` support:

- `target`: domain, IP, URL, `Indicator`, or full API payload mapping.
- `overrides`: optional mapping for default scan options.

`overrides` shape:

```python
{
  "countries": ["US", "GB"],          # optional; omitted/empty lets API choose
  "refer": "",                        # optional; defaults to ""
  "user_agent": "Mozilla/5.0 ...",    # optional; maps to API field "user-agent"
}
```

```python
scan = client.start_live_scan("example.com")
scan = client.scan("https://example.com/path", {"countries": ["US"]})
print(scan.raw)                          # final status payload
print(scan.crawl_results())              # parsed Crawl objects
print(scan.crawl_results(as_objects=False))  # raw crawl payload
```

## Examples

- `examples/use_cases/sms_phishing.py`
  - Demonstrates a lookalike-domain triage funnel and project indicator import for telecom smishing tracking.
  - Requires `VALIDIN_API_ENDPOINT` and `VALIDIN_API_KEY` (set `PROJECT_ID` directly in the script).
  - Run with: `python examples/use_cases/sms_phishing.py`
- `examples/use_cases/pandas_bulk_enrichment.py`
  - Demonstrates bulk domain enrichment using `ValidinResponse.to_dataframe(schema="dns")` and pandas DataFrame construction.
  - Requires `VALIDIN_API_ENDPOINT` and `VALIDIN_API_KEY`.
  - Run with: `python examples/use_cases/pandas_bulk_enrichment.py`
- `examples/use_cases/project_indicator_pivot_counts.py`
  - Demonstrates project-indicator pivot analysis across DNS/extra/PTR/pivots/certificates/registration using `to_dataframe(...)`.
  - Requires `VALIDIN_API_ENDPOINT` and `VALIDIN_API_KEY` (set `PROJECT_ID` directly in the script).
  - Run with: `python examples/use_cases/project_indicator_pivot_counts.py`
