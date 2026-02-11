# Validin Python SDK

Command line helper commands ship with the SDK so you can interact with the API without writing code.

## Quick Start

1. Install: `pip install .`
2. Configure defaults once:

   ```bash
   validin setup --api-key <YOUR_KEY> [--endpoint https://api.validin.com]
   ```

   This writes `~/.config/validin/config.json`. All other commands refuse to run until setup has completed.

## Commands

- `validin setup update [--endpoint …] [--api-key …] [--time-format iso8601|epoch]` – store credentials and preferences (config lives at `~/.config/validin/config.json` by default).
- `validin setup view` – print the active configuration JSON.
- `validin ping` – verify connectivity.
- `validin profile-usage` – view your Validin usage profile (`-H/--human` shows concise text summary).
- `validin enrich <indicator> [--indicator-type domain|ip]` – call `ValidinClient.get_reputation` (`-H/--human` for color-coded output, including severity cues).
- `validin search dns <indicator> [--enrich] [--limit N] [--indicator-type …] ... [--list]` – fetch DNS history (`--enrich` includes Validin intel annotations, `--list` prints one value per line; human-readable summaries available with `-H`). JSON output respects your configured timestamp style, and keys are colorized when supported.
- `validin search subdomains <domain> [--limit N] [--enrich] [--list]` – enumerate known subdomains (`--list` prints just the subdomain values, `-H` summarises in text).
- `validin lookalikes <indicator/regex> [--limit N] [--lookback N] [--depth …] [--similarity …] [--list]` – retrieve lookalike domains (`--list` prints values, `-H` provides a formatted summary).

All commands share the saved configuration; you no longer need to provide `--api-key` or `--endpoint` each time (flags/env vars can still override if needed).

Run `validin` with no arguments to see this command list in the CLI.

## Live Scan (SDK)

`ValidinClient.start_live_scan(target, overrides=None)` and `ValidinClient.scan(target, overrides=None, ...)` accept:

- `target`: domain, IP, URL, `Indicator`, or full API payload mapping.
- `overrides`: optional object for default scan options.

Expected `overrides` shape:

```python
{
  "countries": ["US", "GB"],   # optional; omitted/empty lets API choose
  "refer": "",                 # optional; defaults to ""
  "user_agent": "Mozilla/5.0 ..."  # optional; maps to API "user-agent"
}
```

Example:

```python
scan = client.start_live_scan("example.com")
scan = client.scan("https://example.com/path", {"countries": ["US"]})
# final status payload
print(scan.raw)
# parsed Crawl objects (default)
print(scan.crawl_results())
# raw crawl payload (for successful scans)
print(scan.crawl_results(as_objects=False))
```
