---
name: validin-opendirs
description: Open directories crawled by Validin. Covers finding exposed directory listings on a host, searching crawls by file attributes, finding where a file hash was hosted, browsing a captured directory tree, and safely downloading captured files. Uses `validin opendirs lookup|query|files|url|ls|show|get`. Triggers include "open directory", "exposed files", "directory listing", "where was this hash hosted", "malware staging server", "find servers hosting .exe", "download sample from open dir".
---

# Open directories

## Find open directories

```bash
validin opendirs lookup 203.0.113.7 --json                # crawls on a domain, IP or CIDR, newest first
validin opendirs lookup evil.example --wildcard --lookback 30 --json
validin opendirs query 'open_dir.file.ext = "exe"' --lookback 7 --files --json
validin opendirs files <md5|sha1|sha256> --json           # every place a file was captured
validin opendirs url "http://203.0.113.7:8000/payload.exe" --json   # captures of one exact URL (not fetched)
```

- `opendirs query` takes `open_dir.*` clauses (e.g. `open_dir.file.ext = "exe"`) and can take up to 60s. `--files` includes up to 50 matching files per crawl and needs an `open_dir.file.*` clause. `--field` trims the returned crawl fields.
- Crawl results carry `crawl_id`, `url`, `host`, `ip`, `port`, `server`, `num_dirs`, `num_files` and `total_bytes`.
- `opendirs files` is the hash-to-infrastructure pivot: `host`, `ip`, `port`, `path`, `filename` and all three hashes per capture. `--limit` caps crawls searched, not files returned.

## Browse a capture

```bash
validin opendirs ls <crawl_id> --json                       # starting directory (14-hex crawl id)
validin opendirs ls <dir_id> -R --type file --sort size --order desc --json   # recursive, capped at 10,000
validin opendirs show <id> --json                           # metadata for a crawl, dir or file
```

Look for tool kits (scanners, loaders, RATs), configs with C2 addresses, credential dumps, and scripts that reference other infrastructure.

## Download (handle as live malware)

```bash
validin opendirs get <file_id|hash> -O samples/            # writes samples/<sha256>.bin
validin opendirs get <file_id|hash> -O samples/x.bin --force
```

Rules:
- Only download when the user asked for the sample or analysis needs it. Prefer the hashes and metadata from `ls` / `files` for reporting.
- Never execute, open, import, unzip or `cat` a downloaded file, and never pass it to an interpreter. Hash it or inspect it only with static tools such as `file`, `sha256sum` or `strings | head`, and only if the user wants that.
- Keep samples in a dedicated directory, and tell the user where they are.
- `get` never prints to the terminal, never uses the server-supplied filename, and refuses to overwrite without `--force`. Don't work around those protections.

## Conventions

Output envelope, exit codes, stdin piping and cost rules are in the `validin-cli` skill. The exact flags are in `validin opendirs <subcommand> --help`.
