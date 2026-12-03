# Preserving evidence across CLI steps

Use this for investigations, exports and fan-outs where failures or incomplete coverage would change the answer. A one-off lookup can simply inspect its JSON envelope.

## Capture before extracting

Choose a fresh output directory for each run. This Bash example uses a reserved example domain; substitute the user's seed as quoted data, never as shell code.

```bash
run_dir=$(mktemp -d ./validin-evidence.XXXXXX)
date -u +%Y-%m-%dT%H:%M:%SZ > "$run_dir/retrieved-at.txt"
printf '%s\n' 'validin dns example.com --types A,AAAA --lookback 30 --limit 100 --json' > "$run_dir/command.txt"
status=0
validin dns example.com --types A,AAAA --lookback 30 --limit 100 --json \
  > "$run_dir/dns.json" 2> "$run_dir/dns.stderr" || status=$?
printf '%s\n' "$status" > "$run_dir/dns.exit"
if [ "$status" -eq 0 ] || [ "$status" -eq 5 ]; then
  jq '{command, query, count, truncated, errors}' "$run_dir/dns.json"
fi
```

Inspect exit status, errors, truncation and the actual row shapes before extracting candidates. Exit 5 permits using successful rows only if the failures are retained in the assessment. Fatal failures may leave an empty stdout file: do not parse it as an empty result set. Never include API keys in saved commands.

After reviewing the capture, extract the next input from that same file:

```bash
jq -r '.results[] | select(.value_type == "ip") | .value // empty' "$run_dir/dns.json" | sort -u > "$run_dir/candidates.txt"
wc -l < "$run_dir/candidates.txt"
```

Check candidate count against the task budget and do not invoke another lookup on an empty file. Save downstream JSON and status in the same way. Avoid rerunning a query just to get `-o list`: that spends another request and can produce a different snapshot.

Short pipelines elsewhere in the skills illustrate command composition. For an auditable workflow, split them at the API boundaries as above. Bash `set -o pipefail` detects an upstream nonzero exit, but cannot preserve truncation metadata lost by `-o list` or `-o jsonl`. JSONL output is a rendering format; it does not guarantee streaming retrieval or bounded SDK memory use.

## Date filters and overlap

The CLI describes `--first-seen START` as first observed on/after START, and `--last-seen END` as last observed on/before END. Together they can exclude records that span beyond the incident window. They are not a general interval-overlap filter.

To investigate overlap, retrieve sufficiently broad history and compare records locally: `record.first_seen <= incident_end` and `record.last_seen >= incident_start`. Parse timestamps before comparing; retain missing dates as unknown. An overlapping observation envelope does not prove continuous presence between its endpoints. Report limits on what was actually observed.

Use either `--lookback` or explicit bounds. The SDK gives lookback precedence when both are supplied. Date options are command-specific: for example, subdomain enumeration has no date filter and its limited results are alphabetical, not newest-first.

## Limits and provenance

- Most history lookups default to 100 records **per indicator**, not per invocation. Inspect `validin <command> --help` for the specific cap.
- `--limit 0` omits the client limit and uses the portal's behavior. It does not promise exhaustive retrieval or pagination.
- `count` counts returned records, not all matches and not necessarily distinct indicators. Deduplicate locally without discarding the original observations.
- `truncated: false` is not a claim of complete internet coverage. State the source, query scope and retrieval date.
- Keep errors and zero-result queries in the evidence record so “not observed” can be distinguished from “not queried” and “lookup failed.”
