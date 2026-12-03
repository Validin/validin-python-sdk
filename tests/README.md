# Tests

The tests are baseline fixtures, in the style of new-data-portal's `regress/`: each fixture
prints what the code did, and `tests/baseline` compares that output with the saved
`<fixture>.baseline`. A fixture passes when its output matches byte for byte and it writes
nothing to stderr. Only Python 3.9+ and the SDK's own dependencies are needed.

```
tests/baseline                         # every fixture
tests/baseline tests/cli               # one group
tests/baseline tests/cli/dns_output.cli
tests/baseline -b tests/cli/dns_output.cli   # create or update a baseline
tests/baseline -f ...                  # full-context diff on failure
```

Before capturing with `-b`, read the output and check that each line is what the code should
produce. A baseline records behaviour; it doesn't judge it.

## Groups

| Directory | Fixture | What it tests |
| --- | --- | --- |
| `unit/` | `name.py`, an executable Python script | Pure functions and things a real process can't reach (TTY detection, interactive prompts). No network. |
| `sdk/` | `name.sdk/` with `test_script` (executable Python) and `responses.json` | The SDK against the fake API |
| `cli/` | `name.cli/` with `test_script` (shell lines, not executable) and `responses.json` | The `validin` command against the fake API |

## The fake API

`sdk/` and `cli/` fixtures run through `harness/api_runner.py`, which starts
`harness/fake_server.py` on a free local port and runs `test_script` with:

- `VALIDIN_BASE_URL` pointing at the fake server and `VALIDIN_API_KEY=test-key-1234`
- a fresh, empty `HOME`, so no real `~/.validin/config.json` is read
- `validin` on the `PATH`, running the CLI from this checkout's `src/`
- `VALIDIN_TEST_FAKE_CLOCK=1`: every wait in the SDK (bulk rate limit, retry backoff, scan
  polling) advances a virtual clock instead of sleeping, so retries and timeouts run with
  their real defaults but finish at once. `validin._clock.monotonic()` reads that clock.

`responses.json` lists what the fake server answers; its format is documented at the top of
`harness/fake_server.py`. For example, a request that fails twice and then succeeds:

```json
[
  {"request": "GET /api/axon/domain/dns/history/flaky.com", "times": 2, "status": 503, "body": {"error": "busy"}},
  {"request": "GET /api/axon/domain/dns/history/flaky.com", "body": {"records": {}}}
]
```

The output records stdout, stderr and the exit status, then every request the server
received (method, path, query, JSON body). In a CLI fixture this appears under each command.
Requests no rule matched and `times` rules that were never used up are flagged.

## Writing a fixture

- Group related cases into one fixture per topic, and say what each block shows: use
  `print("# ...")` in scripts and `#` lines in CLI scripts.
- In Python scripts, `from harness import show, attempt` prints values as key-sorted JSON, and
  `attempt()` shows the exception a call raised.
- Output must be identical on every run. The runner replaces the server address with
  `http://fake-validin` and the temp directory with `<TMPDIR>`. Anything else that varies,
  such as the current date, must be pinned by the fixture.
