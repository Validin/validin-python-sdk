"""Bulk-enrich domains and build a pandas DataFrame.

Required environment variables:
- `VALIDIN_API_ENDPOINT`
- `VALIDIN_API_KEY`

Install pandas first if needed:
    pip install ".[dataframe]"
"""

from __future__ import annotations

import os

from validin.client import ValidinClient


DOMAINS = [
    "validin.com",
    "openai.com",
    "example.com",
]


def _required_env(name: str) -> str:
    value = os.environ.get(name, "").strip()
    if value:
        return value
    raise ValueError(f"Missing environment variable '{name}'.")


def main() -> int:
    try:
        import pandas as pd
    except ImportError as exc:  # pragma: no cover - dependency guidance path
        raise RuntimeError(
            "This example requires pandas. Install with: uv sync --extra dataframe"
        ) from exc

    endpoint = _required_env("VALIDIN_API_ENDPOINT")
    api_key = _required_env("VALIDIN_API_KEY")
    client = ValidinClient(endpoint=endpoint, api_key=api_key)
    all_rows = []
    headers = None
    failures = []

    for domain_value in DOMAINS:
        try:
            # Request intel enrichment so to_dataframe rows include enriched metadata.
            response = client.get_dns_history(
                indicator=domain_value,
                indicator_type="domain",
                enrich=True,
                limit=200,
            )
            row_headers, rows = response.to_dataframe(include_headers=True, schema="dns")
            headers = headers or row_headers
            all_rows.extend(rows)
        except Exception as exc:  # pragma: no cover - runtime/network behavior
            failures.append(
                {
                    "domain": domain_value,
                    "status": "error",
                    "reason": str(exc),
                }
            )

    df = pd.DataFrame(all_rows, columns=headers or [])

    print("\nBulk enrichment results")
    print("=" * 40)
    print(df.to_string(index=False))

    if failures:
        print("\nSkipped/Error indicators")
        print("=" * 40)
        print(pd.DataFrame(failures).to_string(index=False))

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
