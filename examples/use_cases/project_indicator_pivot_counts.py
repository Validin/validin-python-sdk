"""Build pivot-frequency DataFrames from project indicators.

This example:
1. Pulls all indicators from a project.
2. Collects DNS/extra/PTR/pivot history, certificates, and registration data.
3. Normalizes responses via ``ValidinResponse.to_dataframe(...)``.
4. Produces aggregated pivot counts for quick triage.

Required environment variables:
- `VALIDIN_API_ENDPOINT`
- `VALIDIN_API_KEY`

Install pandas first if needed:
    pip install ".[dataframe]"
"""

from __future__ import annotations

import os
from typing import Iterable, List

try:
    import pandas as pd
except ImportError:  # pragma: no cover - dependency guidance path
    pd = None  # type: ignore[assignment]

from validin.client import ValidinClient

PROJECT_ID = ""


def _required_env(name: str) -> str:
    value = os.environ.get(name, "").strip()
    if value:
        return value
    raise ValueError(f"Missing environment variable '{name}'.")


def _build_client() -> ValidinClient:
    return ValidinClient(
        endpoint=_required_env("VALIDIN_API_ENDPOINT"),
        api_key=_required_env("VALIDIN_API_KEY"),
    )


def as_frame(response, *, schema: str) -> pd.DataFrame:
    rows = response.to_dataframe(schema=schema)
    if not rows:
        return pd.DataFrame()
    return pd.DataFrame(rows)


def fetch_dns_bundle(client: ValidinClient, indicator: str) -> pd.DataFrame:
    frames: List[pd.DataFrame] = []
    for fetcher, schema in (
        (client.get_dns_history, "dns"),
        (client.get_extra_history, "extra"),
        (client.get_ptr_history, "ptr"),
        (client.get_pivots_history, "pivots"),
    ):
        try:
            resp = fetcher(indicator=indicator, enrich=True)
            frame = as_frame(resp, schema=schema)
            if not frame.empty:
                frame["source_indicator"] = indicator
                frames.append(frame)
        except Exception as exc:  # pragma: no cover - runtime/network behavior
            print(f"[{schema}] {indicator}: {exc}")
    return pd.concat(frames, ignore_index=True) if frames else pd.DataFrame()


def fetch_certificates(client: ValidinClient, indicator: str) -> pd.DataFrame:
    try:
        resp = client.get_certificates(indicator, wildcard=True)
        frame = as_frame(resp, schema="certificate")
        if not frame.empty:
            frame["source_indicator"] = indicator
        return frame
    except Exception as exc:  # pragma: no cover - runtime/network behavior
        print(f"[cert] {indicator}: {exc}")
        return pd.DataFrame()


def fetch_registration(client: ValidinClient, indicator: str) -> pd.DataFrame:
    try:
        resp = client.get_registration_history(indicator=indicator, enrich=True)
        frame = as_frame(resp, schema="registration")
        if not frame.empty:
            frame["source_indicator"] = indicator
        return frame
    except Exception as exc:  # pragma: no cover - runtime/network behavior
        print(f"[reg] {indicator}: {exc}")
        return pd.DataFrame()


def melt_for_counts(
    frame: pd.DataFrame,
    columns: Iterable[str],
    source: str,
    indicator_column: str = "value",
) -> pd.DataFrame:
    working = frame.copy()
    working["dataset_source"] = source
    indicator_col = indicator_column if indicator_column in working.columns else None

    id_vars = ["category", "dataset_source"]
    if indicator_col:
        id_vars.append(indicator_col)

    value_vars = [col for col in columns if col in working.columns]
    if not value_vars:
        return pd.DataFrame()

    melted = working.melt(
        id_vars=id_vars,
        value_vars=value_vars,
        var_name="field",
        value_name="field_value",
    )
    melted = melted.dropna(subset=["field_value"])
    melted["field_value"] = melted["field_value"].astype(str).str.strip()
    melted = melted[melted["field_value"] != ""]

    if indicator_col:
        melted = melted.rename(columns={indicator_col: "indicator_value"})
    else:
        melted["indicator_value"] = None
    return melted


def main() -> int:
    if pd is None:
        raise RuntimeError(
            "This example requires pandas. Install with: uv sync --extra dataframe"
        )

    client = _build_client()
    project_id = PROJECT_ID.strip()
    if not project_id:
        raise ValueError("Set PROJECT_ID in this script before running.")

    target_response = client.get_project_indicators(project_id)
    targets = [
        record.key.value
        for record in target_response.iter_records()
        if getattr(record, "key", None) is not None
    ]

    if not targets:
        raise RuntimeError("Project contains no indicators.")

    dns_frames: List[pd.DataFrame] = []
    cert_frames: List[pd.DataFrame] = []
    reg_frames: List[pd.DataFrame] = []

    for value in targets:
        dns_frame = fetch_dns_bundle(client, value)
        if not dns_frame.empty:
            dns_frames.append(dns_frame)

        cert_frame = fetch_certificates(client, value)
        if not cert_frame.empty:
            cert_frames.append(cert_frame)

        reg_frame = fetch_registration(client, value)
        if not reg_frame.empty:
            reg_frames.append(reg_frame)

    dns_df = pd.concat(dns_frames, ignore_index=True) if dns_frames else pd.DataFrame()
    cert_df = pd.concat(cert_frames, ignore_index=True) if cert_frames else pd.DataFrame()
    reg_df = pd.concat(reg_frames, ignore_index=True) if reg_frames else pd.DataFrame()

    if dns_df.empty and cert_df.empty and reg_df.empty:
        raise RuntimeError("No pivot data gathered; check API responses above.")

    dns_cols = [
        "value",
        "value_e2ld",
        "value_cidr",
        "value_asn_number",
        "value_asn_name",
        "value_asn_owner",
        "value_location_country",
    ]
    cert_cols = [
        "certificate_fingerprint",
        "certificate_fingerprint_sha256",
        "certificate_issuer_org",
        "certificate_issuer_common_name",
        "certificate_domains",
    ]
    reg_cols = [
        "domain",
        "registrar",
        "nameservers",
        "status",
        "source",
    ]

    frames: List[pd.DataFrame] = []
    if not dns_df.empty:
        frames.append(
            melt_for_counts(
                dns_df,
                dns_cols,
                source="dns/pivots",
                indicator_column="value",
            )
        )
    if not cert_df.empty:
        frames.append(
            melt_for_counts(
                cert_df,
                cert_cols,
                source="certificate",
                indicator_column="key_value",
            )
        )
    if not reg_df.empty:
        frames.append(
            melt_for_counts(
                reg_df,
                reg_cols,
                source="registration",
                indicator_column="domain",
            )
        )

    frames = [frame for frame in frames if not frame.empty]
    if not frames:
        raise RuntimeError("No countable fields found in gathered DataFrames.")

    pivot_counts = (
        pd.concat(frames, ignore_index=True)
        .groupby(["category", "field", "field_value"])
        .agg(
            occurrences=("field_value", "count"),
            total_count=("indicator_value", lambda values: values.nunique()),
            sources=("dataset_source", lambda values: sorted(set(values))),
        )
        .sort_values("occurrences", ascending=False)
        .reset_index()
    )

    if not dns_df.empty and {"category", "value", "value_popularity"}.issubset(dns_df.columns):
        pop_lookup = (
            dns_df[["category", "value", "value_popularity"]]
            .dropna(subset=["value"])
            .groupby(["category", "value"])
            .agg(value_popularity=("value_popularity", "max"))
            .reset_index()
        )
        value_rows = pivot_counts["field"] == "value"
        if value_rows.any():
            value_pop = (
                pivot_counts.loc[value_rows, ["category", "field_value"]]
                .merge(
                    pop_lookup,
                    left_on=["category", "field_value"],
                    right_on=["category", "value"],
                    how="left",
                )["value_popularity"]
                .to_numpy()
            )
            pivot_counts.loc[value_rows, "value_popularity"] = value_pop

    if "value_popularity" not in pivot_counts.columns:
        pivot_counts["value_popularity"] = None

    print(
        pivot_counts[
            [
                "category",
                "field",
                "field_value",
                "occurrences",
                "total_count",
                "value_popularity",
            ]
        ].head(20)
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
