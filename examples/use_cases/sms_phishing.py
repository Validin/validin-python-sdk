"""A simple script built by the Validin team to automatically triage and track new domains involved in a large scale telecom smishing campaign.

This example performs a triage funnel:
1. Fetch lookalike domains matching a telecom regex.
2. Remove domains already present in the target project.
3. Fetch registration history for each candidate's parent domain.
4. Keep candidates where a target registrar is present.
5. Add confirmed domains to the project.

Required environment variables:
- `VALIDIN_API_ENDPOINT`
- `VALIDIN_API_KEY`
"""

import os
import re

from validin.client import ValidinClient
from validin.indicator import IndicatorType

TARGET_REGISTRAR = "Gname.com Pte. Ltd."
LOOKALIKE_PATTERN = re.compile(r"^(t-mobile|att|verizon)\.([a-z]{5,6})\.(icu|cc)$")
PROJECT_ID = ""


def _required_env(name: str) -> str:
    value = os.environ.get(name, "").strip()
    if value:
        return value
    raise ValueError(f"Missing environment variable '{name}'.")


def _pct(numerator: int, denominator: int) -> str:
    if denominator <= 0:
        return "n/a"
    return f"{(numerator / denominator) * 100:.1f}%"


def main() -> int:
    endpoint = _required_env("VALIDIN_API_ENDPOINT")
    api_key = _required_env("VALIDIN_API_KEY")
    project_id = PROJECT_ID.strip()
    if not project_id:
        raise ValueError("Set PROJECT_ID in this script before running.")
    client = ValidinClient(endpoint=endpoint, api_key=api_key)

    lookalikes = client.get_lookalikes(
        LOOKALIKE_PATTERN,
        limit=250,
        lookback=5,
        depth="fqdns",
    )
    found_domains = [record.key for record in lookalikes.records]

    project = client.get_project(project_id)
    known_domains = []
    for indicator in project.indicators().records:
        if indicator.key.type == IndicatorType.DOMAIN:
            known_domains.append(indicator.key.value)

    new_domains = []
    for domain in found_domains:
        if domain.value not in known_domains:
            new_domains.append(domain)

    confirmed_domains = []
    domains_with_registration_records = 0
    for domain in new_domains:
        labels = domain.value.split(".")
        parent_domain = ".".join(labels[-2:])
        response = client.get_registration_history(parent_domain)
        records = response.get("registration") or tuple(response.iter_records())
        if not records:
            continue

        domains_with_registration_records += 1
        registrars = []
        for record in records:
            registrar = getattr(record.value, "registrar", None)
            registrars.append(getattr(registrar, "value", None))

        if TARGET_REGISTRAR in registrars:
            confirmed_domains.append(domain)

    print("\n" + "=" * 56)
    print("MOBILE PHISHING CONFIRMATION FUNNEL")
    print("=" * 56)
    print(f"{'Lookalike domains found':34} {len(found_domains):>8}")
    print(f"{'Already known in project':34} {len(known_domains):>8}")
    print(
        f"{'New domains to evaluate':34} {len(new_domains):>8} "
        f"({_pct(len(new_domains), len(found_domains))} of found)"
    )
    print(
        f"{'With registration records':34} {domains_with_registration_records:>8} "
        f"({_pct(domains_with_registration_records, len(new_domains))} of new)"
    )
    print(
        f"{'Confirmed registrar matches':34} {len(confirmed_domains):>8} "
        f"({_pct(len(confirmed_domains), len(new_domains))} of new)"
    )
    print("=" * 56)

    if confirmed_domains:
        print("\nConfirmed domains:")
        for domain in confirmed_domains:
            print(f"- {domain.value}")
        add_result = project.add_indicators(confirmed_domains)
        print(f"\nAdded {len(confirmed_domains)} confirmed domains to the project.")
        print(f"API result: {add_result}")
    else:
        print("\nNo confirmed domains matched the target registrar.")

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
