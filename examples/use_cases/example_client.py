"""Starter client setup for Validin SDK example scripts."""

import re

from validin.indicator import IndicatorType

from validin.client import ValidinClient

VALIDIN_API_ENDPOINT = "https://pilot.validin.com"
VALIDIN_API_KEY = "1648352b38d1209bb4c4a17ba3f398c62f9a560897fd390833060f398640f4ae"

client = ValidinClient(endpoint=VALIDIN_API_ENDPOINT, api_key=VALIDIN_API_KEY)
records = client.get_lookalikes(re.compile(r"/^(t-mobile|att|verizon)\.([a-z]{5,6})\.(icu|cc)$/"), limit=250, lookback=5, depth="fqdns").records

found_domains = []
for r in records:
    found_domains.append(r.key)

project = client.get_project('797e6f7d-53c9-438c-b4b6-f929b515a78c')

indicators = project.indicators().records
known_domains = []

for ind in indicators:
    if ind.key.type == IndicatorType.DOMAIN:
        known_domains.append(ind.key.value)

new_domains = []
for dom in found_domains:
    if dom.value not in known_domains:
        new_domains.append(dom)

confirmed_domains = []
domains_with_registration_records = 0
for dom in new_domains:
    labels = dom.value.split('.')
    parent_dom = '.'.join(labels[-2:])
    response = client.get_registration_history(parent_dom)
    records = response.get("registration") or tuple(response.iter_records())
    if not records:
        continue
    domains_with_registration_records += 1
    registrars = []
    for rec in records:
        registrars.append(getattr(rec.value.registrar, "value", None))

    if 'Gname.com Pte. Ltd.' in registrars:
        confirmed_domains.append(dom)


def _pct(numerator: int, denominator: int) -> str:
    if denominator <= 0:
        return "n/a"
    return f"{(numerator / denominator) * 100:.1f}%"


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
        print(f"- {domain}")
    add_result = project.add_indicators(confirmed_domains)
    print(f"\nAdded {len(confirmed_domains)} confirmed domains to the project.")
    print(f"API result: {add_result}")
else:
    print("\nNo confirmed domains matched the target registrar.")