"""Bulk reputation enrichment across multiple indicators.

Queries Validin's reputation API for a list of domains and IPs in a single
call, then prints per-indicator enrichment results.
"""

from validin_sdk import Client

client = Client()
indicators = [
    "example.com",
    "1.1.1.1",
    "installcapital.com",
    "google.com"
]

results = client.enrich(indicators)
for enriched in results.keys:
    print(f"{enriched.value}: score={enriched.score}, verdict={enriched.verdict}")
    print(enriched.to_rows())
