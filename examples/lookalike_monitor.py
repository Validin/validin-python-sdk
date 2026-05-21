"""Monitor for telecom smishing lookalike domains using regex matching.

Finds newly registered domains matching telecom brand patterns, checks their
registration history, filters by a known malicious registrar, and adds the
results to a Validin project for tracking.
"""

from validin_sdk import Client

client = Client()

project_id = "797e6f7d-53c9-438c-b4b6-f929b515a78c"

lookalikes_results = client.lookalikes("/^(t-mobile|att|verizon)\.([a-z]{5,6})\.(icu|cc)$/", lookback=15)
registration_results = client.registration_history(lookalikes_results.keys).aggregate()
filtered_results = list(filter(lambda rr: rr.registrar == "Gname.com Pte. Ltd." and rr.domain is not None, registration_results))
client.add_to_project(project_id, [fr.domain for fr in filtered_results])
