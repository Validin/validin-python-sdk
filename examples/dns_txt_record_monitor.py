"""Monitor a DNS TXT record wildcard query and add new matches to a project.

Searches for domains containing a specific TXT record prefix observed in the
last day and imports them into a Validin project.
"""

from validin import Client

client = Client()

project_id = "[PROJECT_ID]"

results = client.extra_history("anthropic-domain-verification*", lookback=1)
client.add_to_project(project_id, results.values)
