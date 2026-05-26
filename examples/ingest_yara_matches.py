"""Fetch all YARA rule matches for a project and print the results.

Auto-paginates through all match pages for a given project and rule,
then prints the aggregated match data as rows.
"""

from validin import Client

client = Client()

project_id = "[PROJECT_ID]"
rule_id = "[RULE_ID]"

results = client.yara_matches(project_id, rule_id)
print(results.aggregate().to_rows())
