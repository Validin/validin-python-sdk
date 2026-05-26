"""Fetch all YARA rule matches for a project and print the results.

Auto-paginates through all match pages for a given project and rule,
then prints the aggregated match data as rows.
"""

from validin_sdk import Client

client = Client()

project_id = "868ad43d-a7ac-4285-9780-7f13d4eb35c0"
rule_id = "0f0826ad-8aaf-4a76-8491-f05666d00cb6"

results = client.yara_matches(project_id, rule_id)
print(results.aggregate().to_rows())
