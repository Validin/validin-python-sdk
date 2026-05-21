"""Sample HTTPS responses from a set of IPs to inform YARA rule creation.

Fetches host response history for a list of IPs, randomly samples up to 20
HTTPS responses per IP, then downloads and saves the HTML body for each
unique response hash. The downloaded HTML can be analyzed for common patterns
to build YARA rules against.
"""

import os
import random
from validin_sdk import Client

client = Client()
ips = [
    "137.184.54.107",
    "138.197.40.194"
    # More interesting IPs here
]

results = client.host_responses(ips, limit=1000, lookback=100)
sample = []
for res_set in results:
    filtered = [hr for hr in res_set.values if hr.port == 443 and hr.body_hash]
    random.shuffle(filtered)
    sample += [hr.body_hash for hr in filtered[:20]]

sample = list(set(sample))
print(f"{len(sample)} unique hashes sampled")

content = client.fetch_content(sample)
os.makedirs("output", exist_ok=True)
for item in content.records:
    with open(f"output/{item.hash}.html", "w") as f:
        f.write(item.html())

print(f"{len(content.records)} files written to output/")
