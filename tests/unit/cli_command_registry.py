#!/usr/bin/env python3
"""The CLI's command registry and `validin commands --json` (no network).

Every runnable command (groups flattened, e.g. "opendirs lookup") must carry a summary,
examples, table columns and a list field, and `commands --json` must describe them all.
"""

import contextlib
import io
import json

from harness import show
from validin.cli.commands import all_commands
from validin.cli.main import main

print("# every command is documented: summary, examples, columns and list field are all set")
for command in all_commands():
    missing = [attr for attr in ("summary", "examples", "columns", "list_field") if not getattr(command, attr)]
    print(f"{command.full_name:28} list_field={str(command.list_field):40} missing={missing}")

print()
print("# `validin commands --json`")
buf = io.StringIO()
with contextlib.redirect_stdout(buf):
    code = main(["commands", "--json"])
data = json.loads(buf.getvalue())
show("exit", code)
show("envelope keys", sorted(data))
names = [c["name"] for c in data["results"]]
show("names", names)
print("# the registry, in order, then setup last")
show("names == all_commands() + ['setup']", names == [c.full_name for c in all_commands()] + ["setup"])
print("# the dns entry: accepted indicator types, its flags and the field -o list prints")
dns = data["results"][0]
show("dns name", dns["name"])
show("dns indicator types", dns["indicators"]["types"])
show("dns flags", sorted(f for o in dns["options"] for f in o["flags"]))
show("dns list_field", dns["output"]["list_field"])
print("# CLI-wide: documented exit codes and global options")
show("exit_codes", data["cli"]["exit_codes"])
show("global option flags", sorted(f for o in data["cli"]["global_options"] for f in o["flags"]))
