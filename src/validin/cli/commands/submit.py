"""`validin submit`: ask Validin to start scanning domains."""

from __future__ import annotations

from validin.indicator import IndicatorType
from validin.cli.runner import Command, Option
from validin.result_set import ResultSet


def _submit(client, ctx):
    domains = list(dict.fromkeys(i.value for i in ctx.indicators))
    if ctx.args.dry_run:
        summary = {"requested": len(domains), "valid": len(domains), "accepted": None, "requests": 0}
    else:
        summary = client.submit_domains(domains)
    row = {"key": "submission", "key_type": None, "type": "SUBMISSION", "first_seen": None, "last_seen": None,
           "requested": summary["requested"], "valid": summary["valid"], "accepted": summary["accepted"],
           "requests": summary["requests"], "dry_run": bool(ctx.args.dry_run), "domains": domains}
    # The CLI has already rejected values that aren't domains (they're in the
    # envelope's errors), so the SDK's own `invalid` list is empty here.
    return ResultSet(records=[row])


SUBMIT = Command(
    name="submit",
    summary="Submit domains for Validin to start scanning (DNS, crawling, certificates). This can't be "
            "undone; --dry-run shows what would be sent. Duplicates are dropped, and the API skips names "
            "it can't scan (ACCEPTED counts what it took). Needs full API access.",
    handler=_submit,
    indicator_types=(IndicatorType.DOMAIN,),
    options=[
        Option(["--dry-run"], "Validate and count the domains without sending them.", {"action": "store_true"}),
    ],
    columns=("requested", "valid", "accepted", "requests", "dry_run"),
    fields=("key", "key_type", "type", "first_seen", "last_seen", "requested", "valid", "accepted",
            "requests", "dry_run", "domains"),
    list_field="domains",
    examples=(
        "validin submit new-phish.example",
        "validin submit - --dry-run < domains.txt",
        "validin lookalikes acme.com -o list | validin submit -",
    ),
)

COMMANDS = [SUBMIT]
