"""Command registry. Order here is the order shown in help and `validin commands`."""

from __future__ import annotations


def registry():
    """Top-level entries: Commands and Groups (which hold subcommands)."""
    from validin.cli.commands import (account, bulk, intel, lookups, opendirs, projects, scans, submit,
                                      threats, yara)

    return [*lookups.COMMANDS, *intel.COMMANDS, threats.GROUP, opendirs.GROUP, projects.GROUP, yara.GROUP,
            scans.GROUP, bulk.GROUP, *submit.COMMANDS, *account.COMMANDS]


def all_commands():
    """Every runnable command, with groups flattened ("opendirs lookup", ...)."""
    from validin.cli.runner import Group

    flat = []
    for entry in registry():
        flat.extend(entry.commands if isinstance(entry, Group) else [entry])
    return flat
