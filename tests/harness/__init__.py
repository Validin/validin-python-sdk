"""Helpers for baseline fixtures: print values in a stable, readable form.

    from harness import show, attempt

    show("count", len(results))            # count: 2
    show("rows", results.to_rows())        # rows: then indented, key-sorted JSON
    attempt("bad cidr", lambda: client.enrich("10.0.0.0/8"))
                                           # bad cidr: raised ValueError: ...

Everything goes to stdout, so it all lands in the baseline.
"""

import json
from datetime import date, datetime
from enum import Enum


def _default(value):
    if isinstance(value, (datetime, date)):
        return value.isoformat()
    if isinstance(value, Enum):
        return value.value
    if isinstance(value, (set, frozenset)):
        return sorted(value, key=str)
    if hasattr(value, "to_dict"):
        return value.to_dict()
    return repr(value)


def dump(value):
    """JSON with sorted keys; anything JSON can't hold is shown through to_dict(), isoformat() or repr()."""
    return json.dumps(value, indent=2, sort_keys=True, default=_default, ensure_ascii=False)


def show(label, value):
    if isinstance(value, (dict, list, tuple)):
        print(f"{label}:")
        for line in dump(value).splitlines():
            print(f"  {line}")
    else:
        text = value if isinstance(value, str) else dump(value)
        print(f"{label}: {text}")


def attempt(label, fn):
    """Call fn and show its result, or the exception it raised (with to_dict() when it has one)."""
    try:
        result = fn()
    except Exception as exc:  # the exception is the thing under test
        detail = exc.to_dict() if hasattr(exc, "to_dict") else str(exc)
        show(f"{label}: raised {type(exc).__name__}", detail)
        return None
    show(label, result)
    return result
