"""The clock the SDK waits on: bulk rate limiting, retry backoff and scan polling.

Test-only: with VALIDIN_TEST_FAKE_CLOCK=1 in the environment, sleep() advances a virtual
clock instead of blocking and monotonic() reads that clock (starting at 0). Waits and
timeouts then behave as they do for real, in the same order and with the same lengths,
but finish at once and identically on every run. The baseline test runner sets it; it
is not meant for any other use.
"""

import os
import time

_ENV = "VALIDIN_TEST_FAKE_CLOCK"
_virtual_now = 0.0


def _fake() -> bool:
    return os.environ.get(_ENV) == "1"


def monotonic() -> float:
    return _virtual_now if _fake() else time.monotonic()


def sleep(seconds: float) -> None:
    global _virtual_now
    if _fake():
        _virtual_now += max(seconds, 0.0)
    else:
        time.sleep(seconds)
