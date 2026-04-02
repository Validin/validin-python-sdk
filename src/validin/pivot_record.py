from __future__ import annotations

from dataclasses import dataclass

from .dns_record import DNSRecord


@dataclass
class PivotsRecord(DNSRecord):
    """
    Pivot relationship derived from host responses.

    The payload mirrors DNSRecord but is typed separately so callers can
    differentiate pivot data from traditional DNS history.
    """

    pass
