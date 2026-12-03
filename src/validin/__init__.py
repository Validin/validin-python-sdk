"""Validin SDK: DNS history, host responses, enrichment, and project management.

Exports load on first use (PEP 562), so ``import validin`` and the CLI's
shell completion don't pay for ``requests`` until a client is needed.
``from validin import Client`` works exactly as before.
"""

from __future__ import annotations

from importlib import import_module
from typing import TYPE_CHECKING, Any

__version__ = "0.2.0"

# public name -> submodule that defines it
_EXPORTS = {
    "AnnotationRecord": "annotation_record",
    "CertificateObservation": "certificate_record",
    "CertificateRecord": "certificate_record",
    "Client": "client",
    "ValidinClient": "client",
    "EnrichedIndicator": "enriched_indicator",
    "Content": "content",
    "ContentIndicator": "content",
    "ContentResource": "content",
    "DNSRecord": "dns_record",
    "ApiError": "errors",
    "AuthError": "errors",
    "UnsupportedIndicatorError": "errors",
    "ValidinError": "errors",
    "HostResponse": "host_response_record",
    "HostResponseRecord": "host_response_record",
    "Indicator": "indicator",
    "IndicatorType": "indicator",
    "LookalikeRecord": "lookalike_record",
    "OpenDirCapture": "open_directory",
    "OpenDirCrawl": "open_directory",
    "OpenDirDirectory": "open_directory",
    "OpenDirEntry": "open_directory",
    "OpenDirFile": "open_directory",
    "OpenDirFileContent": "open_directory",
    "OsintRecord": "osint_record",
    "PIVOT_CATEGORIES": "pivots_api",
    "PivotRecord": "pivot_record",
    "ALERT_PREFERENCE_TYPES": "projects_api",
    "SHARE_PERMISSIONS": "projects_api",
    "PROJECT_TAGS": "project",
    "TLP_LEVELS": "project",
    "Project": "project",
    "ProjectIndicator": "project",
    "YaraRule": "project",
    "REGISTRATION_FIELDS": "registration",
    "Registration": "registration",
    "RegistrationRecord": "registration_record",
    "ResultSet": "result_set",
    "ScanJob": "scan",
    "ScanRecord": "scan_record",
    "ScanResponse": "scan_record",
    "SubdomainRecord": "subdomain_record",
    "THREAT_CATEGORIES": "threats_api",
    "ThreatGroup": "threat_record",
    "ThreatIndicator": "threat_record",
    "ThreatReport": "threat_record",
    "YaraMatchRecord": "yara_match_record",
}

__all__ = sorted(_EXPORTS)


def __getattr__(name: str) -> Any:
    module = _EXPORTS.get(name)
    if module is None:
        raise AttributeError(f"module {__name__!r} has no attribute {name!r}")
    value = getattr(import_module(f".{module}", __name__), name)
    globals()[name] = value  # cache: later lookups skip __getattr__
    return value


def __dir__() -> list:
    return sorted(set(globals()) | set(__all__))


if TYPE_CHECKING:  # static analysers and IDEs see the real names
    from .annotation_record import AnnotationRecord
    from .certificate_record import CertificateObservation, CertificateRecord
    from .client import Client, ValidinClient
    from .content import Content, ContentIndicator, ContentResource
    from .dns_record import DNSRecord
    from .enriched_indicator import EnrichedIndicator
    from .errors import ApiError, ValidinError
    from .host_response_record import HostResponse, HostResponseRecord
    from .indicator import Indicator, IndicatorType
    from .lookalike_record import LookalikeRecord
    from .open_directory import (
        OpenDirCapture,
        OpenDirCrawl,
        OpenDirDirectory,
        OpenDirEntry,
        OpenDirFile,
        OpenDirFileContent,
    )
    from .osint_record import OsintRecord
    from .pivot_record import PivotRecord
    from .pivots_api import PIVOT_CATEGORIES
    from .project import PROJECT_TAGS, TLP_LEVELS, Project, ProjectIndicator, YaraRule
    from .registration import REGISTRATION_FIELDS, Registration
    from .registration_record import RegistrationRecord
    from .result_set import ResultSet
    from .scan import ScanJob
    from .scan_record import ScanRecord, ScanResponse
    from .subdomain_record import SubdomainRecord
    from .threat_record import ThreatGroup, ThreatIndicator, ThreatReport
    from .threats_api import THREAT_CATEGORIES
    from .yara_match_record import YaraMatchRecord
