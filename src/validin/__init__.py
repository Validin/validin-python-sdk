"""Minimal Validin SDK surface for DNS history, host responses, and enrichment."""

from .annotation_record import AnnotationRecord
from .certificate_record import CertificateObservation, CertificateRecord
from .client import Client, ValidinClient
from .enriched_indicator import EnrichedIndicator
from .content import Content, ContentIndicator, ContentResource
from .dns_record import DNSRecord
from .errors import ApiError, ValidinError
from .host_response_record import HostResponse, HostResponseRecord
from .indicator import Indicator, IndicatorType
from .lookalike_record import LookalikeRecord
from .registration import Registration
from .registration_record import RegistrationRecord
from .result_set import ResultSet
from .scan import ScanJob
from .scan_record import ScanRecord, ScanResponse
from .yara_match_record import YaraMatchRecord

__all__ = [
    "AnnotationRecord",
    "ApiError",
    "CertificateObservation",
    "CertificateRecord",
    "Client",
    "Content",
    "ContentIndicator",
    "ContentResource",
    "DNSRecord",
    "EnrichedIndicator",
    "HostResponse",
    "HostResponseRecord",
    "Indicator",
    "IndicatorType",
    "LookalikeRecord",
    "Registration",
    "RegistrationRecord",
    "ResultSet",
    "ScanJob",
    "ScanRecord",
    "ScanResponse",
    "ValidinClient",
    "ValidinError",
    "YaraMatchRecord",
]

from ._version import __version__
