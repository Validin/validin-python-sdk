from __future__ import annotations

import json
from dataclasses import dataclass, field
from datetime import datetime
from ipaddress import ip_address, IPv4Address, IPv6Address
from typing import Any, ClassVar, Iterable, Mapping, Optional, Sequence, Tuple, TYPE_CHECKING

from .annotation import Annotation
from .certificate import Certificate
from .certificate_record import CertificateRecord
from .crawl import Crawl
from .crawl_record import CrawlRecord
from .dns_record import DNSRecord
from .domain import Domain
from .indicator import Indicator, IndicatorType
from .ip import ASN, IP, IPv4, IPv6, Location
from .registration import Registration
from .registration_record import RegistrationRecord

if TYPE_CHECKING:
    from .client import ValidinClient


@dataclass
class ValidinResponse:
    """
    Generic response container that preserves metadata and DNS records.
    """

    query_key: str
    query_opts: Mapping[str, Any]
    status: str
    records: Mapping[str, Tuple[Any, ...]] = field(default_factory=dict)
    records_returned: int = 0
    limited: bool = False
    raw: Mapping[str, Any] | None = None
    _DNS_LOCATION_FIELDS: ClassVar[Tuple[str, ...]] = (
        "country",
        "latitude",
        "longitude",
        "postcode",
        "city",
        "state",
        "cidr",
    )
    _DNS_ASN_FIELDS: ClassVar[Tuple[str, ...]] = (
        "number",
        "name",
        "owner",
        "country",
        "cidrs",
    )
    _SCHEMA_DNS: ClassVar[Tuple[str, ...]] = ("dns", "extra", "ptr", "pivots")
    _SCHEMA_CERTIFICATE: ClassVar[Tuple[str, ...]] = ("cert", "certificate", "certificates")
    _SCHEMA_REGISTRATION: ClassVar[Tuple[str, ...]] = ("registration", "registrations")

    @classmethod
    def from_payload(
        cls,
        payload: Mapping[str, Any],
        record_class=DNSRecord,
        client: Optional["ValidinClient"] = None,
    ) -> "ValidinResponse":
        """
        Build a ValidinResponse from a raw payload, coercing record entries.
        """

        query_key = str(payload.get("query_key", ""))
        query_opts = payload.get("query_opts", {})
        status = payload.get("status", "unknown")
        records_data = payload.get("records", {}) or {}

        records = {}
        key_type_override = cls._normalize_indicator_type(query_opts.get("type"))

        for record_type, items in records_data.items():
            record_list = []
            for item in items or []:
                record_list.append(
                    cls._build_record(
                        record_type,
                        item,
                        key_type_override=key_type_override,
                        record_class=record_class,
                        client=client,
                    )
                )
            records[record_type] = tuple(record_list)

        return cls(
            query_key=query_key,
            query_opts=query_opts,
            status=status,
            records=records,
            records_returned=int(
                payload.get(
                    "records_returned",
                    sum(len(items or []) for items in records_data.values()),
                )
            ),
            limited=bool(payload.get("limited", False)),
            raw=payload,
        )

    def record_types(self) -> Tuple[str, ...]:
        return tuple(self.records.keys())

    def iter_records(self, *record_types: str):
        if (isinstance(self.records, Mapping)):
          if record_types:
              for record_type in record_types:
                  yield from self.records.get(record_type, ())
          else:
              for entries in self.records.values():
                  yield from entries
        else:
          yield from self.records or []

    def get(self, record_type: str) -> Tuple[Any, ...]:
        return self.records.get(record_type, ())

    def to_dataframe(
        self,
        include_headers: bool = False,
        schema: Optional[str] = None,
    ):
        """
        Flatten the response records into a table-like structure that can be
        directly passed to pandas.DataFrame or csv writers.

        Args:
            include_headers: When True, return a tuple of (headers, rows).
            schema: Optional schema selector. Use "dns"/"extra"/"ptr"/"pivots"
                for the expanded DNS schema (key/value metadata), "certificate"
                for certificate observations, or "registration" for WHOIS-style
                registration records. Anything else falls back to the legacy
                compact schema.
        """

        schema_key = (schema or "default").lower()
        if schema_key in self._SCHEMA_DNS:
            headers: Sequence[str] = self._dns_headers()
            row_builder = self._record_to_dns_row
        elif schema_key in self._SCHEMA_CERTIFICATE:
            headers = self._certificate_headers()
            row_builder = self._record_to_certificate_row
        elif schema_key in self._SCHEMA_REGISTRATION:
            headers = self._registration_headers()
            row_builder = self._record_to_registration_row
        else:
            headers = (
                "query_key",
                "query_type",
                "record_type",
                "category",
                "key_value",
                "key_type",
                "key_popularity",
                "value",
                "value_type",
                "value_popularity",
                "value_details",
                "first_seen",
                "last_seen",
            )
            row_builder = self._record_to_row

        query_type = self.query_opts.get("type")
        if isinstance(query_type, IndicatorType):
            query_type = query_type.value

        rows = []
        for record_type, entries in self.records.items():
            for record in entries:
                rows.append(
                    row_builder(
                        record_type=record_type,
                        record=record,
                        query_type=query_type,
                    )
                )

        if include_headers:
            return list(headers), rows
        return rows

    def to_dict(self) -> Mapping[str, Any]:
        return {
            "query_key": self.query_key,
            "query_opts": self.query_opts,
            "status": self.status,
            "records": {
                record_type: [record.to_dict() for record in records]
                for record_type, records in self.records.items()
            },
            "records_returned": self.records_returned,
            "limited": self.limited,
        }

    def __str__(self) -> str:
        return str(self.raw or self.to_dict())

    __repr__ = __str__

    @staticmethod
    def _build_record(
        record_type: str,
        item: Mapping[str, Any],
        key_type_override: Optional[IndicatorType],
        record_class=DNSRecord,
        client: Optional["ValidinClient"] = None,
    ):
        if isinstance(item, record_class):
            if isinstance(item, Indicator) and item.client is None:
                item.client = client
            return item

        if not isinstance(item, Mapping):
            raise TypeError("Record payload must be a mapping")

        category = item.get("category") or record_type

        key_value = item.get("key")
        value_value = item.get("value")

        key_intel = item.get("key_intel")
        value_intel = item.get("value_intel")

        if isinstance(record_class, type) and issubclass(record_class, Indicator):
            return ValidinResponse._build_indicator(
                value=value_value,
                type_hint=key_type_override,
                intel=value_intel,
                client=client,
            )

        key = ValidinResponse._build_indicator(
            value=key_value,
            type_hint=key_type_override
            if key_type_override
            else ValidinResponse._normalize_indicator_type(item.get("key_type")),
            intel=key_intel,
            client=client,
        )

        if isinstance(record_class, type):
            if issubclass(record_class, CertificateRecord):
                certificate_value = None
                if isinstance(value_value, Mapping):
                    certificate_value = Certificate.from_payload(
                        value_value,
                        client=client,
                    )
                first_seen = ValidinResponse._parse_timestamp(item.get("first_seen"))
                last_seen = ValidinResponse._parse_timestamp(item.get("last_seen"))
                category = item.get("category") or record_type
                return record_class(
                    category=category,
                    key=key,
                    value=certificate_value,
                    first_seen=first_seen,
                    last_seen=last_seen,
                )
            if issubclass(record_class, CrawlRecord):
                crawl_value = None
                if isinstance(value_value, Mapping):
                    crawl_value = Crawl.from_payload(value_value, client=client)
                first_seen = ValidinResponse._parse_timestamp(item.get("first_seen"))
                last_seen = ValidinResponse._parse_timestamp(item.get("last_seen"))
                category = item.get("category") or record_type
                return record_class(
                    category=category,
                    key=key,
                    value=crawl_value,
                    first_seen=first_seen,
                    last_seen=last_seen,
                )
            if issubclass(record_class, RegistrationRecord):
                registration_payload = value_value if isinstance(value_value, Mapping) else item
                registration_value = None
                if isinstance(registration_payload, Mapping):
                    registration_value = Registration.from_payload(
                        registration_payload,
                        client=client,
                    )
                first_seen = ValidinResponse._parse_timestamp(item.get("first_seen"))
                last_seen = ValidinResponse._parse_timestamp(item.get("last_seen"))
                category = item.get("category") or record_type
                return record_class(
                    category=category,
                    key=key,
                    value=registration_value,
                    first_seen=first_seen,
                    last_seen=last_seen,
                )

        value = ValidinResponse._build_indicator(
            value=value_value,
            type_hint=ValidinResponse._normalize_indicator_type(item.get("value_type")),
            intel=value_intel,
            client=client,
        )

        first_seen = ValidinResponse._parse_timestamp(item.get("first_seen"))
        last_seen = ValidinResponse._parse_timestamp(item.get("last_seen"))

        return record_class(
            category=category,
            key=key,
            value=value,
            first_seen=first_seen,
            last_seen=last_seen,
        )

    def _record_to_row(
        self,
        *,
        record_type: str,
        record: Any,
        query_type: Optional[str],
    ) -> Mapping[str, Any]:
        category = getattr(record, "category", record_type)
        key_indicator = getattr(record, "key", None)
        key_value, key_type = self._flatten_indicator(key_indicator)
        key_popularity = self._indicator_popularity(key_indicator, category=category)
        (
            value_value,
            value_type,
            value_details,
        ) = self._flatten_value(getattr(record, "value", None))
        value_popularity = self._indicator_popularity(
            getattr(record, "value", None),
            category=category,
        )

        def _dt(value: Optional[datetime]) -> Optional[str]:
            return value.isoformat() if isinstance(value, datetime) else None

        return {
            "query_key": self.query_key,
            "query_type": query_type,
            "record_type": record_type,
            "category": category,
            "key_value": key_value,
            "key_type": key_type,
            "key_popularity": key_popularity,
            "value": value_value,
            "value_type": value_type,
            "value_popularity": value_popularity,
            "value_details": value_details,
            "first_seen": _dt(getattr(record, "first_seen", None)),
            "last_seen": _dt(getattr(record, "last_seen", None)),
        }

    def _record_to_dns_row(
        self,
        *,
        record_type: str,
        record: Any,
        query_type: Optional[str],
    ) -> Mapping[str, Any]:
        row = {
            "query_key": self.query_key,
            "query_type": query_type,
            "record_type": record_type,
            "category": getattr(record, "category", record_type),
            "first_seen": self._format_dt(getattr(record, "first_seen", None)),
            "last_seen": self._format_dt(getattr(record, "last_seen", None)),
        }
        category = row["category"] or ""
        row.update(
            self._flatten_dns_indicator(
                "key",
                getattr(record, "key", None),
                category=category,
            )
        )
        row.update(
            self._flatten_dns_indicator(
                "value",
                getattr(record, "value", None),
                category=category,
            )
        )
        return row

    def _record_to_certificate_row(
        self,
        *,
        record_type: str,
        record: Any,
        query_type: Optional[str],
    ) -> Mapping[str, Any]:
        key_value, key_type = self._flatten_indicator(getattr(record, "key", None))
        cert: Optional[Certificate] = getattr(record, "value", None)
        row = {
            "query_key": self.query_key,
            "query_type": query_type,
            "record_type": record_type,
            "category": getattr(record, "category", record_type),
            "key_value": key_value,
            "key_type": key_type,
            "certificate_fingerprint": self._coerce_indicator_value(
                getattr(cert, "fingerprint", None)
            ),
            "certificate_fingerprint_sha256": self._coerce_indicator_value(
                getattr(cert, "fingerprint_sha256", None)
            ),
            "certificate_domains": self._serialize_indicator_collection(
                getattr(cert, "domains", None)
            ),
            "certificate_issuer": str(getattr(cert, "issuer", None))
            if getattr(cert, "issuer", None)
            else None,
            "certificate_issuer_country": getattr(cert, "issuer_country", None),
            "certificate_issuer_org": getattr(cert, "issuer_org", None),
            "certificate_issuer_org_unit": getattr(cert, "issuer_org_unit", None),
            "certificate_issuer_common_name": getattr(cert, "issuer_common_name", None),
            "certificate_not_before": self._format_dt(getattr(cert, "not_before", None)),
            "certificate_not_after": self._format_dt(getattr(cert, "not_after", None)),
            "certificate_verification_status": getattr(cert, "verification_status", None),
            "certificate_verification_reason": getattr(cert, "verification_reason", None),
            "certificate_chain_fingerprints": self._serialize_indicator_collection(
                getattr(cert, "chain_fingerprints", None)
            ),
            "first_seen": self._format_dt(getattr(record, "first_seen", None)),
            "last_seen": self._format_dt(getattr(record, "last_seen", None)),
        }
        return row

    def _record_to_registration_row(
        self,
        *,
        record_type: str,
        record: Any,
        query_type: Optional[str],
    ) -> Mapping[str, Any]:
        registration: Optional[Registration] = getattr(record, "value", None)
        row = {
            "query_key": self.query_key,
            "query_type": query_type,
            "record_type": record_type,
            "category": getattr(record, "category", record_type),
            "domain": self._coerce_indicator_value(
                getattr(registration, "domain", None)
            )
            or self._coerce_indicator_value(getattr(record, "key", None)),
            "protocol": getattr(registration, "protocol", None),
            "snapshot_date": self._format_dt(getattr(registration, "snapshot_date", None)),
            "found": getattr(registration, "found", None),
            "status": self._serialize_strings(getattr(registration, "status", None)),
            "nameservers": self._serialize_indicator_collection(
                getattr(registration, "nameservers", None)
            ),
            "registrar": self._coerce_indicator_value(getattr(registration, "registrar", None)),
            "related": self._serialize_strings(getattr(registration, "related", None)),
            "sdns": self._serialize_strings(getattr(registration, "sdns", None)),
            "changed": self._serialize_datetimes(getattr(registration, "changed", None)),
            "registered": self._serialize_datetimes(getattr(registration, "registered", None)),
            "expires": self._serialize_datetimes(getattr(registration, "expires", None)),
            "updated": self._serialize_datetimes(getattr(registration, "updated", None)),
            "deleted": self._serialize_datetimes(getattr(registration, "deleted", None)),
            "transfer": self._serialize_datetimes(getattr(registration, "transfer", None)),
            "indicators": self._serialize_indicator_mapping(
                getattr(registration, "indicators", None)
            ),
            "source": getattr(registration, "source", None),
            "first_seen": self._format_dt(getattr(record, "first_seen", None)),
            "last_seen": self._format_dt(getattr(record, "last_seen", None)),
        }
        return row

    @staticmethod
    def _format_dt(value: Optional[datetime]) -> Optional[str]:
        return value.isoformat() if isinstance(value, datetime) else None

    @classmethod
    def _dns_headers(cls) -> Tuple[str, ...]:
        headers = [
            "query_key",
            "query_type",
            "record_type",
            "category",
        ]
        headers.extend(cls._dns_columns_for_prefix("key"))
        headers.extend(cls._dns_columns_for_prefix("value"))
        headers.extend(["first_seen", "last_seen"])
        return tuple(headers)

    @staticmethod
    def _certificate_headers() -> Tuple[str, ...]:
        return (
            "query_key",
            "query_type",
            "record_type",
            "category",
            "key_value",
            "key_type",
            "certificate_fingerprint",
            "certificate_fingerprint_sha256",
            "certificate_domains",
            "certificate_issuer",
            "certificate_issuer_country",
            "certificate_issuer_org",
            "certificate_issuer_org_unit",
            "certificate_issuer_common_name",
            "certificate_not_before",
            "certificate_not_after",
            "certificate_verification_status",
            "certificate_verification_reason",
            "certificate_chain_fingerprints",
            "first_seen",
            "last_seen",
        )

    @staticmethod
    def _registration_headers() -> Tuple[str, ...]:
        return (
            "query_key",
            "query_type",
            "record_type",
            "category",
            "domain",
            "protocol",
            "snapshot_date",
            "found",
            "status",
            "nameservers",
            "registrar",
            "related",
            "sdns",
            "changed",
            "registered",
            "expires",
            "updated",
            "deleted",
            "transfer",
            "indicators",
            "source",
            "first_seen",
            "last_seen",
        )

    @classmethod
    def _dns_columns_for_prefix(cls, prefix: str) -> Sequence[str]:
        columns = [
            prefix,
            f"{prefix}_e2ld",
            f"{prefix}_etld",
        ]
        columns.extend(f"{prefix}_location_{field}" for field in cls._DNS_LOCATION_FIELDS)
        columns.extend(f"{prefix}_asn_{field}" for field in cls._DNS_ASN_FIELDS)
        columns.extend(
            [
                f"{prefix}_cidr",
                f"{prefix}_popularity",
                f"{prefix}_type",
            ]
        )
        return columns

    def _flatten_dns_indicator(
        self,
        prefix: str,
        indicator: Optional[Indicator],
        *,
        category: str = "",
    ) -> Mapping[str, Any]:
        columns = {column: None for column in self._dns_columns_for_prefix(prefix)}
        if indicator is None:
            return columns

        value_value, indicator_type = self._flatten_indicator(indicator)
        columns[prefix] = value_value
        columns[f"{prefix}_type"] = indicator_type
        columns[f"{prefix}_e2ld"] = self._domain_component(indicator, "e2ld")
        columns[f"{prefix}_etld"] = self._domain_component(indicator, "etld")
        columns[f"{prefix}_cidr"] = self._first_cidr_value(getattr(indicator, "cidrs", None))
        columns[f"{prefix}_popularity"] = self._indicator_popularity(
            indicator,
            category=category,
        )

        location = getattr(indicator, "location", None)
        if location is not None:
            for field in self._DNS_LOCATION_FIELDS:
                column = f"{prefix}_location_{field}"
                value = getattr(location, field, None)
                if field == "cidr":
                    columns[column] = self._coerce_indicator_value(value)
                else:
                    columns[column] = value

        asn_entry = self._first_asn(indicator)
        if asn_entry is not None:
            columns[f"{prefix}_asn_number"] = getattr(asn_entry, "value", None)
            columns[f"{prefix}_asn_name"] = getattr(asn_entry, "name", None)
            columns[f"{prefix}_asn_owner"] = getattr(asn_entry, "owner", None)
            columns[f"{prefix}_asn_country"] = getattr(asn_entry, "country", None)
            columns[f"{prefix}_asn_cidrs"] = self._serialize_cidrs(
                getattr(asn_entry, "cidrs", None)
            )

        return columns

    @staticmethod
    def _domain_component(indicator: Optional[Indicator], attribute: str) -> Optional[str]:
        if not isinstance(indicator, Indicator):
            return None
        component = getattr(indicator, attribute, None)
        return ValidinResponse._coerce_indicator_value(component)

    @staticmethod
    def _first_cidr_value(entries):
        if entries in (None, "",):
            return None
        if isinstance(entries, Mapping):
            entries = [entries]
        if isinstance(entries, (str, bytes)):
            return str(entries)
        try:
            iterator = iter(entries)
        except TypeError:
            return None
        for item in iterator:
            value = ValidinResponse._coerce_indicator_value(item)
            if value:
                return value
        return None

    @staticmethod
    def _serialize_cidrs(entries) -> Optional[str]:
        if entries in (None, "",):
            return None
        if isinstance(entries, Mapping):
            entries = [entries]
        values = []
        try:
            iterator = iter(entries)
        except TypeError:
            iterator = iter([entries])
        for item in iterator:
            value = ValidinResponse._coerce_indicator_value(item)
            if value:
                values.append(value)
        return ", ".join(values) if values else None

    @staticmethod
    def _serialize_indicator_collection(entries) -> Optional[str]:
        if entries in (None, "",):
            return None
        values = []
        try:
            iterator = iter(entries)
        except TypeError:
            iterator = iter([entries])
        for item in iterator:
            value = ValidinResponse._coerce_indicator_value(item)
            if value:
                values.append(value)
        return ", ".join(values) if values else None

    @staticmethod
    def _serialize_strings(entries) -> Optional[str]:
        if entries in (None, "",):
            return None
        values = []
        try:
            iterator = iter(entries)
        except TypeError:
            iterator = iter([entries])
        for item in iterator:
            if item in (None, "",):
                continue
            text = str(item).strip()
            if text:
                values.append(text)
        return ", ".join(values) if values else None

    @staticmethod
    def _serialize_datetimes(entries) -> Optional[str]:
        if entries in (None, "",):
            return None
        formatted = []
        try:
            iterator = iter(entries)
        except TypeError:
            iterator = iter([entries])
        for item in iterator:
            if isinstance(item, datetime):
                formatted.append(item.isoformat())
        return ", ".join(formatted) if formatted else None

    @staticmethod
    def _serialize_indicator_mapping(mapping) -> Optional[str]:
        if not isinstance(mapping, Mapping):
            return None
        serialized = {}
        for key, indicators in mapping.items():
            values = []
            try:
                iterator = iter(indicators)
            except TypeError:
                iterator = iter([indicators])
            for indicator in iterator:
                value = ValidinResponse._coerce_indicator_value(indicator)
                if value:
                    values.append(value)
            if values:
                serialized[str(key)] = values
        if not serialized:
            return None
        try:
            return json.dumps(serialized)
        except TypeError:
            return str(serialized)

    @staticmethod
    def _coerce_indicator_value(value) -> Optional[str]:
        if value in (None, "",):
            return None
        if isinstance(value, Indicator):
            return value.value
        if hasattr(value, "value"):
            try:
                return str(value.value)
            except Exception:
                pass
        if isinstance(value, Mapping):
            val = value.get("value") or value.get("cidr")
            return str(val) if val not in (None, "") else None
        return str(value)

    @staticmethod
    def _first_asn(indicator: Optional[Indicator]) -> Optional[ASN]:
        if not isinstance(indicator, Indicator):
            return None
        ownership = getattr(indicator, "ownership", None)
        if not ownership:
            return None
        for entry in ownership:
            if entry is not None:
                return entry
        return None

    @staticmethod
    def _indicator_popularity(
        indicator: Optional[Indicator],
        *,
        category: str = "",
    ) -> Optional[Any]:
        if not isinstance(indicator, Indicator):
            return None
        annotations = getattr(indicator, "annotations", None) or []
        target_type = None
        normalized_category = (category or "").upper()
        if normalized_category.startswith("HOST-"):
            suffix = normalized_category[5:]
            if suffix:
                target_type = f"PIVOT_COUNT_{suffix}"
        for annotation in annotations:
            risk_cat = (getattr(annotation, "risk_category", "") or "").lower()
            if risk_cat != "val_popularity":
                continue
            annotation_type = (getattr(annotation, "annotation_type", "") or "").upper()
            if target_type and annotation_type != target_type:
                continue
            return ValidinResponse._normalize_annotation_value(
                getattr(annotation, "value", None)
            )
        return None

    @staticmethod
    def _normalize_annotation_value(value: Any):
        if value in (None, "",):
            return None
        if isinstance(value, (int, float, str)):
            return value
        if isinstance(value, Mapping):
            try:
                return json.dumps(value)
            except TypeError:
                return str(dict(value))
        try:
            return json.dumps(list(value))
        except TypeError:
            return str(value)

    @staticmethod
    def _flatten_indicator(indicator: Optional[Indicator]):
        if isinstance(indicator, Indicator):
            indicator_type = indicator.type.value if isinstance(indicator.type, IndicatorType) else str(indicator.type)
            return indicator.value, indicator_type
        if indicator is None:
            return None, None
        return str(indicator), None

    @staticmethod
    def _flatten_value(value: Any):
        if isinstance(value, Indicator):
            indicator_type = value.type.value if isinstance(value.type, IndicatorType) else str(value.type)
            return value.value, indicator_type, None
        if hasattr(value, "to_dict"):
            serialized = value.to_dict()
            try:
                details = json.dumps(serialized)
            except TypeError:
                details = str(serialized)
            return None, value.__class__.__name__, details
        if isinstance(value, Mapping):
            try:
                details = json.dumps(value)
            except TypeError:
                details = str(dict(value))
            return None, "mapping", details
        if value is None:
            return None, None, None
        return value, type(value).__name__, None

    @staticmethod
    def _build_indicator(
        value: Optional[str],
        type_hint: Optional[IndicatorType],
        intel: Optional[Mapping[str, Any]] = None,
        client: Optional["ValidinClient"] = None,
    ) -> Optional[Indicator]:
        if value in (None, "",):
            return None

        indicator_type = type_hint or IndicatorType.STRING
        return ValidinResponse._indicator_from_type(
            value, indicator_type, intel, client=client
        )

    @staticmethod
    def _normalize_indicator_type(type_hint: Optional[str]) -> IndicatorType:
        if isinstance(type_hint, IndicatorType):
            return type_hint

        if not type_hint:
            return IndicatorType.STRING

        normalized = type_hint.lower()
        if normalized in {"dom", "domain"}:
            return IndicatorType.DOMAIN
        if normalized in {"ip", "ip4", "ip6", "ipv4", "ipv6"}:
            return IndicatorType.IP
        if normalized in {"hash"}:
            return IndicatorType.HASH
        if normalized in {"string", "raw"}:
            return IndicatorType.STRING

        try:
            return IndicatorType(normalized)
        except ValueError:
            return IndicatorType.STRING

    @staticmethod
    def _parse_timestamp(value) -> Optional[datetime]:
        if value in (None, "",):
            return None

        if isinstance(value, datetime):
            return value

        if isinstance(value, (int, float)):
            try:
                return datetime.fromtimestamp(value)
            except (OverflowError, OSError):
                return None

        if isinstance(value, str):
            value = value.strip()
            if not value:
                return None
            if value.endswith("Z"):
                value = value[:-1] + "+00:00"
            try:
                return datetime.fromisoformat(value)
            except ValueError:
                try:
                    return datetime.fromtimestamp(int(value))
                except (ValueError, OverflowError, OSError):
                    return None

        return None

    @staticmethod
    def _indicator_from_type(
        value: str,
        indicator_type: IndicatorType,
        intel: Optional[Mapping[str, Any]] = None,
        client: Optional["ValidinClient"] = None,
    ) -> Indicator:
        informational = (intel or {}).get('informational', {})

        if indicator_type == IndicatorType.DOMAIN:
            indicator = Domain(
                value=value,
                etld=informational.get('structure', {}).get("etld"),
                e2ld=informational.get('structure', {}).get("e2ld"),
                client=client,
            )
            return ValidinResponse._attach_annotations(indicator, intel)
        if indicator_type == IndicatorType.IP:
            try:
                parsed = ip_address(value)
            except ValueError:
                indicator = IP(value=value, client=client)
                return ValidinResponse._attach_annotations(indicator, intel)

            location = None
            location_data = informational.get("location")
            if isinstance(location_data, Mapping):
                location = Location(
                    country=location_data.get("country"),
                    latitude=location_data.get("latitude"),
                    longitude=location_data.get("longitude"),
                    postcode=location_data.get("postcode"),
                    city=location_data.get("city"),
                    state=location_data.get("state"),
                    cidr=location_data.get("cidr"),
                    client=client
                )

            ownership_data = []
            for entry in informational.get("ownership", []) or []:
                if not isinstance(entry, Mapping):
                    continue
                asn_value = entry.get("asn")
                if not asn_value:
                    continue
                ownership_data.append(
                    ASN(
                        asn=asn_value,
                        owner=entry.get("owner"),
                        country=entry.get("country"),
                        name=entry.get("name"),
                        cidrs=entry.get("cidrs"),
                        client=client
                    )
                )

            if isinstance(parsed, IPv4Address):
                cidrs = [IPv4(value=str(c)) for c in informational.get("cidrs", [])]
                indicator = IPv4(
                    value=str(parsed),
                    location=location,
                    ownership=ownership_data,
                    cidrs=cidrs,
                    client=client,
                )
                return ValidinResponse._attach_annotations(indicator, intel)

            cidrs = [IPv6(value=str(c)) for c in informational.get("cidrs", [])]
            indicator = IPv6(
                value=str(parsed),
                location=location,
                ownership=ownership_data,
                cidrs=cidrs,
                client=client,
            )
            return ValidinResponse._attach_annotations(indicator, intel)
        if indicator_type == IndicatorType.HASH:
            indicator = Indicator(value=value, type=IndicatorType.HASH, client=client)
            return ValidinResponse._attach_annotations(indicator, intel)
        indicator = Indicator(value=value, type=IndicatorType.STRING, client=client)
        return ValidinResponse._attach_annotations(indicator, intel)

    @classmethod
    def _attach_annotations(
        cls,
        indicator: Indicator,
        intel: Optional[Mapping[str, Any]] = None,
    ) -> Indicator:
        if not intel:
            return indicator

        entries = intel.get("annotations")
        if not isinstance(entries, Iterable):
            return indicator

        for entry in entries:
            if not isinstance(entry, Mapping):
                continue
            key_indicator = None
            key_value = entry.get("key")
            if key_value not in (None, ""):
                key_type_hint = entry.get("key_type")
                type_hint = (
                    cls._normalize_indicator_type(key_type_hint)
                    if key_type_hint
                    else indicator.type
                )
                key_indicator = cls._indicator_from_type(
                    str(key_value),
                    type_hint,
                    intel=None,
                    client=indicator.client,
                )
            try:
                annotation = Annotation.from_payload(entry, indicator=key_indicator)
            except Exception:
                continue
            indicator.annotations.append(annotation)

        return indicator
