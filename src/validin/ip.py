from __future__ import annotations

from dataclasses import dataclass
from ipaddress import IPv4Address, IPv6Address, ip_address, ip_network
from typing import Any, Iterable, Optional, TYPE_CHECKING, Union

from .annotation import Annotation
from .indicator import Indicator, IndicatorType

if TYPE_CHECKING:
    from .client import ValidinClient


@dataclass
class Location:
    country: Optional[str] = None
    latitude: Optional[float] = None
    longitude: Optional[float] = None
    postcode: Optional[str] = None
    city: Optional[str] = None
    state: Optional[str] = None
    cidr: Optional["IP"] = None
    client: Optional["ValidinClient"] = None

    def __post_init__(self) -> None:
        if isinstance(self.cidr, str):
            self.cidr = IP(self.cidr, client=self.client)
        elif isinstance(self.cidr, dict):
            self.cidr = IP(**self.cidr, client=self.client)

        self.latitude = self._coerce_float(self.latitude)
        self.longitude = self._coerce_float(self.longitude)

    def to_dict(self) -> dict:
        return {
            "country": self.country,
            "latitude": self.latitude,
            "longitude": self.longitude,
            "postcode": self.postcode,
            "city": self.city,
            "state": self.state,
            "cidr": self.cidr.to_dict() if self.cidr else None,
        }

    @staticmethod
    def _coerce_float(value: Optional[Union[str, float]]) -> Optional[float]:
        if value in (None, ""):
            return None
        if isinstance(value, float):
            return value
        try:
            return float(value)
        except (TypeError, ValueError):
            return None


class ASN(Indicator):
    """
    Autonomous system number metadata associated with an IP.
    """

    def __init__(
        self,
        asn: str,
        *,
        owner: Optional[str] = None,
        country: Optional[str] = None,
        name: Optional[str] = None,
        cidrs: Optional[Iterable[Union["IP", str]]] = None,
        annotations: Optional[Iterable[Annotation]] = None,
        client: Optional["ValidinClient"] = None
    ) -> None:
        super().__init__(
            value=asn,
            type=IndicatorType.STRING,
            annotations=list(annotations) if annotations else [],
        )
        self.owner = owner
        self.country = country
        self.name = name
        self.client = client
        self.cidrs = [self._coerce_ip(cidr, client=self.client) for cidr in (cidrs or [])]

    def to_dict(self) -> dict:
        payload = super().to_dict()
        payload.update(
            {
                "owner": self.owner,
                "country": self.country,
                "name": self.name,
                "cidrs": [cidr.to_dict() for cidr in self.cidrs],
            }
        )
        return payload

    @staticmethod
    def _coerce_ip(cidr: Union["IP", str, dict], client: Optional["ValidinClient"] = None) -> "IP":
        if isinstance(cidr, IP):
            return cidr
        if isinstance(cidr, dict):
            return IP(**cidr)
        return IP(cidr, client=client)


class IP(Indicator):
    """
    Internet Protocol indicator with helper methods for representation and metadata.
    """

    def __init__(
        self,
        value: str,
        *,
        cloud: Optional[str] = None,
        location: Optional[Union[Location, dict]] = None,
        annotations: Optional[Iterable[Annotation]] = None,
        cidrs: Optional[Iterable[Union["IP", str]]] = None,
        ownership: Optional[Iterable[Union[ASN, dict]]] = None,
        **kwargs,
    ) -> None:
        subnet = None
        ip_value = value
        if "/" in value:
            network = ip_network(value, strict=False)
            ip_value = network.with_prefixlen
            subnet = network.prefixlen

        super().__init__(
            value=ip_value,
            type=IndicatorType.IP,
            annotations=list(annotations) if annotations else [],
            **kwargs,
        )
        inet_value = ip_value.split("/")[0] if "/" in ip_value else ip_value
        self._ip = self._parse_ip(inet_value)
        self.subnet = subnet or (32 if isinstance(self._ip, IPv4Address) else 128)
        self.cloud = cloud
        self.location = (
            location
            if isinstance(location, Location) or location is None
            else Location(**location)
        )
        # TODO: turn this into an IP array if it's not already
        self.cidrs = cidrs
        self.ownership = [self._coerce_asn(item) for item in (ownership or [])]

    def to_hex(self) -> str:
        return hex(int(self._ip))

    def to_int(self) -> int:
        return int(self._ip)

    def to_dict(self) -> dict:
        payload = super().to_dict()
        payload.update(
            {
                "cloud": self.cloud,
                "location": self.location.to_dict() if self.location else None,
                "version": self._ip.version,
                "subnet": self.subnet,
                "ownership": [asn.to_dict() for asn in self.ownership],
            }
        )
        return payload

    @staticmethod
    def _coerce_asn(item: Union[ASN, dict]) -> ASN:
        if isinstance(item, ASN):
            return item

        cidrs = item.get("cidrs") if isinstance(item, dict) else None
        return ASN(
            asn=item.get("asn"),
            owner=item.get("owner"),
            country=item.get("country"),
            name=item.get("name"),
            cidrs=cidrs,
        )

    @staticmethod
    def _parse_ip(value: str):
        try:
            if "/" in value:
                network = ip_network(value, strict=False)
                return network.network_address
            return ip_address(value)
        except ValueError as exc:
            raise ValueError(f"Invalid IP address '{value}'") from exc

    def enrich(self) -> "IP":
        """
        Refresh this IP's metadata via the reputation API.
        """

        client = self._require_dns_client()
        refreshed = client.get_reputation(self)

        self.cloud = getattr(refreshed, "cloud", self.cloud)
        self.location = getattr(refreshed, "location", self.location)
        self.cidrs = getattr(refreshed, "cidrs", self.cidrs)
        self.ownership = getattr(refreshed, "ownership", self.ownership)
        self.annotations = list(refreshed.annotations)
        return self

    def _require_dns_client(self) -> "ValidinClient":
        if self.client is None:
            raise RuntimeError(
                "This IP instance is not associated with a ValidinClient; "
                "attach a client before calling update."
            )
        return self.client

    def dns(self, **kwargs: Any):
        """
        Query DNS history for this IP via the attached client.
        """

        if "indicator" in kwargs:
            raise TypeError("indicator is managed by IP.dns")

        client = self._require_dns_client()
        return client.get_dns_history(indicator=self, **kwargs)

    def _category_query(self, *categories: str, **kwargs: Any):
        if not categories:
            raise ValueError("At least one DNS category is required")
        if "categories_include" in kwargs:
            raise TypeError("categories_include is managed by IP helpers")
        return self.dns(categories_include=list(categories), **kwargs)

    def A(self, **kwargs: Any):
        if isinstance(self._ip, IPv6Address):
            raise ValueError("A records are available only for IPv4 indicators")
        return self._category_query("A", **kwargs)

    def AAAA(self, **kwargs: Any):
        if isinstance(self._ip, IPv4Address):
            raise ValueError("AAAA records are available only for IPv6 indicators")
        return self._category_query("AAAA", **kwargs)

    def PTR(self, **kwargs: Any):
        client = self._require_dns_client()
        if "indicator" in kwargs or "key" in kwargs:
            raise TypeError("indicator/key arguments are managed by IP.PTR")
        if kwargs:
            raise TypeError("PTR helper does not accept additional keyword arguments")
        return client.get_ptr_history(indicator=self)

    def extra(self):
        client = self._require_dns_client()
        return client.get_extra_history(indicator=self)


class IPv4(IP):
    def __init__(self, value: str, **kwargs) -> None:
        super().__init__(value=value, **kwargs)
        if not isinstance(self._ip, IPv4Address):
            raise ValueError(f"{value} is not a valid IPv4 address")


class IPv6(IP):
    def __init__(self, value: str, **kwargs) -> None:
        super().__init__(value=value, **kwargs)
        if not isinstance(self._ip, IPv6Address):
            raise ValueError(f"{value} is not a valid IPv6 address")
        self.ipv4_mapped = self._ip.ipv4_mapped
