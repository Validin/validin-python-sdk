"""Project management endpoints, mixed into :class:`validin.Client`."""

from __future__ import annotations

import re
from collections.abc import Sequence
from datetime import date, datetime
from ipaddress import ip_address
from typing import Any, Dict, Iterable, List, Mapping, Optional, Union
from urllib.parse import quote

from .indicator import Indicator, IndicatorType
from .project import PROJECT_TAGS, TLP_LEVELS, Project, ProjectIndicator, YaraRule
from .result_set import ResultSet
from .scan import ScanJob

IndicatorLike = Union[Indicator, ProjectIndicator, str]

YARA_NOTIFICATIONS = ("none", "alert", "alert_and_email")
YARA_SOURCES = ("virtual_host", "ip4")
YARA_CONTENT_TYPES = ("body",)

# Permission levels a project member can hold (most to least access).
SHARE_PERMISSIONS = ("edit", "add-indicators", "view")

# Change types that can raise alerts, by data source (mirrors the portal's
# ProjectDB::ALERT_PREFERENCE_SOURCES).
ALERT_PREFERENCE_TYPES: Dict[str, tuple] = {
    "dns": ("A", "AAAA", "NS", "TXT", "SOA", "PTR", "CNAME", "HTTPS", "CAA", "MX", "SRV"),
    "crawlr": ("META", "TITLE", "SERVER", "JARM", "BANNER", "ETAG", "ADSYS_ID", "GTAG_ID", "HEADER_HASH",
               "FAVICON_HASH", "BANNER_0_HASH", "CLASS_0_HASH", "CLASS_1_HASH", "LOCATION", "LOCATION_DOMAIN",
               "BODY_SHA1", "CERT_DOMAIN", "CERT_FINGERPRINT", "CERT_FINGERPRINT_SHA256", "CERT_NOT_AFTER",
               "CERT_NOT_BEFORE", "CERT_ISSUER", "CERT_CN", "CERT_OU", "CERT_O", "CERT_L", "CERT_ST",
               "ANCHORS_LINKS", "JS_LINKS", "LINKS_LINKS", "META_LINKS", "IFRAMES_LINKS", "LAST_MODIFIED"),
    "rdap": ("REGISTRAR", "NAMESERVER", "REGISTER_TIME", "EXPIRE_TIME", "SOFT_EXPIRE_TIME", "TRANSFER_TIME",
             "DELETION_TIME", "CHANGE_TIME", "NAME", "ORG", "STREET", "CITY", "STATE", "POSTALCODE", "COUNTRY",
             "PHONE", "FAX", "EMAIL"),
    "osint": ("new",),
    "subdomains": ("new",),
}

_MAX_RESOURCE_URL = 2048
_MAX_RESOURCE_NOTE = 4096

_UNSET: Any = object()
_RULE_NAME = re.compile(r"\brule\s+(\w+)")


def _segment(value: Any, field: str) -> str:
    text = str(value if value is not None else "").strip()
    if not text:
        raise ValueError(f"{field} must not be empty")
    return quote(text, safe="")


def _is_many(value: Any) -> bool:
    return isinstance(value, Sequence) and not isinstance(value, (str, bytes, bytearray, Indicator))


def _check_choices(values: Iterable[str], allowed: Sequence[str], field: str) -> List[str]:
    result = [str(v) for v in values]
    bad = [v for v in result if v not in allowed]
    if bad:
        raise ValueError(f"{field} must be drawn from {', '.join(allowed)}; got {', '.join(bad)}")
    return result


def _alert_date(value: Union[str, date, datetime]) -> str:
    """Alerts are stored per UTC day as YYYYMMDD; the API matches that exactly."""
    if isinstance(value, (date, datetime)):
        return value.strftime("%Y%m%d")
    text = str(value).strip().replace("-", "")
    if not re.fullmatch(r"\d{8}", text):
        raise ValueError("date must be a date, or a string formatted YYYYMMDD or YYYY-MM-DD")
    return text


class ProjectsMixin:
    """Create, read, update, and delete projects and their contents.

    Errors from the API (unknown project, insufficient permissions, invalid
    YARA source, ...) raise :class:`validin.ApiError`.
    """

    # -- projects ---------------------------------------------------------

    def list_projects(self) -> List[Project]:
        payload = self._get("api/project/list")
        projects = payload.get("projects") or {}
        return [
            Project.from_api(data, project_id=pid)
            for pid, data in projects.items()
            if isinstance(data, Mapping)
        ]

    def get_project(self, project_id: str) -> Project:
        pid = _segment(project_id, "project_id")
        payload = self._get(f"api/project/{pid}")
        project = payload.get("project")
        if not isinstance(project, Mapping):
            raise ValueError(f"Project {project_id} was not found or is not visible to this key")
        return Project.from_api(project, project_id=str(project_id))

    def create_project(self, name: str, description: str = "") -> Project:
        name = str(name).strip()
        if not 1 <= len(name) <= 63:
            raise ValueError("name must be 1-63 characters")
        if len(description or "") > 250:
            raise ValueError("description must be at most 250 characters")
        payload = self._post("api/project/add", data={"name": name, "description": description or ""})
        return Project.from_api(payload.get("project") or {}, project_id=payload.get("project_id"))

    def edit_project(
        self,
        project_id: str,
        *,
        name: str = _UNSET,
        description: Optional[str] = _UNSET,
        tlp: Optional[str] = _UNSET,
        auto_alerts: bool = _UNSET,
    ) -> Project:
        """Change only the fields passed. ``tlp=None`` clears the TLP level."""
        data: Dict[str, Any] = {}
        if name is not _UNSET:
            name = str(name).strip()
            if not 1 <= len(name) <= 63:
                raise ValueError("name must be 1-63 characters")
            data["name"] = name
        if description is not _UNSET:
            if description is not None and len(description) > 250:
                raise ValueError("description must be at most 250 characters")
            data["description"] = description
        if tlp is not _UNSET:
            if tlp is not None:
                tlp = str(tlp).upper()
                if tlp not in TLP_LEVELS:
                    raise ValueError(f"tlp must be one of {', '.join(TLP_LEVELS)} or None")
            data["tlp"] = tlp
        if auto_alerts is not _UNSET:
            data["auto_alerts"] = bool(auto_alerts)
        if not data:
            raise ValueError("Pass at least one of name, description, tlp, or auto_alerts")

        pid = _segment(project_id, "project_id")
        payload = self._post(f"api/project/{pid}/edit", data=data)
        return Project.from_api(payload.get("project") or {}, project_id=str(project_id))

    def delete_project(self, project_id: str) -> None:
        """Delete a project and its indicators. Only the project author may do this."""
        pid = _segment(project_id, "project_id")
        self._post(f"api/project/{pid}/delete")

    # -- indicators -------------------------------------------------------

    def project_indicators(self, project_id: str) -> ResultSet:
        pid = _segment(project_id, "project_id")
        payload = self._get(f"api/project/{pid}/indicators")
        records = [
            ProjectIndicator.from_api(item)
            for item in (payload.get("indicators") or [])
            if isinstance(item, Mapping)
        ]
        return ResultSet(
            records=records,
            metadata={
                "query_key": str(project_id),
                "project_id": str(project_id),
                "records_returned": len(records),
                "status": payload.get("status"),
                "raw": dict(payload),
            },
        )

    def add_project_indicators(
        self,
        project_id: str,
        *,
        types: Optional[Dict[str, Any]] = None,
        note: str = "",
        tags: Optional[Iterable[str]] = None,
    ) -> Mapping[str, Any]:
        """Low-level add: ``types`` maps dom/ip/ip4/ip6/hash/raw to lists of values."""
        pid = _segment(project_id, "project_id")
        data: Dict[str, Any] = {
            "types": types or {},
            "note": note or "",
            "tags": self._project_tags(tags) if tags else [],
        }
        return self._post(f"api/project/{pid}/indicators/add", data=data)

    def add_to_project(
        self,
        project_id: str,
        indicators: Union[IndicatorLike, Sequence[IndicatorLike]],
        *,
        note: str = "",
        tags: Optional[Iterable[str]] = None,
    ) -> Mapping[str, Any]:
        """Add one or more indicators, applying the same note and tags to each."""
        return self.add_project_indicators(
            project_id,
            types=self._group_by_key_type(indicators),
            note=note,
            tags=tags,
        )

    def remove_from_project(
        self,
        project_id: str,
        indicators: Union[IndicatorLike, Sequence[IndicatorLike]],
    ) -> Mapping[str, Any]:
        pid = _segment(project_id, "project_id")
        types = self._group_by_key_type(indicators)
        return self._post(f"api/project/{pid}/indicators/delete", data={"types": types})

    def add_indicator_tags(self, project_id: str, indicator: IndicatorLike, tags: Iterable[str]) -> Mapping[str, Any]:
        return self._indicator_action(project_id, indicator, "tags/add", tags=self._project_tags(tags))

    def remove_indicator_tags(self, project_id: str, indicator: IndicatorLike, tags: Iterable[str]) -> Mapping[str, Any]:
        return self._indicator_action(project_id, indicator, "tags/delete", tags=self._project_tags(tags))

    def set_indicator_note(self, project_id: str, indicator: IndicatorLike, note: str) -> Mapping[str, Any]:
        """Set an indicator's note, replacing any existing one."""
        return self._indicator_action(project_id, indicator, "add_note", note=str(note))

    # -- live scans -------------------------------------------------------

    def project_scans(self, project_id: str) -> List[Mapping[str, Any]]:
        pid = _segment(project_id, "project_id")
        payload = self._get(f"api/project/{pid}/scans")
        return [scan for scan in (payload.get("scans") or []) if isinstance(scan, Mapping)]

    def add_scan_to_project(self, project_id: str, scan: Union[str, ScanJob]) -> Mapping[str, Any]:
        pid = _segment(project_id, "project_id")
        return self._post(f"api/project/{pid}/scans/add", data={"scan_id": self._scan_id(scan)})

    def remove_scan_from_project(self, project_id: str, scan: Union[str, ScanJob]) -> Mapping[str, Any]:
        """Unlink a scan from a project. The scan itself is not deleted."""
        pid = _segment(project_id, "project_id")
        return self._post(f"api/project/{pid}/scans/delete", data={"scan_id": self._scan_id(scan)})

    # -- alerts -----------------------------------------------------------

    def project_alert_dates(self, project_id: str) -> List[Mapping[str, Any]]:
        """Days on which the project raised alerts, newest first."""
        pid = _segment(project_id, "project_id")
        payload = self._get(f"api/project/{pid}/alerts/dates")
        return [d for d in (payload.get("dates") or []) if isinstance(d, Mapping)]

    def latest_project_alerts(self, project_id: str) -> Mapping[str, Any]:
        """The most recent day's alerts: ``{"date", "project_id", "results"}``."""
        pid = _segment(project_id, "project_id")
        return self._get(f"api/project/{pid}/alerts/latest")

    def project_alerts(self, project_id: str, day: Union[str, date, datetime]) -> Mapping[str, Any]:
        """Alerts for one UTC day: ``{"date", "project_id", "results"}``."""
        pid = _segment(project_id, "project_id")
        return self._get(f"api/project/{pid}/alerts/{_alert_date(day)}")

    def project_alert_preferences(self, project_id: str) -> Optional[Dict[str, List[str]]]:
        """Change types that raise alerts, by data source; None if never set."""
        pid = _segment(project_id, "project_id")
        return self._get(f"api/project/{pid}/alerts/preferences").get("alert_preferences")

    def set_project_alert_preferences(
        self, project_id: str, preferences: Mapping[str, Iterable[str]]
    ) -> Optional[Dict[str, List[str]]]:
        """Replace the alert preferences. Sources left out raise no alerts. Returns what was stored."""
        if not isinstance(preferences, Mapping):
            raise ValueError("preferences must map data sources to lists of change types")
        data: Dict[str, List[str]] = {}
        for source, types in preferences.items():
            allowed = ALERT_PREFERENCE_TYPES.get(source)
            if allowed is None:
                raise ValueError(f"Unknown alert source {source!r}; use one of {', '.join(ALERT_PREFERENCE_TYPES)}")
            values = [types] if isinstance(types, str) else list(types)
            data[source] = list(dict.fromkeys(_check_choices(values, allowed, f"{source} types")))
        pid = _segment(project_id, "project_id")
        payload = self._post(f"api/project/{pid}/alerts/preferences", data={"alert_preferences": data})
        return payload.get("alert_preferences")

    def stop_alerting(
        self,
        project_id: str,
        indicators: Union[IndicatorLike, Sequence[IndicatorLike]],
    ) -> int:
        """Turn alerting off for indicators; they stay in the project.

        Returns how many had alerting on.
        """
        types = self._group_by_key_type(indicators)
        if sum(len(v) for v in types.values()) > 10_000:
            raise ValueError("At most 10000 indicators per call")
        pid = _segment(project_id, "project_id")
        payload = self._post(f"api/project/{pid}/indicators/alerts/remove", data={"alerts": types})
        return int(payload.get("removed") or 0)

    def delete_project_alerts(
        self,
        project_id: str,
        alerts: Iterable[Union[int, Mapping[str, Any]]],
    ) -> int:
        """Delete alert records by ``alert_rowid`` (ints, or alert dicts from :meth:`project_alerts`).

        A dict's ``alert_id``, when present, must also match. Returns the number deleted.
        """
        records: List[Dict[str, Any]] = []
        for alert in alerts:
            if isinstance(alert, Mapping):
                record = {"alert_rowid": alert.get("alert_rowid")}
                if alert.get("alert_id"):
                    record["alert_id"] = str(alert["alert_id"])
            else:
                record = {"alert_rowid": alert}
            rowid = record["alert_rowid"]
            if isinstance(rowid, bool) or not isinstance(rowid, int) or rowid <= 0:
                raise ValueError(f"alert_rowid must be a positive integer; got {rowid!r}")
            records.append(record)
        if not 1 <= len(records) <= 1000:
            raise ValueError("Pass 1-1000 alerts per call")
        pid = _segment(project_id, "project_id")
        payload = self._post(f"api/project/{pid}/alerts/delete", data={"alerts": records})
        return int(payload.get("deleted") or 0)

    # -- members & sharing (enterprise) -------------------------------------

    def project_members(self, project_id: str) -> List[Mapping[str, Any]]:
        """Members with an explicit permission: ``{user_id, name, edit, alert}``.

        Raises ValueError when the endpoint doesn't report members (sharing is enterprise-only).
        """
        pid = _segment(project_id, "project_id")
        payload = self._get(f"api/project/{pid}")
        if not isinstance(payload.get("project"), Mapping):
            raise ValueError(f"Project {project_id} was not found or is not visible to this key")
        members = payload.get("members")
        if members is None:
            raise ValueError("This endpoint doesn't list project members (sharing needs an enterprise account)")
        return [m for m in members if isinstance(m, Mapping)]

    def share_project(
        self,
        project_id: str,
        users: Union[str, Iterable[str], Mapping[str, Mapping[str, Any]]],
        *,
        permission: str = "edit",
        alert: bool = False,
        notify: bool = False,
        message: Optional[str] = None,
    ) -> int:
        """Share with existing users (user_id or email). Returns how many were newly added.

        ``users`` is one reference, a list (all get ``permission``/``alert``), or a
        mapping of reference to ``{"edit": ..., "alert": ...}``. Members already on
        the project keep their permissions. ``notify=True`` emails each new member.
        """
        if isinstance(users, Mapping):
            to = {str(ref): dict(perms or {}) for ref, perms in users.items()}
        else:
            refs = [users] if isinstance(users, str) else list(users)
            to = {str(ref): {"edit": permission, "alert": bool(alert)} for ref in refs}
        if not 1 <= len(to) <= 100:
            raise ValueError("Share with 1-100 users per call")
        for perms in to.values():
            if "edit" in perms:
                _check_choices([perms["edit"]], SHARE_PERMISSIONS, "permission")
        if message is not None and len(message) > 1000:
            raise ValueError("message must be at most 1000 characters")
        data: Dict[str, Any] = {"users": to, "notify": bool(notify)}
        if message:
            data["message"] = message
        pid = _segment(project_id, "project_id")
        return int(self._post(f"api/project/{pid}/share", data=data).get("shared") or 0)

    def unshare_project(self, project_id: str, user: str) -> Mapping[str, Any]:
        """Remove a member (user_id or email). Returns ``{user_id, edit}`` of who was removed."""
        if not str(user or "").strip():
            raise ValueError("user must not be empty")
        pid = _segment(project_id, "project_id")
        return self._post(f"api/project/{pid}/unshare", data={"user_id": str(user).strip()})

    def leave_project(self, project_id: str) -> Mapping[str, Any]:
        """Remove yourself from a project shared with you."""
        pid = _segment(project_id, "project_id")
        return self._post(f"api/project/{pid}/unshare", data={"leave": True})

    def set_member_permission(self, project_id: str, user: str, permission: str) -> Mapping[str, Any]:
        """Change a member's permission level (edit, add-indicators or view)."""
        if not str(user or "").strip():
            raise ValueError("user must not be empty")
        level = _check_choices([permission], SHARE_PERMISSIONS, "permission")[0]
        pid = _segment(project_id, "project_id")
        return self._post(f"api/project/{pid}/permissions",
                          data={"user_id": str(user).strip(), "permissions": {"edit": level}})

    # -- resources (reference links) ---------------------------------------

    def project_resources(self, project_id: str) -> List[Mapping[str, Any]]:
        """Reference URLs saved to a project: ``{url, note, added_by, time}``."""
        pid = _segment(project_id, "project_id")
        payload = self._get(f"api/project/{pid}/resources")
        return [r for r in (payload.get("resources") or []) if isinstance(r, Mapping)]

    def add_project_resource(self, project_id: str, url: str, note: Optional[str] = None) -> Mapping[str, Any]:
        """Save an http(s) reference URL, with an optional note."""
        data: Dict[str, Any] = {"url": self._resource_url(url)}
        if note:
            data["note"] = self._resource_note(note)
        pid = _segment(project_id, "project_id")
        return self._post(f"api/project/{pid}/resources/add", data=data)

    def set_project_resource_note(self, project_id: str, url: str, note: str) -> Mapping[str, Any]:
        """Replace a resource's note; an empty note clears it."""
        pid = _segment(project_id, "project_id")
        return self._post(f"api/project/{pid}/resources/add_note",
                          data={"url": self._resource_url(url), "note": self._resource_note(note or "")})

    def delete_project_resources(self, project_id: str, urls: Union[str, Iterable[str]]) -> int:
        """Delete resources by URL; URLs the project doesn't have are ignored. Returns the number deleted."""
        values = list(dict.fromkeys([urls] if isinstance(urls, str) else [str(u).strip() for u in urls]))
        if not 1 <= len(values) <= 1000:
            raise ValueError("Pass 1-1000 URLs per call")
        pid = _segment(project_id, "project_id")
        return int(self._post(f"api/project/{pid}/resources/delete", data={"urls": values}).get("deleted") or 0)

    # -- YARA rules -------------------------------------------------------
    # Rule management (get/add/edit/schedule/cancel/track/untrack) needs an
    # enterprise account with YARA access; listing and matches do not.

    def yara_rules(self, project_id: str) -> List[YaraRule]:
        pid = _segment(project_id, "project_id")
        payload = self._get(f"api/project/{pid}/yara/rules")
        return [YaraRule.from_api(item) for item in (payload.get("data") or []) if isinstance(item, Mapping)]

    def get_yara_rule(self, project_id: str, rule_id: str) -> YaraRule:
        pid = _segment(project_id, "project_id")
        rid = _segment(rule_id, "rule_id")
        payload = self._get(f"api/project/{pid}/yara/rules/{rid}")
        if not payload.get("versions"):
            raise ValueError(f"YARA rule {rule_id} was not found in project {project_id}")
        return YaraRule.from_api(payload, rule_id=str(rule_id))

    def add_yara_rule(self, project_id: str, source_text: str) -> str:
        """Create a rule from full YARA source. Returns the new rule ID."""
        pid = _segment(project_id, "project_id")
        payload = self._post(f"api/project/{pid}/yara/rules/add", data={"source_text": source_text})
        return str(payload.get("rule_id"))

    def edit_yara_rule(
        self,
        project_id: str,
        rule_id: str,
        source_text: str,
        *,
        base_version: Optional[int] = None,
        name: Optional[str] = None,
    ) -> str:
        """Save new source as a new version of the rule. Returns the rule ID.

        ``base_version`` defaults to the rule's latest version, and ``name``
        defaults to the name in the source's ``rule <name>`` declaration.
        """
        pid = _segment(project_id, "project_id")
        if name is None:
            match = _RULE_NAME.search(source_text or "")
            if not match:
                raise ValueError("Could not find a 'rule <name>' declaration; pass name explicitly")
            name = match.group(1)
        if base_version is None:
            base_version = self.get_yara_rule(project_id, rule_id).latest_version or 0
        data = {
            "rule_id": str(rule_id),
            "version": int(base_version),
            "name": name,
            "source_text": source_text,
        }
        payload = self._post(f"api/project/{pid}/yara/rules/edit", data=data)
        return str(payload.get("rule_id") or rule_id)

    def run_yara_retrohunt(
        self,
        project_id: str,
        rule_id: str,
        version: int,
        *,
        lookback_hours: int = 1,
        notification: str = "none",
        sources: Optional[Iterable[str]] = None,
        content_types: Optional[Iterable[str]] = None,
    ) -> Mapping[str, Any]:
        """Scan up to 168 hours of history with one version of a rule."""
        if not 1 <= int(lookback_hours) <= 168:
            raise ValueError("lookback_hours must be between 1 and 168")
        data: Dict[str, Any] = {
            "notification": _check_choices([notification], YARA_NOTIFICATIONS, "notification")[0],
            "lookback_hours": int(lookback_hours),
        }
        if sources is not None:
            data["sources"] = _check_choices(sources, YARA_SOURCES, "sources")
        if content_types is not None:
            data["types"] = _check_choices(content_types, YARA_CONTENT_TYPES, "content_types")
        return self._post(self._yara_rule_path(project_id, rule_id, version, "schedule"), data=data)

    def cancel_yara_retrohunt(
        self,
        project_id: str,
        rule_id: str,
        *,
        run_id: Optional[str] = None,
    ) -> Mapping[str, Any]:
        """Cancel in-progress retrohunts for a rule, or only ``run_id``."""
        data = {"run_id": str(run_id)} if run_id else {}
        return self._post(self._yara_rule_path(project_id, rule_id, None, "cancel"), data=data)

    def track_yara_rule(
        self,
        project_id: str,
        rule_id: str,
        version: int,
        *,
        sources: Iterable[str] = YARA_SOURCES,
        content_type: Optional[str] = None,
    ) -> Mapping[str, Any]:
        """Start near-real-time matching of new content against a rule version."""
        data: Dict[str, Any] = {"sources": _check_choices(sources, YARA_SOURCES, "sources")}
        if not data["sources"]:
            raise ValueError("sources must not be empty")
        if content_type is not None:
            data["type"] = _check_choices([content_type], YARA_CONTENT_TYPES, "content_type")[0]
        return self._post(self._yara_rule_path(project_id, rule_id, version, "track"), data=data)

    def untrack_yara_rule(self, project_id: str, rule_id: str) -> Mapping[str, Any]:
        return self._post(self._yara_rule_path(project_id, rule_id, None, "untrack"), data={})

    def delete_yara_rule(self, project_id: str, rule_id: str) -> Mapping[str, Any]:
        """Delete a rule with all its versions, schedules, runs and matches. Can't be undone."""
        return self._post(self._yara_rule_path(project_id, rule_id, None, "delete"), data={})

    def delete_yara_matches(self, project_id: str, rule_id: str, row_ids: Iterable[Any]) -> int:
        """Delete a rule's matches by row ID (``YaraMatchRecord.row_ids``, or match records).

        Row IDs that aren't this rule's matches are ignored. Returns the number deleted.
        """
        ids: List[int] = []
        for item in row_ids:
            for value in (getattr(item, "row_ids", None) or [item]):
                if isinstance(value, bool):
                    raise ValueError(f"row IDs must be positive integers; got {value!r}")
                try:
                    number = int(value)
                except (TypeError, ValueError):
                    raise ValueError(f"row IDs must be positive integers; got {value!r}") from None
                if number <= 0:
                    raise ValueError(f"row IDs must be positive integers; got {value!r}")
                ids.append(number)
        ids = list(dict.fromkeys(ids))
        if not 1 <= len(ids) <= 1000:
            raise ValueError("Pass 1-1000 row IDs per call")
        payload = self._post(self._yara_rule_path(project_id, rule_id, None, "matches/delete"),
                             data={"row_ids": ids})
        return int(payload.get("deleted") or 0)

    # -- helpers ----------------------------------------------------------

    @staticmethod
    def _resource_url(url: str) -> str:
        text = str(url or "").strip()
        if not text.lower().startswith(("http://", "https://")) or len(text) > _MAX_RESOURCE_URL:
            raise ValueError(f"url must be an http or https URL of at most {_MAX_RESOURCE_URL} characters")
        return text

    @staticmethod
    def _resource_note(note: str) -> str:
        if len(note) > _MAX_RESOURCE_NOTE:
            raise ValueError(f"note must be at most {_MAX_RESOURCE_NOTE} characters")
        return note

    @staticmethod
    def _yara_rule_path(project_id: str, rule_id: str, version: Optional[int], action: str) -> str:
        pid = _segment(project_id, "project_id")
        rid = _segment(rule_id, "rule_id")
        if version is None:
            return f"api/project/{pid}/yara/rules/{rid}/{action}"
        if int(version) < 0:
            raise ValueError("version must be >= 0")
        return f"api/project/{pid}/yara/rules/{rid}/{int(version)}/{action}"

    @staticmethod
    def _project_tags(tags: Iterable[str]) -> List[str]:
        if isinstance(tags, str):
            tags = [tags]
        return _check_choices(tags, PROJECT_TAGS, "tags")

    @staticmethod
    def _scan_id(scan: Union[str, ScanJob]) -> str:
        scan_id = getattr(scan, "scan_id", scan)
        text = str(scan_id or "").strip()
        if not text:
            raise ValueError("scan_id must not be empty")
        return text

    def _project_key(self, indicator: IndicatorLike) -> tuple[str, str]:
        """Return (value, key_type) in the form the project endpoints store."""
        if isinstance(indicator, ProjectIndicator):
            return indicator.key.value, indicator.key_type
        obj = self._coerce_indicator(indicator)
        if obj.type == IndicatorType.DOMAIN:
            return obj.value, "dom"
        if obj.type == IndicatorType.IP:
            return obj.value, "ip6" if ip_address(obj.value).version == 6 else "ip4"
        if obj.type == IndicatorType.HASH:
            return obj.value, "hash"
        if obj.type == IndicatorType.CIDR:
            raise ValueError("Projects cannot hold CIDR ranges; add the individual IPs instead")
        return obj.value, "raw"

    def _group_by_key_type(self, indicators: Union[IndicatorLike, Sequence[IndicatorLike]]) -> Dict[str, List[str]]:
        items = indicators if _is_many(indicators) else [indicators]
        grouped: Dict[str, List[str]] = {}
        for item in items:
            value, key_type = self._project_key(item)
            bucket = grouped.setdefault(key_type, [])
            if value not in bucket:
                bucket.append(value)
        if not grouped:
            raise ValueError("indicators must not be empty")
        return grouped

    def _indicator_action(self, project_id: str, indicator: IndicatorLike, action: str, **fields: Any) -> Mapping[str, Any]:
        pid = _segment(project_id, "project_id")
        value, key_type = self._project_key(indicator)
        return self._post(f"api/project/{pid}/indicators/{action}", data={"key": value, "type": key_type, **fields})
