import pytest
from datetime import datetime, timezone

from validin.client import ValidinClient
from validin.domain import Domain
from validin.indicator import Indicator, IndicatorType
from validin.ip import IP
from validin.project import Project
from validin.scan import Scan


def _client() -> ValidinClient:
    return ValidinClient(endpoint="https://example.test", api_key="test-key")


def _live_results_payload(scan_id: str, status: str = "running"):
    return {
        "query_opts": {"limit": 20000, "wildcard": False},
        "scan_id": scan_id,
        "user": "elliot@validin.com",
        "time": 1770682430,
        "host": "url3243.email.openai.com",
        "status": status,
        "project_id": None,
        "countries": {"US": True},
    }


def test_get_project_scans_returns_scan_objects(monkeypatch):
    client = _client()
    payload = {
        "scans": [
            {"crate_id": "scan-1", "status": "running", "project_id": "project-1"},
            {"crate_id": "scan-2", "status": "done", "project_id": "project-1"},
        ]
    }

    monkeypatch.setattr(client, "_get", lambda path, params=None: payload)

    scans = client.get_project_scans("project-1")

    assert len(scans) == 2
    assert [scan.scan_id for scan in scans] == ["scan-1", "scan-2"]
    assert scans[0].project_id == "project-1"
    assert scans[0].raw["status"] == "running"
    assert scans[0].client is client


def test_get_project_scans_parses_validin_sample_shape(monkeypatch):
    client = _client()
    payload = {
        "author": "elliot@validin.com",
        "project_id": "797e6f7d-53c9-438c-b4b6-f929b515a78c",
        "status": "success",
        "scans": [
            {
                "crate_id": "beb8b4b5-29e9-42bc-a8d4-4ea818bd63f6",
                "countries": ["US"],
                "time": 1769108040,
                "host": "t-mobile.wygjs.icu",
                "port": 80,
                "path": "/pay/",
                "status": "finished",
                "project_id": "797e6f7d-53c9-438c-b4b6-f929b515a78c",
            }
        ],
    }
    monkeypatch.setattr(client, "_get", lambda path, params=None: payload)

    scans = client.get_project_scans("797e6f7d-53c9-438c-b4b6-f929b515a78c")

    assert len(scans) == 1
    assert scans[0].scan_id == "beb8b4b5-29e9-42bc-a8d4-4ea818bd63f6"
    assert scans[0].crate_id == "beb8b4b5-29e9-42bc-a8d4-4ea818bd63f6"
    assert scans[0].project_id == "797e6f7d-53c9-438c-b4b6-f929b515a78c"
    assert scans[0].raw["host"] == "t-mobile.wygjs.icu"


def test_get_project_scans_requires_object_payload(monkeypatch):
    client = _client()
    payload = []
    monkeypatch.setattr(client, "_get", lambda path, params=None: payload)
    with pytest.raises(TypeError):
        client.get_project_scans("project-2")


def test_get_project_scans_requires_scans_field(monkeypatch):
    client = _client()
    payload = {"status": "success"}
    monkeypatch.setattr(client, "_get", lambda path, params=None: payload)
    with pytest.raises(ValueError):
        client.get_project_scans("project-2")


def test_get_project_scans_requires_scans_list(monkeypatch):
    client = _client()
    payload = {"scans": {"crate_id": "abc"}}
    monkeypatch.setattr(client, "_get", lambda path, params=None: payload)
    with pytest.raises(TypeError):
        client.get_project_scans("project-2")


def test_get_project_scans_rejects_unparseable_scan_item(monkeypatch):
    client = _client()
    payload = {"scans": [{"status": "finished"}]}
    monkeypatch.setattr(client, "_get", lambda path, params=None: payload)
    with pytest.raises(ValueError):
        client.get_project_scans("project-2")


def test_scan_methods_delegate_to_client(monkeypatch):
    client = _client()
    scan = Scan(scan_id="scan-42", client=client)

    monkeypatch.setattr(
        client,
        "get_live_scan_results",
        lambda scan_id: _live_results_payload(scan_id, status="running"),
    )
    monkeypatch.setattr(
        client,
        "get_live_scan_crawl_results",
        lambda scan_id: {"query_opts": {"limit": 20000, "wildcard": False}, "crawl_results": []},
    )

    assert scan.results() is scan
    assert scan.scan_id == "scan-42"
    assert scan.crawl_results() == ()
    assert "crawl_results" in scan.crawl_results(as_objects=False)
    assert scan.status == "running"


def test_scan_results_hydrates_from_live_results_payload(monkeypatch):
    client = _client()
    scan = Scan(scan_id="placeholder-id", project_id="project-1", client=client)
    payload = {
        "query_opts": {"limit": 20000, "wildcard": False},
        "scan_id": "30076bd5-7fc4-44ce-9dac-47ee7af4447a",
        "user": "elliot@validin.com",
        "time": 1770682430,
        "host": "url3243.email.openai.com",
        "status": "finished",
        "project_id": None,
        "countries": {"US": True, "GB": False},
    }

    monkeypatch.setattr(client, "get_live_scan_results", lambda scan_id: payload)

    result = scan.results()
    assert result is scan
    assert scan.raw == payload
    assert scan.scan_id == "30076bd5-7fc4-44ce-9dac-47ee7af4447a"
    assert scan.user == "elliot@validin.com"
    assert scan.host == "url3243.email.openai.com"
    assert scan.status == "finished"
    assert scan.project_id is None
    assert scan.countries == ("US",)
    assert scan.query_opts["limit"] == 20000
    assert scan.time == datetime.fromtimestamp(1770682430, tz=timezone.utc)


def test_scan_crawl_results_parses_crawl_objects(monkeypatch):
    client = _client()
    scan = Scan(scan_id="30076bd5-7fc4-44ce-9dac-47ee7af4447a", client=client)
    payload = {
        "query_opts": {"limit": 20000, "wildcard": False},
        "crawl_results": [
            {
                "host": "chatgpt.com",
                "ip": "104.18.32.47",
                "scheme": "https",
                "port": 443,
                "time": "2026-02-10T00:13:54Z",
                "path": "/?q=test",
                "banner": "HTTP/1.1 403 Forbidden",
                "length": 19060,
                "body_hash": "b27d799365dc572463434eb719335e11a1bec9fa",
                "country": "US",
            },
            {
                "host": "url3243.email.openai.com",
                "ip": "13.107.246.40",
                "scheme": "http",
                "port": 80,
                "time": "2026-02-10T00:13:54Z",
                "path": "/ls/click",
                "banner": "HTTP/1.1 302 Found",
                "length": 1354,
                "body_hash": "2d13e7126a4805620db078307319be0e7c6fa13c",
                "country": "US",
            },
        ],
    }
    monkeypatch.setattr(client, "get_live_scan_crawl_results", lambda scan_id: payload)

    records = scan.crawl_results()
    result = scan.crawl_results(as_objects=False)

    assert result == payload
    assert scan.crawl_query_opts["limit"] == 20000
    assert len(records) == 2
    assert records[0].host is not None and records[0].host.value == "chatgpt.com"
    assert records[1].ip is not None and records[1].ip.value == "13.107.246.40"
    assert len(scan.crawl_records) == 2


def test_scan_results_raises_on_malformed_payload(monkeypatch):
    client = _client()
    scan = Scan(scan_id="scan-42", client=client)
    bad_payload = {"scan_id": "scan-42", "status": "running"}
    monkeypatch.setattr(client, "get_live_scan_results", lambda scan_id: bad_payload)

    with pytest.raises(ValueError):
        scan.results()


def test_scan_crawl_results_raises_on_invalid_top_level_shape(monkeypatch):
    client = _client()
    scan = Scan(scan_id="scan-42", client=client)
    bad_payload = {"query_opts": {"limit": 20000, "wildcard": False}, "records": []}
    monkeypatch.setattr(client, "get_live_scan_crawl_results", lambda scan_id: bad_payload)

    with pytest.raises(ValueError):
        scan.crawl_results()


def test_scan_crawl_results_raises_on_invalid_row(monkeypatch):
    client = _client()
    scan = Scan(scan_id="scan-42", client=client)
    bad_payload = {
        "query_opts": {"limit": 20000, "wildcard": False},
        "crawl_results": [123],
    }
    monkeypatch.setattr(client, "get_live_scan_crawl_results", lambda scan_id: bad_payload)

    with pytest.raises(TypeError):
        scan.crawl_results()


def test_client_scan_starts_polls_and_fetches_crawl(monkeypatch):
    client = _client()
    scan = Scan(scan_id="scan-xyz", client=client)
    calls = {"results": 0, "crawl": 0}

    monkeypatch.setattr(client, "start_live_scan", lambda target, overrides=None: scan)

    def _results(scan_id):
        calls["results"] += 1
        if calls["results"] == 1:
            return _live_results_payload(scan_id, status="running")
        return _live_results_payload(scan_id, status="finished")

    def _crawl(scan_id):
        calls["crawl"] += 1
        return {
            "query_opts": {"limit": 20000, "wildcard": False},
            "crawl_results": [{"host": "example.com"}],
        }

    monkeypatch.setattr(client, "get_live_scan_results", _results)
    monkeypatch.setattr(client, "get_live_scan_crawl_results", _crawl)
    monkeypatch.setattr("validin.client.time.sleep", lambda _: None)

    result = client.scan("example.com", poll_interval=0.001, timeout=2)

    assert result is scan
    assert result.raw is not None and result.raw["status"] == "finished"
    assert result.crawl_raw is not None
    assert result.crawl_raw["crawl_results"][0]["host"] == "example.com"
    assert calls["results"] == 2
    assert calls["crawl"] == 1


def test_client_scan_times_out(monkeypatch):
    client = _client()
    scan = Scan(scan_id="scan-timeout", client=client)

    monkeypatch.setattr(client, "start_live_scan", lambda target, overrides=None: scan)
    monkeypatch.setattr(
        client,
        "get_live_scan_results",
        lambda scan_id: _live_results_payload(scan_id, status="running"),
    )
    monkeypatch.setattr("validin.client.time.monotonic", iter([0.0, 1.0]).__next__)

    with pytest.raises(TimeoutError):
        client.scan("example.com", poll_interval=0, timeout=0.5)


def test_client_scan_does_not_fetch_crawl_for_failed_status(monkeypatch):
    client = _client()
    scan = Scan(scan_id="scan-failed", client=client)
    calls = {"crawl": 0}

    monkeypatch.setattr(client, "start_live_scan", lambda target, overrides=None: scan)
    monkeypatch.setattr(
        client,
        "get_live_scan_results",
        lambda scan_id: _live_results_payload(scan_id, status="failed"),
    )

    def _crawl(scan_id):
        calls["crawl"] += 1
        return {"crawl_results": []}

    monkeypatch.setattr(client, "get_live_scan_crawl_results", _crawl)

    result = client.scan("example.com", poll_interval=0, timeout=1)

    assert result.raw is not None and result.raw["status"] == "failed"
    assert result.crawl_raw is None
    assert calls["crawl"] == 0


def test_scan_requires_client():
    scan = Scan(scan_id="scan-no-client")
    with pytest.raises(RuntimeError):
        scan.results()


def test_project_scans_returns_scan_objects_from_client(monkeypatch):
    client = _client()
    project = Project(project_id="project-3", client=client)
    expected = [Scan(scan_id="scan-100", project_id="project-3", client=client)]

    monkeypatch.setattr(client, "get_project_scans", lambda project_id: expected)

    scans = project.scans()
    assert scans == expected


def test_project_add_indicators_accepts_indicator_objects(monkeypatch):
    client = _client()
    project = Project(project_id="project-7", client=client)
    observed = {}

    def _add(project_id, *, types=None, note="", tags=None):
        observed["project_id"] = project_id
        observed["types"] = types
        observed["note"] = note
        observed["tags"] = tags
        return {"status": "ok"}

    monkeypatch.setattr(client, "add_project_indicators", _add)

    result = project.add_indicators(
        [
            Domain("example.com"),
            IP("1.2.3.4"),
            Indicator(value="c0ffee", type=IndicatorType.HASH),
            Indicator(value="login.php", type=IndicatorType.STRING),
        ],
        note="seed indicators",
        tags=["watchlist"],
    )

    assert result == {"status": "ok"}
    assert observed["project_id"] == "project-7"
    assert observed["types"] == {
        "dom": ["example.com"],
        "ip": ["1.2.3.4"],
        "hash": ["c0ffee"],
        "raw": ["login.php"],
    }
    assert observed["note"] == "seed indicators"
    assert observed["tags"] == ["watchlist"]


def test_project_add_indicators_rejects_non_indicator_values():
    client = _client()
    project = Project(project_id="project-8", client=client)

    with pytest.raises(TypeError):
        project.add_indicators([Domain("example.com"), "1.2.3.4"])


def test_start_live_scan_returns_scan_when_id_is_present(monkeypatch):
    client = _client()
    observed = {}

    def _post(path, data=None):
        observed["path"] = path
        observed["data"] = data
        return {"scan_id": "live-1", "status": "queued"}

    monkeypatch.setattr(
        client,
        "_post",
        _post,
    )

    scan = client.start_live_scan("example.com")

    assert isinstance(scan, Scan)
    assert scan.scan_id == "live-1"
    assert observed["path"] == "api/axon/live/scan/start"
    assert observed["data"]["find"] == "https://example.com"
    assert "countries" not in observed["data"]
    assert observed["data"]["refer"] == ""
    assert "user-agent" in observed["data"]


def test_scan_accepts_wrapped_start_scan_response(monkeypatch):
    client = _client()
    monkeypatch.setattr(
        client,
        "_post",
        lambda path, data=None: {
            "status": "success",
            "scan": {"scan_id": "wrapped-1"},
        },
    )
    monkeypatch.setattr(
        client,
        "get_live_scan_results",
        lambda scan_id: _live_results_payload(scan_id, status="finished"),
    )
    monkeypatch.setattr(
        client,
        "get_live_scan_crawl_results",
        lambda scan_id: {"query_opts": {"limit": 20000, "wildcard": False}, "crawl_results": []},
    )

    result = client.scan("elliotbroe.com", poll_interval=0, timeout=1)

    assert result.scan_id == "wrapped-1"
    assert result.raw is not None and result.raw["status"] == "finished"
    assert result.crawl_raw is not None and "crawl_results" in result.crawl_raw


def test_start_live_scan_includes_countries_only_when_non_empty_override(monkeypatch):
    client = _client()
    observed = {}

    def _post(path, data=None):
        observed["data"] = data
        return {"scan_id": "live-2", "status": "queued"}

    monkeypatch.setattr(client, "_post", _post)

    client.start_live_scan("1.2.3.4", overrides={"countries": []})
    assert observed["data"]["find"] == "https://1.2.3.4"
    assert "countries" not in observed["data"]

    client.start_live_scan("1.2.3.4", overrides={"countries": ["US", "GB"]})
    assert observed["data"]["countries"] == ["US", "GB"]
