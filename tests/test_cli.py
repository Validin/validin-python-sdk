import json
import os
import re
from datetime import datetime, timezone
from pathlib import Path

import pytest

from validin import cli
from validin.annotation import Annotation
from validin.domain import Domain


class DummyResponse:
    def __init__(self, payload=None):
        self.payload = payload or {"status": "ok"}

    def to_dict(self):
        return self.payload


class DummyClient:
    def __init__(self, calls, endpoint, api_key):
        calls["endpoint"] = endpoint
        calls["api_key"] = api_key

    def get_dns_history(self, **kwargs):
        raise NotImplementedError


def _patch_client(monkeypatch, response_payload=None):
    calls = {}

    class _Client(DummyClient):
        def __init__(self, endpoint, api_key):
            super().__init__(calls, endpoint, api_key)

        def get_dns_history(self, **kwargs):
            calls["kwargs"] = kwargs
            return DummyResponse(response_payload)

    monkeypatch.setattr(cli, "ValidinClient", _Client)
    return calls


@pytest.fixture
def config_file(tmp_path, monkeypatch) -> Path:
    xdg_dir = tmp_path / "xdg"
    monkeypatch.setenv("XDG_CONFIG_HOME", str(xdg_dir))
    path = tmp_path / "validin-config.json"
    monkeypatch.setenv("VALIDIN_CONFIG_FILE", str(path))
    return path


def test_cli_dns_search_prints_response(monkeypatch, capsys, config_file):
    monkeypatch.setenv("VALIDIN_API_KEY", "test-key")
    config_file.write_text(json.dumps({"api_key": "cfg-key"}))
    calls = _patch_client(monkeypatch)

    exit_code = cli.main(["search", "dns", "validin.com", "--limit", "5"])

    assert exit_code == 0
    assert calls["endpoint"] == cli.DEFAULT_ENDPOINT
    assert calls["api_key"] == "test-key"
    assert calls["kwargs"]["indicator"] == "validin.com"
    assert calls["kwargs"]["limit"] == 5

    out = capsys.readouterr().out.strip()
    assert json.loads(_strip_ansi(out)) == {"status": "ok"}


def test_cli_dns_search_enrich_sets_enrich_flag(monkeypatch, capsys, config_file):
    monkeypatch.setenv("VALIDIN_API_KEY", "another-key")
    config_file.write_text(json.dumps({"api_key": "cfg-key"}))
    payload = {"status": "ok", "records_returned": 0}
    calls = _patch_client(monkeypatch, payload)

    exit_code = cli.main(
        [
            "search",
            "dns",
            "validin.com",
            "--enrich",
            "--indicator-type",
            "domain",
            "--exclude-nx",
            "--categories",
            "A,AAAA",
        ]
    )

    assert exit_code == 0
    assert calls["kwargs"]["enrich"] is True
    assert calls["kwargs"]["indicator_type"] == "domain"
    assert calls["kwargs"]["exclude_nx"] is True
    assert calls["kwargs"]["categories_include"] == ["A", "AAAA"]

    out = capsys.readouterr().out.strip()
    assert json.loads(_strip_ansi(out)) == payload


def test_cli_dns_search_uses_config_defaults(monkeypatch, capsys, config_file):
    config_file.write_text(
        json.dumps({"endpoint": "https://custom", "api_key": "cfg-key"})
    )
    calls = _patch_client(monkeypatch)

    exit_code = cli.main(["search", "dns", "example.com"])

    assert exit_code == 0
    assert calls["endpoint"] == "https://custom"
    assert calls["api_key"] == "cfg-key"
    out = capsys.readouterr().out.strip()
    assert json.loads(_strip_ansi(out)) == {"status": "ok"}


def test_cli_setup_writes_config(monkeypatch, capsys, config_file):
    monkeypatch.delenv("VALIDIN_API_KEY", raising=False)
    exit_code = cli.main(
        [
            "setup",
            "update",
            "--endpoint",
            "https://configured",
            "--api-key",
            "secret-key",
            "--time-format",
            "epoch",
        ]
    )

    assert exit_code == 0
    data = json.loads(config_file.read_text())
    assert data["endpoint"] == "https://configured"
    assert data["api_key"] == "secret-key"
    assert data["time_format"] == "epoch"

    out = capsys.readouterr().out.strip()
    payload = json.loads(_strip_ansi(out))
    assert payload["status"] == "ok"
    assert Path(payload["config_path"]) == config_file


def test_cli_requires_setup_before_other_commands(monkeypatch, config_file):
    monkeypatch.delenv("VALIDIN_API_KEY", raising=False)
    with pytest.raises(SystemExit):
        cli.main(["search", "dns", "validin.com"])


def test_cli_ping_calls_client(monkeypatch, capsys, config_file):
    config_file.write_text(json.dumps({"endpoint": "https://cfg", "api_key": "cfg-key"}))
    calls = {}

    class _Client:
        def __init__(self, endpoint, api_key):
            calls["endpoint"] = endpoint
            calls["api_key"] = api_key

        def ping(self):
            calls["ping"] = True
            return {"status": "pong"}

    monkeypatch.setattr(cli, "ValidinClient", _Client)
    exit_code = cli.main(["ping"])

    assert exit_code == 0
    assert calls["endpoint"] == "https://cfg"
    assert calls["api_key"] == "cfg-key"
    assert calls["ping"] is True
    payload = json.loads(_strip_ansi(capsys.readouterr().out.strip()))
    assert payload == {"status": "pong"}


def test_cli_enrich_calls_get_reputation(monkeypatch, capsys, config_file):
    config_file.write_text(json.dumps({"endpoint": "https://cfg", "api_key": "cfg"}))
    calls = {}

    class _Client:
        def __init__(self, endpoint, api_key):
            calls["endpoint"] = endpoint
            calls["api_key"] = api_key

        def get_reputation(self, indicator, **kwargs):
            calls["indicator"] = indicator
            calls["kwargs"] = kwargs
            return DummyResponse({"value": indicator})

    monkeypatch.setattr(cli, "ValidinClient", _Client)

    exit_code = cli.main(["enrich", "validin.com", "--indicator-type", "domain"])
    assert exit_code == 0
    payload = json.loads(_strip_ansi(capsys.readouterr().out.strip()))
    assert payload["value"] == "validin.com"
    assert calls["kwargs"]["indicator_type"] == "domain"


def test_cli_enrich_human_output(monkeypatch, capsys, config_file):
    config_file.write_text(json.dumps({"endpoint": "https://cfg", "api_key": "cfg"}))

    class _Client:
        def __init__(self, *args, **kwargs):
            pass

        def get_reputation(self, indicator, **kwargs):
            return Domain(
                value=indicator,
                annotations=[
                    Annotation(
                        risk_category="malicious",
                        title="Phishing infrastructure",
                        value="phishing",
                        description="Known phishing host",
                    )
                ],
            )

    monkeypatch.setattr(cli, "ValidinClient", _Client)
    monkeypatch.setattr(cli, "_supports_color", lambda: False)

    exit_code = cli.main(["-H", "enrich", "validin.com"])
    assert exit_code == 0
    out = capsys.readouterr().out
    assert "Validin Enrichment" in out
    assert "Indicator: validin.com" in out
    assert "[malicious]" in out
    assert "Phishing infrastructure" in out


def test_cli_setup_view_prints_config(monkeypatch, capsys, config_file):
    config_file.write_text(json.dumps({"api_key": "cfg", "endpoint": "https://api"}))
    exit_code = cli.main(["setup", "view"])

    assert exit_code == 0
    output = capsys.readouterr().out
    assert f"# {config_file}" in output
    assert '"api_key": "cfg"' in _strip_ansi(output)


def test_cli_time_format_epoch_serializes_datetimes(monkeypatch, capsys, config_file):
    config_file.write_text(json.dumps({"api_key": "cfg", "time_format": "epoch"}))
    observed = datetime(2020, 1, 1, tzinfo=timezone.utc)
    payload = {"observed": observed}
    _patch_client(monkeypatch, payload)

    exit_code = cli.main(["search", "dns", "validin.com"])

    assert exit_code == 0
    out = capsys.readouterr().out.strip()
    data = json.loads(_strip_ansi(out))
    assert data["observed"] == int(observed.timestamp())


def test_cli_setup_update_requires_option(monkeypatch, config_file):
    with pytest.raises(SystemExit):
        cli.main(["setup", "update"])


def test_cli_profile_usage(monkeypatch, capsys, config_file):
    config_file.write_text(json.dumps({"api_key": "cfg", "endpoint": "https://cfg"}))

    class _Client:
        def __init__(self, endpoint, api_key):
            self.endpoint = endpoint
            self.api_key = api_key

        def profile_usage(self):
            return {"totals": {"requests": 5}}

    monkeypatch.setattr(cli, "ValidinClient", _Client)
    exit_code = cli.main(["profile-usage"])

    assert exit_code == 0
    payload = json.loads(_strip_ansi(capsys.readouterr().out.strip()))
    assert payload["totals"]["requests"] == 5


def test_cli_profile_usage_human(monkeypatch, capsys, config_file):
    config_file.write_text(json.dumps({"api_key": "cfg", "endpoint": "https://cfg"}))

    class _Client:
        def __init__(self, endpoint, api_key):
            pass

        def profile_usage(self):
            return {
                "total_usage": {"daily": 5, "monthly": 50},
                "remaining": {"daily": 10, "next_daily_reset": 1},
                "usage": {
                    "20240101": {
                        "yara-live/foo": 3,
                        "yara-retro/bar": 2,
                        "alerts": 4,
                        "zero": 0,
                    }
                },
            }

    monkeypatch.setattr(cli, "ValidinClient", _Client)
    monkeypatch.setattr(cli, "_supports_color", lambda: False)

    exit_code = cli.main(["-H", "profile-usage"])
    assert exit_code == 0
    out = capsys.readouterr().out
    assert "Validin Usage" in out
    assert "Total Usage" in out
    assert "Daily Usage" in out
    assert "Live YARA Rules: 3" in out
    assert "YARA Retrohunting: 2" in out
    assert "Alerts: 4" in out
    assert "zero" not in out


def test_cli_live_scan_start(monkeypatch, capsys, config_file):
    config_file.write_text(json.dumps({"api_key": "cfg", "endpoint": "https://cfg"}))
    calls = {}

    class _Client:
        def __init__(self, endpoint, api_key):
            calls["endpoint"] = endpoint
            calls["api_key"] = api_key

        def start_live_scan(self, **kwargs):
            calls["kwargs"] = kwargs
            return {"scan_id": "abc123"}

    monkeypatch.setattr(cli, "ValidinClient", _Client)

    exit_code = cli.main(
        [
            "live-scan",
            "start",
            "https://example.com/path",
            "--refer",
            "https://referrer",
            "--user-agent",
            "ExampleAgent/1.0",
            "--countries",
            "us,de",
            "sg",
        ]
    )

    assert exit_code == 0
    kwargs = calls["kwargs"]
    assert kwargs["find"] == "https://example.com/path"
    assert kwargs["refer"] == "https://referrer"
    assert kwargs["user_agent"] == "ExampleAgent/1.0"
    assert kwargs["countries"] == ["US", "DE", "SG"]
    payload = json.loads(_strip_ansi(capsys.readouterr().out.strip()))
    assert payload["scan_id"] == "abc123"


def test_cli_live_scan_results(monkeypatch, capsys, config_file):
    config_file.write_text(json.dumps({"api_key": "cfg", "endpoint": "https://cfg"}))
    calls = {}

    class _Client:
        def __init__(self, endpoint, api_key):
            pass

        def get_live_scan_results(self, scan_id):
            calls["scan_id"] = scan_id
            return {"status": "running", "scan_id": scan_id}

    monkeypatch.setattr(cli, "ValidinClient", _Client)

    exit_code = cli.main(["live-scan", "results", "scan-42"])

    assert exit_code == 0
    assert calls["scan_id"] == "scan-42"
    payload = json.loads(_strip_ansi(capsys.readouterr().out.strip()))
    assert payload["scan_id"] == "scan-42"


def test_cli_live_scan_crawl(monkeypatch, capsys, config_file):
    config_file.write_text(json.dumps({"api_key": "cfg", "endpoint": "https://cfg"}))
    calls = {}

    class _Client:
        def __init__(self, endpoint, api_key):
            pass

        def get_live_scan_crawl(self, scan_id):
            calls["scan_id"] = scan_id
            return {"crawl": {"status": "ok"}, "scan_id": scan_id}

    monkeypatch.setattr(cli, "ValidinClient", _Client)

    exit_code = cli.main(["live-scan", "crawl", "scan-42"])

    assert exit_code == 0
    assert calls["scan_id"] == "scan-42"
    payload = json.loads(_strip_ansi(capsys.readouterr().out.strip()))
    assert payload["crawl"]["status"] == "ok"


def test_cli_no_command_prints_usage(capsys):
    exit_code = cli.main([])
    assert exit_code == 0
    out = capsys.readouterr().out
    assert "Validin CLI." in out
    assert "Usage: validin [OPTIONS] COMMAND [ARGS]..." in out
ANSI_RE = re.compile(r"\x1b\[[0-9;]*m")


def _strip_ansi(value: str) -> str:
    return ANSI_RE.sub("", value)

def test_cli_dns_search_list_mode(monkeypatch, capsys, config_file):
    config_file.write_text(json.dumps({"api_key": "cfg", "endpoint": "https://cfg"}))

    class _Client:
        def __init__(self, *args):
            pass

        def get_dns_history(self, *args, **kwargs):
            from validin.response import ValidinResponse
            from validin.dns_record import DNSRecord

            record = DNSRecord(category="A", value="sub.validin.com")
            return ValidinResponse(
                query_key="validin.com",
                query_opts={},
                status="ok",
                records={"A": (record,)},
            )

    monkeypatch.setattr(cli, "ValidinClient", _Client)
    exit_code = cli.main(["search", "dns", "validin.com", "--list"])
    assert exit_code == 0
    out = capsys.readouterr().out.strip()
    assert out == "sub.validin.com"
