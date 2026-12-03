"""Connection settings shared by the Python client and the CLI."""

from __future__ import annotations

import json
import os
from pathlib import Path
from typing import Any, Optional

DEFAULT_BASE_URL = "https://app.validin.com"
ENV_API_KEY = "VALIDIN_API_KEY"
ENV_ENDPOINT = "VALIDIN_BASE_URL"


def get_config_path() -> Path:
    return Path.home() / ".validin" / "config.json"


def load_config() -> dict[str, Any]:
    path = get_config_path()
    try:
        with path.open() as f:
            data = json.load(f)
    except (ValueError, OSError):
        return {}
    return data if isinstance(data, dict) else {}


def resolve_connection(api_key: Optional[str], endpoint: Optional[str],
                       config: Optional[dict[str, Any]] = None) -> dict[str, Any]:
    env_key = os.environ.get(ENV_API_KEY)
    env_endpoint = os.environ.get(ENV_ENDPOINT)
    if config is None:
        config = {} if (api_key or env_key) and (endpoint or env_endpoint) else load_config()

    def pick(argument, env_value, field, default=None):
        for source, value in (("flag", argument), ("env", env_value),
                              ("config", config.get(field)), ("default", default)):
            if isinstance(value, str) and value:
                return value, source
        return None, None

    key, key_source = pick(api_key, env_key, "api_key")
    url, url_source = pick(endpoint, env_endpoint, "endpoint", DEFAULT_BASE_URL)
    return {"api_key": key, "base_url": url, "api_key_source": key_source, "endpoint_source": url_source}
