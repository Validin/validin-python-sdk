"""Config file loading, saving, and settings resolution for the Validin CLI."""

from __future__ import annotations

import json
import os
import tempfile
from pathlib import Path
from typing import Any, Optional

_DEFAULT_ENDPOINT = "https://app.validin.com"

# Same variable names the SDK's Client reads, so one environment serves both.
ENV_API_KEY = "VALIDIN_API_KEY"
ENV_ENDPOINT = "VALIDIN_BASE_URL"


def get_config_path() -> Path:
    return Path.home() / ".validin" / "config.json"


def load_config() -> dict[str, Any]:
    path = get_config_path()
    if not path.exists():
        return {}
    try:
        with path.open() as f:
            data = json.load(f)
    except (json.JSONDecodeError, OSError):
        return {}
    return data if isinstance(data, dict) else {}


def save_config(data: dict[str, Any]) -> None:
    path = get_config_path()
    # The config holds the API key: the file is 0600 and its directory 0700.
    # mkdir's mode only applies on creation, so tighten an existing directory too.
    path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    os.chmod(path.parent, 0o700)
    fd, tmp = tempfile.mkstemp(dir=path.parent, prefix=".config_tmp")
    try:
        os.chmod(tmp, 0o600)  # explicit; os.replace keeps this mode on the final file
        with os.fdopen(fd, "w") as f:
            json.dump(data, f, indent=2)
            f.write("\n")
        os.replace(tmp, path)
    except Exception:
        try:
            os.unlink(tmp)
        except OSError:
            pass
        raise


def resolve_settings(
    api_key: Optional[str] = None,
    endpoint: Optional[str] = None,
) -> dict[str, Any]:
    """Resolve settings with priority: flags > environment > config file > defaults.

    ``api_key_source`` / ``endpoint_source`` record where each value came from
    (``flag``, ``env``, ``config``, ``default`` or ``None``) so ``validin ping``
    can say which one is in effect.
    """
    file_cfg = load_config()

    def pick(flag_value, env_name, cfg_name, default=None):
        for source, value in (
            ("flag", flag_value),
            ("env", os.environ.get(env_name)),
            ("config", file_cfg.get(cfg_name)),
            ("default", default),
        ):
            if value:
                return value, source
        return None, None

    key, key_source = pick(api_key, ENV_API_KEY, "api_key")
    base_url, endpoint_source = pick(endpoint, ENV_ENDPOINT, "endpoint", _DEFAULT_ENDPOINT)
    return {
        "api_key": key,
        "api_key_source": key_source,
        "base_url": base_url,
        "endpoint_source": endpoint_source,
        "config_path": str(get_config_path()),
    }
