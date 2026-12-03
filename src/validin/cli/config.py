"""Config file loading, saving, and settings resolution for the Validin CLI."""

from __future__ import annotations

import json
import os
import tempfile
from typing import Any, Optional

from validin._config import get_config_path, load_config, resolve_connection

OUTPUT_FORMATS = ("table", "json", "jsonl", "csv", "list")


def output_format(config: dict[str, Any]) -> str:
    value = config.get("output_format")
    return value if value in OUTPUT_FORMATS else "table"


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

    return {
        **resolve_connection(api_key, endpoint, file_cfg),
        "output_format": output_format(file_cfg),
        "config_path": str(get_config_path()),
    }
