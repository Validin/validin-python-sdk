"""First-run setup: collect, verify, and save the API key and endpoint."""

from __future__ import annotations

import getpass
from typing import Any, Optional, Tuple

import requests

from validin.cli import term
from validin._config import DEFAULT_BASE_URL, get_config_path, load_config
from validin.cli.config import OUTPUT_FORMATS, output_format, save_config
from validin.errors import ApiError

_VERIFY_PATH = "api/profile/usage"

_RETRY = "Re-enter API key"
_CHANGE_ENDPOINT = "Change endpoint"
_SAVE_ANYWAY = "Save without verifying"
_CANCEL = "Cancel"


def verify_credentials(api_key: str, endpoint: str) -> Tuple[bool, str]:
    """Make an authenticated request; return (ok, human-readable reason)."""
    from validin.client import Client

    client = Client(api_key=api_key, base_url=endpoint, timeout=15.0)
    try:
        client._get(_VERIFY_PATH)
    except ApiError as e:
        if e.status_code in (401, 403):
            return False, "API key was rejected by the server."
        if e.status_code == 404:
            return False, "Endpoint responded, but doesn't look like a Validin API."
        if e.status_code == 429:
            return False, "Rate limited while verifying. Try again shortly."
        return False, f"API error {e.status_code}."
    except requests.ConnectionError:
        return False, f"Could not connect to {endpoint}."
    except requests.Timeout:
        return False, f"Timed out connecting to {endpoint}."
    except ValueError:
        return False, "Endpoint returned a non-JSON response."
    return True, "Connected."


def _ask_key(current: Optional[str]) -> str:
    """getpass hides input and keeps the key out of shell history."""
    while True:
        label = f"API key {term.dim('[' + term.mask_key(current) + ']')}" if current else "API key"
        key = getpass.getpass(f"{label}: ").strip()
        if key:
            return key
        if current:
            return current
        print(f"{term.WARN} An API key is required. You can find it in your Validin account settings.")


def run_setup(intro: bool = True) -> Optional[dict[str, Any]]:
    """Interactive setup. Returns the saved config, or None if the user cancelled."""
    cfg = load_config()

    if intro:
        print()
        print(term.bold("Welcome to Validin"))
        print(term.dim("Let's connect your account. Press Enter to keep a value in brackets."))
    print()

    key = _ask_key(cfg.get("api_key"))
    endpoint = term.prompt("API endpoint", cfg.get("endpoint") or DEFAULT_BASE_URL)

    while True:
        with term.Spinner(f"Verifying credentials against {endpoint}"):
            ok, reason = verify_credentials(key, endpoint)

        if ok:
            print(f"{term.CHECK} {reason}")
            break

        print(f"{term.CROSS} {reason}")
        print()
        choice = term.select("What next?", [_RETRY, _CHANGE_ENDPOINT, _SAVE_ANYWAY, _CANCEL])
        print()
        if choice == _RETRY:
            key = _ask_key(None)
        elif choice == _CHANGE_ENDPOINT:
            endpoint = term.prompt("API endpoint", endpoint)
        elif choice == _SAVE_ANYWAY:
            break
        else:
            print(term.dim("Setup cancelled; nothing was saved."))
            return None

    cfg["api_key"] = key
    cfg["endpoint"] = endpoint
    cfg["output_format"] = term.select("Default output format", OUTPUT_FORMATS, current=output_format(cfg))
    save_config(cfg)
    print(f"{term.CHECK} Saved to {term.dim(str(get_config_path()))}")
    offer_completion()
    return cfg


def offer_completion() -> None:
    """Offer tab completion for the user's shell; refresh it if already installed.

    Never fails setup: the credentials are saved by the time this runs.
    """
    from validin.cli import completion

    shell = completion.detect_shell()
    if shell is None:
        return
    target = completion.plan(shell)
    already = target.is_installed()
    if not already:
        print()
        answer = term.prompt(f"Enable tab completion for {shell}?", "Y")
        if answer.strip().lower() not in ("y", "yes"):
            print(term.dim("Skipped. Run `validin setup` again to enable it later."))
            return
    try:
        target = completion.install(shell)
    except OSError as exc:
        print(f"{term.WARN} Couldn't set up tab completion: {exc}")
        print(term.dim("Try again later with: validin setup"))
        return
    if not already:
        print(f"{term.CHECK} Tab completion enabled. {term.dim(completion.activation_hint(target))}")
