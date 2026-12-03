"""Shell completion for bash, zsh and fish.

``validin setup`` installs a small shell script (see ``install``). That script
asks ``validin __complete`` for candidates on every <TAB>; ``__complete`` walks
the real argparse tree, so completions always match the installed version
(new commands, options and ``choices`` appear without regenerating anything).

Protocol: ``validin __complete [--shell S] -- WORD... CURRENT`` prints one
candidate per line as ``value<TAB>description``. No output means "nothing
specific here", and every shell script falls back to file names, which is
what positional FILE / '-' arguments want.
"""

from __future__ import annotations

import argparse
import os
import sys
from dataclasses import dataclass
from pathlib import Path
from typing import List, Optional, Sequence, TextIO, Tuple

SHELLS = ("bash", "zsh", "fish")

Candidate = Tuple[str, str]


# -- installing -----------------------------------------------------------------

_MARKER = "# validin tab completion"


def detect_shell(environ=None) -> Optional[str]:
    """bash / zsh / fish from $SHELL, or None when it's something else."""
    name = os.path.basename((environ if environ is not None else os.environ).get("SHELL", ""))
    return name if name in SHELLS else None


@dataclass
class InstallPlan:
    shell: str
    script_path: Path
    rc_path: Optional[Path]  # None for fish: it autoloads from its completions dir

    @property
    def rc_line(self) -> str:
        return f'[ -f "{self.script_path}" ] && . "{self.script_path}"  {_MARKER}'

    def is_installed(self) -> bool:
        if self.rc_path is None:
            return self.script_path.exists()
        try:
            return _MARKER in self.rc_path.read_text(encoding="utf-8")
        except OSError:
            return False


def plan(shell: str, environ=None) -> InstallPlan:
    env = environ if environ is not None else os.environ
    home = Path(env.get("HOME") or Path.home())
    if shell == "fish":
        config = Path(env.get("XDG_CONFIG_HOME") or home / ".config")
        return InstallPlan(shell, config / "fish" / "completions" / "validin.fish", None)
    rc = Path(env.get("ZDOTDIR") or home) / ".zshrc" if shell == "zsh" else home / ".bashrc"
    return InstallPlan(shell, home / ".validin" / f"completion.{shell}", rc)


def install(shell: str, environ=None) -> InstallPlan:
    """Write the script and hook it into the shell's rc file. Idempotent; rerun to refresh."""
    target = plan(shell, environ)
    # ~/.validin also holds the API key (config.json): create it private, as save_config does.
    private = target.rc_path is not None
    target.script_path.parent.mkdir(mode=0o700 if private else 0o777, parents=True, exist_ok=True)
    target.script_path.write_text(SCRIPTS[shell], encoding="utf-8")
    if target.rc_path is not None and not target.is_installed():
        existing = target.rc_path.read_text(encoding="utf-8") if target.rc_path.exists() else ""
        sep = "" if not existing or existing.endswith("\n") else "\n"
        with target.rc_path.open("a", encoding="utf-8") as f:
            f.write(f"{sep}{target.rc_line}\n")
    return target


def activation_hint(target: InstallPlan) -> str:
    if target.rc_path is None:
        return "Open a new fish shell to use it."
    return f"Open a new shell, or run: source {target.rc_path}"


# -- candidates -----------------------------------------------------------------

def _subparsers(parser: argparse.ArgumentParser) -> Optional[argparse._SubParsersAction]:
    for action in parser._actions:
        if isinstance(action, argparse._SubParsersAction):
            return action
    return None


def _short(text: Optional[str]) -> str:
    text = " ".join((text or "").split())
    if text == argparse.SUPPRESS:
        return ""
    return text if len(text) <= 70 else text[:69] + "…"


def _subcommand_candidates(sub: argparse._SubParsersAction) -> List[Candidate]:
    helps = {a.dest: a.help for a in sub._choices_actions}
    out = []
    for name, parser in sub.choices.items():
        out.append((name, _short(helps.get(name) or parser.description)))
    return out


def _option_candidates(parser: argparse.ArgumentParser) -> List[Candidate]:
    out = []
    for action in parser._actions:
        if action.help == argparse.SUPPRESS:
            continue
        for flag in action.option_strings:
            if flag.startswith("--") or len(action.option_strings) == 1:
                out.append((flag, _short(action.help)))
    return out


def candidates(words: Sequence[str], current: str,
               parser: Optional[argparse.ArgumentParser] = None) -> List[Candidate]:
    """What can follow ``validin WORDS...`` when the word being typed is ``current``."""
    if parser is None:
        from validin.cli.main import build_parser
        parser = build_parser()

    pending: Optional[argparse.Action] = None  # an option still waiting for its value
    for word in words:
        if pending is not None:
            if word != "=":  # bash splits `--output=json` into `--output`, `=`, `json`
                pending = None
            continue
        if word.startswith("-"):
            flag = word.split("=", 1)[0]
            action = parser._option_string_actions.get(flag)
            if action is not None and action.nargs != 0 and "=" not in word:
                pending = action
            continue
        sub = _subparsers(parser)
        if sub is not None and word in sub.choices:
            parser = sub.choices[word]

    # `--output=js<TAB>`: complete the value inline.
    if current.startswith("--") and "=" in current:
        flag, prefix = current.split("=", 1)
        action = parser._option_string_actions.get(flag)
        if action is None or not action.choices:
            return []
        return [(f"{flag}={c}", "") for c in action.choices if str(c).startswith(prefix)]

    if pending is not None:
        return [(str(c), "") for c in (pending.choices or []) if str(c).startswith(current)]

    if current.startswith("-"):
        found = _option_candidates(parser)
    else:
        sub = _subparsers(parser)
        found = _subcommand_candidates(sub) if sub is not None else []
    return [(value, desc) for value, desc in found if value.startswith(current)]


def _format(found: Sequence[Candidate], shell: str) -> List[str]:
    lines = []
    for value, desc in found:
        if shell == "bash":
            lines.append(value.replace(" ", "\\ "))  # bash shows no descriptions
        elif shell == "zsh":
            lines.append(value.replace(":", "\\:") + (f":{desc}" if desc else ""))
        else:
            lines.append(value + (f"\t{desc}" if desc else ""))
    return lines


def run_complete(argv: Sequence[str], out: TextIO = None) -> int:
    """``validin __complete [--shell S] -- WORD... CURRENT``; never fails loudly."""
    out = out or sys.stdout
    argv = list(argv)
    shell = "fish"
    if len(argv) >= 2 and argv[0] == "--shell":
        shell, argv = argv[1], argv[2:]
    if argv[:1] == ["--"]:
        argv = argv[1:]
    words, current = (argv[:-1], argv[-1]) if argv else ([], "")
    try:
        found = candidates(words, current)
    except Exception:  # pragma: no cover - a broken completion must never spew tracebacks
        return 0
    for line in _format(found, shell):
        out.write(line + "\n")
    return 0


# -- scripts --------------------------------------------------------------------

_BASH = r"""# validin bash completion
_validin_complete() {
    local cur="${COMP_WORDS[COMP_CWORD]}"
    local IFS=$'\n'
    COMPREPLY=($(validin __complete --shell bash -- "${COMP_WORDS[@]:1:COMP_CWORD-1}" "$cur" 2>/dev/null))
}
complete -o default -o bashdefault -F _validin_complete validin
"""

_ZSH = r"""#compdef validin
# validin zsh completion
_validin() {
    local -a cands
    cands=("${(@f)$(validin __complete --shell zsh -- "${(@)words[2,CURRENT-1]}" "${words[CURRENT]}" 2>/dev/null)}")
    cands=(${cands:#})
    if (( ${#cands} )); then
        _describe -t validin 'validin' cands
    else
        _files
    fi
}
if (( ! $+functions[compdef] )); then
    autoload -Uz compinit && compinit
fi
compdef _validin validin
"""

_FISH = r"""# validin fish completion
function __validin_complete
    set -l tokens (commandline -opc)
    validin __complete --shell fish -- $tokens[2..-1] (commandline -ct) 2>/dev/null
end
complete -c validin -f -a '(__validin_complete)'
complete -c validin -n 'not count (__validin_complete) >/dev/null' -F
"""

SCRIPTS = {"bash": _BASH, "zsh": _ZSH, "fish": _FISH}
