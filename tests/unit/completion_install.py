#!/usr/bin/env python3
"""Installing shell completion: the scripts, where they go, rc-file hooks, $SHELL detection.

Everything happens under a temporary HOME; paths are printed relative to it as <HOME>.
"""

import os
import stat
import tempfile
from pathlib import Path

from harness import show
from validin.cli import completion


def rel(path, home):
    return None if path is None else "<HOME>/" + str(Path(path).relative_to(home))


def mode(path):
    return oct(stat.S_IMODE(Path(path).stat().st_mode))


def tree(home):
    """Every file and directory under home, with its mode for directories."""
    out = []
    for root, dirs, files in sorted(os.walk(home)):
        dirs.sort()
        for name in dirs:
            out.append(f"{rel(Path(root) / name, home)}/")
        for name in sorted(files):
            out.append(rel(Path(root) / name, home))
    return out


with tempfile.TemporaryDirectory() as tmp:
    os.environ["HOME"] = tmp  # nothing below may reach the real ~
    for var in ("ZDOTDIR", "XDG_CONFIG_HOME", "SHELL"):
        os.environ.pop(var, None)

    print("# the script each shell gets: it calls `validin __complete --shell <shell>` and registers itself")
    for shell in completion.SHELLS:
        print(f"--- {shell} ---")
        print(completion.SCRIPTS[shell], end="")
    print()

    print("# bash: installed twice into an rc file without a trailing newline;")
    print("# existing contents are kept, the hook line is added once, the script is written verbatim")
    home = Path(tmp) / "bash"
    home.mkdir()
    env = {"HOME": str(home)}
    (home / ".bashrc").write_text("alias ll='ls -l'")
    completion.install("bash", env)
    target = completion.install("bash", env)
    print((home / ".bashrc").read_text().replace(str(home), "<HOME>"), end="")
    show("hook lines", (home / ".bashrc").read_text().count("# validin tab completion"))
    show("script is SCRIPTS['bash']",
         (home / ".validin" / "completion.bash").read_text() == completion.SCRIPTS["bash"])
    show("script_path", rel(target.script_path, home))
    show("rc_path", rel(target.rc_path, home))
    show("is_installed", target.is_installed())
    # The same directory later holds the API key, so it must start out private.
    show("<HOME>/.validin mode", mode(home / ".validin"))
    show("activation hint", completion.activation_hint(target).replace(str(home), "<HOME>"))
    print()

    print("# zsh honours $ZDOTDIR for the rc file; the script still goes to ~/.validin")
    home = Path(tmp) / "zsh"
    home.mkdir()
    (home / "zdot").mkdir()
    target = completion.install("zsh", {"HOME": str(home), "ZDOTDIR": str(home / "zdot")})
    show("script_path", rel(target.script_path, home))
    show("rc_path", rel(target.rc_path, home))
    show("is_installed", target.is_installed())
    show("files", tree(home))
    print()

    print("# fish autoloads from $XDG_CONFIG_HOME/fish/completions: no rc file is touched")
    home = Path(tmp) / "fish"
    home.mkdir()
    target = completion.install("fish", {"HOME": str(home), "XDG_CONFIG_HOME": str(home / "cfg")})
    show("script_path", rel(target.script_path, home))
    show("rc_path", target.rc_path)
    show("script exists", target.script_path.exists())
    show("is_installed", target.is_installed())
    show("files", tree(home))
    show("activation hint", completion.activation_hint(target))
    print()

    print("# $SHELL detection: bash, zsh and fish by basename; anything else (or unset) is None")
    for environ in ({"SHELL": "/usr/bin/zsh"}, {"SHELL": "/bin/bash"}, {"SHELL": "/usr/local/bin/fish"},
                    {"SHELL": "/bin/tcsh"}, {}):
        show(f"detect_shell({environ})", completion.detect_shell(environ))
