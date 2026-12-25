"""Where the config file is, and whether it is your own.

A setting such as ``password_command`` starts a program, so it is taken only from the config
file in its usual place: one given with ``--config`` or ``LDO_CONFIG`` may be somebody else's.
"""

from __future__ import annotations

import os
import re
import shlex
import stat
import sys
from pathlib import Path

from libre_devops_helpers.core import brand
from libre_devops_helpers.core.errors import ConfigError

# What Linux has mounted, and what WSL calls a Windows drive in it.
_MOUNTS = Path("/proc/self/mounts")
_WINDOWS_DRIVE = "drvfs"


def default_config_path() -> Path:
    """Where the config file lives when no explicit path is given."""
    override = os.environ.get(brand.CONFIG_ENV)
    return Path(override).expanduser() if override else own_config_path()


def own_config_path() -> Path:
    """The config file's usual place, whatever ``LDO_CONFIG`` says."""
    if sys.platform == "win32":
        base = Path(os.environ.get("APPDATA") or Path.home() / "AppData" / "Roaming")
    else:
        base = Path(os.environ.get("XDG_CONFIG_HOME") or Path.home() / ".config")
    return base / brand.CONFIG_DIR / "config.toml"


def require_own_config(path: Path, setting: str) -> None:
    """A ConfigError unless the config file at ``path`` may start a program, as its ``setting``
    asks: it is the one in the usual place, and no other account can change it, which ssh asks
    of its config file too."""
    own = own_config_path()
    if not _same_file(path, own):
        raise ConfigError(
            f"{setting} is only run from your own config file, and {path} is another",
            hint=f"put the profile in {own}, or give the secret in an environment variable",
        )
    if sys.platform == "win32":  # it is in a folder that Windows keeps to your account
        return
    details = path.stat()
    if details.st_uid not in (0, os.getuid()):
        raise ConfigError(
            f"{setting} is not run, because {path} belongs to another account",
            hint="use a config file of your own, or give the secret in an environment variable",
        )
    if _others_can_change(details) and not on_a_windows_drive(path):
        raise ConfigError(
            f"{setting} is not run, because other accounts can change {path}",
            hint=f"let only yourself write to it: chmod go-w {shlex.quote(str(path))}",
        )


def _same_file(path: Path, other: Path) -> bool:
    try:
        return os.path.samefile(path, other)
    except OSError:  # one of them is not there
        return False


def _others_can_change(details: os.stat_result) -> bool:
    if details.st_mode & stat.S_IWOTH:
        return True
    return bool(details.st_mode & stat.S_IWGRP) and not _is_own_group(details.st_gid)


def _is_own_group(number: int) -> bool:
    """Whether a group is the one that Linux makes for each person, with their name and nobody
    else in it. A new file of theirs is writable by it on Ubuntu, among others."""
    import grp  # neither is there on Windows
    import pwd

    try:
        group, me = grp.getgrgid(number), pwd.getpwuid(os.getuid()).pw_name
    except KeyError:  # one of them has no name
        return False
    return group.gr_name == me and set(group.gr_mem) <= {me}


def on_a_windows_drive(path: Path, mounts: Path = _MOUNTS) -> bool:
    """Whether ``path`` is on a Windows drive seen from WSL. There every file looks open to
    everyone, and ``chmod`` changes nothing: it is Windows that says who can write to it."""
    try:
        lines = mounts.read_text("utf-8", "replace").splitlines()
    except OSError:
        return False
    place = path.resolve()
    nearest, windows = "", False
    for line in lines:
        device, folder, details = line.split(" ", 2)
        # A space in a folder's name is written in octal here, as \040.
        folder = re.sub(r"\\([0-7]{3})", lambda code: chr(int(code[1], 8)), folder)
        # A later mount on the same folder hides an earlier one.
        if place.is_relative_to(folder) and len(folder) >= len(nearest):
            nearest, windows = folder, _WINDOWS_DRIVE in f"{device} {details}"
    return windows
