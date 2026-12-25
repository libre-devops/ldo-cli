"""Commands that print a secret, run for real, and the config file that may name one."""

import sys
from pathlib import Path

from libre_devops_helpers.core import brand


def python(code: str, *words: str) -> tuple[str, ...]:
    """A command that every system has: this Python, running ``code`` with ``words``."""
    return (sys.executable, "-c", code, *words)


def printing(text: str) -> tuple[str, ...]:
    """A command that prints ``text`` and a line ending."""
    return python("import sys; sys.stdout.buffer.write(sys.argv[1].encode() + b'\\n')", text)


def own_config(monkeypatch, folder: Path, text: str) -> Path:
    """``text`` as your own config file, whose usual place is in ``folder`` for this test."""
    monkeypatch.delenv(brand.CONFIG_ENV, raising=False)
    monkeypatch.setenv("XDG_CONFIG_HOME", str(folder))
    monkeypatch.setenv("APPDATA", str(folder))
    path = folder / brand.CONFIG_DIR / "config.toml"
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text, encoding="utf-8")
    path.chmod(0o600)
    return path
