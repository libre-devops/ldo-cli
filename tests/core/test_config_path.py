import os
import sys
from pathlib import Path

import pytest

from fakes.commands import own_config
from fakes.shared_cases import cases, ids
from libre_devops_helpers.core import config_path
from libre_devops_helpers.core.config_path import (
    default_config_path,
    on_a_windows_drive,
    own_config_path,
    require_own_config,
)
from libre_devops_helpers.core.errors import ConfigError

MOUNTS = [case for case in cases("secret-command") if case["kind"] == "mount"]
ON_WINDOWS = sys.platform == "win32"


@pytest.fixture
def config(monkeypatch, tmp_path):
    return own_config(monkeypatch, tmp_path / "home", "")


def test_default_config_path_prefers_the_environment_variable(monkeypatch, config, tmp_path):
    assert default_config_path() == config
    monkeypatch.setenv("LDO_CONFIG", str(tmp_path / "custom.toml"))
    assert default_config_path() == tmp_path / "custom.toml"
    assert own_config_path() == config  # whatever the variable says


@pytest.mark.skipif(ON_WINDOWS, reason="XDG applies to Linux and macOS")
def test_the_usual_place_without_xdg_config_home_is_in_your_home_folder(monkeypatch):
    monkeypatch.delenv("XDG_CONFIG_HOME", raising=False)
    monkeypatch.setenv("HOME", "/home/ana")
    assert own_config_path() == Path("/home/ana/.config/ldo/config.toml")


def test_a_program_is_run_from_your_own_config_file_and_no_other(config, tmp_path):
    require_own_config(config, "password_command")
    other = tmp_path / "config.toml"
    other.write_text("", encoding="utf-8")
    for path in (other, tmp_path / "missing.toml"):
        with pytest.raises(ConfigError) as raised:
            require_own_config(path, "password_command")
        assert "password_command is only run from your own config file" in str(raised.value)
        assert str(path) in str(raised.value)
        assert str(config) in raised.value.hint


def test_a_config_file_given_by_another_name_of_your_own_is_still_yours(
    config, tmp_path, monkeypatch
):
    monkeypatch.chdir(config.parent)
    require_own_config(Path("config.toml"), "password_command")
    if not ON_WINDOWS:  # making links needs privileges there
        link = tmp_path / "link.toml"
        link.symlink_to(config)
        require_own_config(link, "password_command")


@pytest.mark.skipif(ON_WINDOWS, reason="Windows keeps the folder it is in to your account")
class TestWhoCanChangeIt:
    def refused(self, config):
        with pytest.raises(ConfigError) as raised:
            require_own_config(config, "token_command")
        return raised.value

    @pytest.mark.parametrize("mode", [0o602, 0o622, 0o666, 0o777], ids=oct)
    def test_everyone(self, config, mode):
        config.chmod(mode)
        error = self.refused(config)
        assert str(error) == f"token_command is not run, because other accounts can change {config}"
        assert error.hint == f"let only yourself write to it: chmod go-w {config}"
        config.chmod(mode & 0o755)  # as the hint says to
        require_own_config(config, "token_command")

    @pytest.mark.parametrize("mode", [0o400, 0o600, 0o644, 0o755], ids=oct)
    def test_only_you(self, config, mode):
        config.chmod(mode)
        require_own_config(config, "token_command")

    @pytest.mark.parametrize(
        ("name", "members", "is_yours"),
        [
            ("ana", [], True),
            ("ana", ["ana"], True),
            ("ana", ["ana", "ben"], False),
            ("staff", [], False),
            (None, [], False),
        ],
    )
    def test_a_group(self, config, monkeypatch, name, members, is_yours):
        import grp
        import pwd
        from types import SimpleNamespace

        def group(number):
            assert number == config.stat().st_gid
            if name is None:
                raise KeyError(number)
            return SimpleNamespace(gr_name=name, gr_mem=members)

        monkeypatch.setattr(grp, "getgrgid", group)
        monkeypatch.setattr(pwd, "getpwuid", lambda number: SimpleNamespace(pw_name="ana"))
        config.chmod(0o664)
        if is_yours:
            require_own_config(config, "token_command")
        else:
            assert "other accounts can change" in str(self.refused(config))

    def test_its_owner(self, config, monkeypatch):
        owner = config.stat().st_uid
        monkeypatch.setattr(os, "getuid", lambda: owner + 1)
        if owner == 0:  # a file of root's is as good as your own
            require_own_config(config, "token_command")
        else:
            assert "belongs to another account" in str(self.refused(config))

    def test_a_space_in_its_path_is_quoted_in_the_command_to_paste(self, monkeypatch, tmp_path):
        config = own_config(monkeypatch, tmp_path / "my home", "")
        config.chmod(0o666)
        assert self.refused(config).hint.endswith(f"chmod go-w '{config}'")

    def test_windows_does_when_wsl_sees_it_on_a_windows_drive(self, config, monkeypatch, tmp_path):
        config.chmod(0o777)
        mounts = tmp_path / "mounts"
        mounts.write_text(f"C:\\134 {tmp_path} 9p rw,aname=drvfs;path=C:\\ 0 0\n", encoding="utf-8")
        seen = on_a_windows_drive
        monkeypatch.setattr(config_path, "on_a_windows_drive", lambda path: seen(path, mounts))
        require_own_config(config, "token_command")


@pytest.mark.skipif(ON_WINDOWS, reason="only Linux says what is mounted")
@pytest.mark.parametrize("case", MOUNTS, ids=ids(MOUNTS))
def test_a_windows_drive_is_known_from_wsl(case, tmp_path):
    mounts = tmp_path / "mounts"
    mounts.write_text(case["mounts"], encoding="utf-8")
    assert on_a_windows_drive(Path(case["path"]), mounts) is case["windows"]
    assert on_a_windows_drive(Path(case["path"]), tmp_path / "missing") is False
