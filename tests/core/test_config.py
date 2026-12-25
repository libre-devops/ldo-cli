from pathlib import Path

import pytest

from fakes.shared_cases import cases, ids
from libre_devops_helpers.core.config import load_config_file, parse_config_file, secret_command
from libre_devops_helpers.core.errors import ConfigError, ConfigNotFoundError

PATH = Path("config.toml")
SETTINGS = [case for case in cases("secret-command") if case["kind"] == "setting"]


def test_known_sections_and_ca_bundle_are_accepted():
    file = parse_config_file(
        {"ca_bundle": "~/certs/ca.pem", "microsoft": {"profiles": {}}},
        PATH,
        sections=["microsoft"],
    )
    assert file.ca_bundle is not None
    assert file.ca_bundle.name == "ca.pem"
    assert file.section("microsoft") == {"profiles": {}}
    assert file.section("servicenow") is None


def test_an_unknown_top_level_key_is_a_typo_when_sections_are_known():
    with pytest.raises(ConfigError, match="unknown key"):
        parse_config_file({"microsfot": {}}, PATH, sections=["microsoft"])
    # A library caller that only knows its own vendor skips the check.
    assert parse_config_file({"microsfot": {}}, PATH).section("microsfot") == {}


def test_a_section_must_be_a_table():
    with pytest.raises(ConfigError, match="must be a table"):
        parse_config_file({"microsoft": "yes"}, PATH).section("microsoft")


def test_load_reports_a_missing_file_and_bad_toml(tmp_path):
    with pytest.raises(ConfigNotFoundError) as caught:
        load_config_file(tmp_path / "absent.toml")
    assert "ldo config init" in (caught.value.hint or "")
    bad = tmp_path / "bad.toml"
    bad.write_text("[microsoft\n", encoding="utf-8")
    with pytest.raises(ConfigError, match="not valid TOML"):
        load_config_file(bad)


@pytest.mark.parametrize("case", SETTINGS, ids=ids(SETTINGS))
def test_a_command_is_a_list_of_words_and_never_text_for_a_shell(case):
    data = {"token_command": case["value"]}
    if case["valid"]:
        command = secret_command(data, "token_command", "here", PATH)
        assert (command.setting, command.words) == ("token_command", tuple(case["value"]))
        assert command.config == PATH
        return
    with pytest.raises(ConfigError) as raised:
        secret_command(data, "token_command", "here", PATH)
    assert str(raised.value).startswith("here: token_command must be a list")


def test_what_cannot_be_a_command_may_be_the_secret_so_it_is_not_repeated():
    assert secret_command({}, "token_command", "here", PATH) is None
    with pytest.raises(ConfigError) as raised:
        secret_command({"token_command": "hunter2"}, "token_command", "here", PATH)
    assert "hunter2" not in f"{raised.value} {raised.value.hint}"
    command = secret_command({"token_command": ["hunter2"]}, "token_command", "here", PATH)
    assert "hunter2" not in repr(command)


def test_a_secret_is_in_the_keychain_or_from_a_command_and_not_both():
    both = {"token_command": ["op"], "token_keychain": "jira"}
    with pytest.raises(ConfigError, match="set token_keychain or token_command, not both"):
        secret_command(both, "token_command", "here", PATH)


def test_the_network_settings_are_read_from_the_top_level(tmp_path):
    file = parse_config_file(
        {"proxy": "127.0.0.1:3129", "no_proxy": ".corp.example, localhost", "ca_bundle": "c.pem"},
        tmp_path / "config.toml",
        sections=["microsoft"],
    )
    settings = file.network_settings()
    assert settings.proxy == "http://127.0.0.1:3129"
    assert settings.no_proxy == (".corp.example", "localhost")
    assert settings.ca_bundle is not None


@pytest.mark.parametrize(
    ("data", "message"),
    [
        ({"proxy": 3128}, "proxy must be a string"),
        ({"proxy": "socks5://x:1"}, "is not a proxy address"),
        ({"no_proxy": 7}, "comma-separated string or a list"),
    ],
)
def test_bad_network_settings_are_refused(tmp_path, data, message):
    with pytest.raises(ConfigError, match=message):
        parse_config_file(data, tmp_path / "config.toml", sections=["microsoft"])
