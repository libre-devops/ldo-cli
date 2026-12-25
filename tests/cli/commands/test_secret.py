import json
import sys
from pathlib import Path
from types import SimpleNamespace

import pytest

from fakes.commands import own_config, printing, python
from fakes.http import routes
from fakes.ids import CLIENT_ID, TENANT
from fakes.keychain import FakeKeychain
from fakes.servicenow import INSTANCE
from fakes.tenant import runner, runtime
from libre_devops_helpers.cli import app
from libre_devops_helpers.cli.commands import secret as secret_commands
from libre_devops_helpers.core.errors import AuthError, ConfigError, InputError, NotFoundError

CONFIG = f"""
[microsoft.profiles.soc-app]
tenant_id = "{TENANT}"
auth = "client-secret"
client_id = "{CLIENT_ID}"
client_secret_keychain = "soc-app"

[microsoft.profiles.me]
tenant_id = "{TENANT}"

[servicenow.profiles.dev]
instance = "{INSTANCE}"
auth = "basic"
username = "ana"
password_keychain = "snow-dev"

[atlassian.profiles.site]
site = "https://example.atlassian.net"
email = "ana@example.com"
token_keychain = "jira"
"""


@pytest.fixture
def config(tmp_path):
    path = tmp_path / "config.toml"
    path.write_text(CONFIG, encoding="utf-8")
    return path


def run(args, keychain, *, config=None, environ=None, stdin=None, ask=None):
    obj = runtime(config, routes({}), environ)
    obj.keychain = lambda: keychain
    obj.interactive = lambda: ask is not None
    if ask is not None:
        obj.ask = ask
    return runner.invoke(app, args, obj=obj, input=stdin)


def test_set_asks_for_the_secret_hidden_and_never_shows_it():
    asked = []

    def ask(question, secret):
        asked.append((question, secret))
        return "p4ss-word"

    keychain = FakeKeychain()
    result = run(["secret", "set", "snow-dev"], keychain, ask=ask)
    assert result.exit_code == 0, result.output
    assert asked == [("Secret to save as snow-dev", True)]
    assert keychain.load("snow-dev") == "p4ss-word"
    assert "Saved snow-dev in the test keychain" in result.stderr
    assert "secret delete snow-dev" in result.stderr
    assert "p4ss-word" not in result.output


def test_set_reads_standard_input_without_the_line_ending():
    keychain = FakeKeychain()
    result = run(["secret", "set", "jira", "--stdin"], keychain, stdin="  a token \r\n")
    assert result.exit_code == 0, result.output
    assert keychain.load("jira") == "  a token "
    assert "starts or ends with a space" in result.stderr
    assert "a token" not in result.output


@pytest.mark.parametrize("piped", ["pässwörd 密\n".encode(), "\ufeffpässwörd 密\r\n".encode()])
def test_set_reads_what_is_piped_in_as_utf_8_whatever_the_systems_encoding(piped):
    keychain = FakeKeychain()
    result = run(["secret", "set", "jira", "--stdin"], keychain, stdin=piped)
    assert result.exit_code == 0, result.output
    assert keychain.load("jira") == "pässwörd 密"


def test_set_refuses_what_ctrl_v_types_where_it_does_not_paste():
    keychain = FakeKeychain()
    result = run(["secret", "set", "jira"], keychain, ask=lambda question, secret: "\x16")
    assert isinstance(result.exception, InputError)
    assert "Ctrl+V" in str(result.exception)
    assert "Shift+Insert" in result.exception.hint
    assert keychain.asked == []
    assert keychain.load("jira") is None


def test_set_refuses_a_typed_secret_that_a_terminal_may_have_cut_short():
    # A pound sign is two bytes, and it is bytes that a terminal counts.
    for typed, saved in (("x" * 999, True), ("x" * 1000, False), ("£" * 500, False)):
        keychain = FakeKeychain()
        result = run(["secret", "set", "jira"], keychain, ask=lambda *asked, said=typed: said)
        assert (keychain.load("jira") == typed) is saved
        if not saved:
            assert isinstance(result.exception, InputError)
            assert "cut it short" in str(result.exception)
            assert "--stdin" in result.exception.hint


def test_set_takes_one_line_ending_off_what_is_piped_in_and_no_more():
    keychain = FakeKeychain()
    run(["secret", "set", "key", "--stdin"], keychain, stdin=b"-----END KEY-----\n\r\n")
    assert keychain.load("key") == "-----END KEY-----\n"


def test_set_does_not_wait_for_a_pipe_on_a_terminal(monkeypatch):
    monkeypatch.setattr(secret_commands.sys, "stdin", SimpleNamespace(isatty=lambda: True))
    with pytest.raises(InputError, match="nothing is piped in"):
        secret_commands._piped()


@pytest.mark.parametrize(
    ("args", "stdin", "why"),
    [
        (["snow-dev"], None, "no terminal"),
        (["snow-dev", "--stdin"], b"p\xe4ss\n", "not UTF-8 text"),
        (["Snow Dev", "--stdin"], "x", "a secret's name is lowercase letters"),
    ],
)
def test_set_refuses_what_it_cannot_save(args, stdin, why):
    keychain = FakeKeychain()
    result = run(["secret", "set", *args], keychain, stdin=stdin)
    assert isinstance(result.exception, InputError)
    assert why in str(result.exception)
    assert keychain.asked == []


def test_set_never_saves_an_empty_secret():
    from fakes.keychain import FakeCredentialManager
    from libre_devops_helpers.core.keychain import WindowsCredentials

    api = FakeCredentialManager()
    result = run(["secret", "set", "jira", "--stdin"], WindowsCredentials(api), stdin="\n")
    assert isinstance(result.exception, InputError)
    assert "the secret is empty" in str(result.exception)
    assert api.kept == {}


def test_get_says_it_is_saved_and_shows_it_only_when_asked_to():
    keychain = FakeKeychain({"snow-dev": "p4ss-word"})
    shown = run(["secret", "get", "snow-dev"], keychain)
    assert shown.exit_code == 0, shown.output
    assert "snow-dev" in shown.stdout
    assert "p4ss-word" not in shown.output
    record = json.loads(run(["secret", "get", "snow-dev", "-o", "json"], keychain).stdout)
    assert record == {"name": "snow-dev", "saved": True, "kept_in": "the test keychain"}
    assert run(["secret", "get", "snow-dev", "--raw"], keychain).stdout_bytes == b"p4ss-word\n"
    accented = FakeKeychain({"snow-dev": "pässwörd 密"})
    raw = run(["secret", "get", "snow-dev", "--raw"], accented)
    assert raw.stdout_bytes == "pässwörd 密\n".encode()


def test_get_of_what_is_not_saved_says_how_to_save_it():
    result = run(["secret", "get", "snow-dev"], FakeKeychain())
    assert isinstance(result.exception, NotFoundError)
    assert "secret set snow-dev" in result.exception.hint


def test_delete_removes_it_and_says_when_there_was_none():
    keychain = FakeKeychain({"snow-dev": "p4ss-word"})
    first = run(["secret", "delete", "snow-dev"], keychain)
    second = run(["secret", "delete", "snow-dev"], keychain)
    assert "Removed snow-dev from the test keychain" in first.stderr
    assert "No secret was saved as snow-dev" in second.stderr
    assert (first.exit_code, second.exit_code) == (0, 0)


def test_list_says_where_each_profiles_secret_comes_from(config):
    keychain = FakeKeychain({"snow-dev": "p4ss-word", "soc-app": "app-secret"})
    environ = {"AZURE_CLIENT_SECRET": "from-the-pipeline"}
    result = run(["secret", "list", "-o", "json"], keychain, config=config, environ=environ)
    assert result.exit_code == 0, result.output
    rows = json.loads(result.stdout)
    assert [(row["name"], row["profile"], row["saved"], row["from"]) for row in rows] == [
        ("soc-app", "soc-app", True, "environment"),
        ("snow-dev", "dev", True, "keychain"),
        ("jira", "site", False, None),
    ]
    assert rows[1]["variable"] == "SNOW_INSTANCE_PASSWORD"
    table = run(["secret", "list"], keychain, config=config, environ=environ)
    assert "servicenow dev" in table.stdout
    assert "nothing" in table.stdout
    for secret in ("p4ss-word", "app-secret", "from-the-pipeline"):
        assert secret not in result.output + table.output


def test_list_still_says_what_the_environment_holds_when_the_keychain_is_out_of_reach(config):
    class Locked(FakeKeychain):
        def load(self, key):
            raise AuthError("cannot read the test keychain: it is locked")

    environ = {"JIRA_TOKEN": "t"}
    result = run(["secret", "list", "-o", "json"], Locked(), config=config, environ=environ)
    assert result.exit_code == 0, result.output
    assert "it is locked" in result.stderr
    rows = {row["name"]: (row["saved"], row["from"]) for row in json.loads(result.stdout)}
    assert rows == {
        "soc-app": (None, None),
        "snow-dev": (None, None),
        "jira": (None, "environment"),
    }


def test_list_without_any_never_opens_the_keychain(tmp_path):
    path = tmp_path / "config.toml"
    path.write_text(f'[microsoft.profiles.me]\ntenant_id = "{TENANT}"\n', encoding="utf-8")
    keychain = FakeKeychain({"snow-dev": "p4ss-word"})
    keychain.asked.clear()
    result = run(["secret", "list"], keychain, config=path)
    assert result.exit_code == 0, result.output
    assert "No profile names a secret" in result.stderr
    assert keychain.asked == []


def test_a_command_uses_the_secret_its_profile_names(config):
    from fakes.servicenow import PASSWORD, FakeInstance

    obj = runtime(config, FakeInstance())
    obj.keychain = lambda: FakeKeychain({"snow-dev": PASSWORD})
    result = runner.invoke(app, ["snow", "whoami", "-p", "dev"], obj=obj)
    assert result.exit_code == 0, result.output
    assert "Ana Analyst" in result.stdout
    obj = runtime(config, FakeInstance())
    obj.keychain = FakeKeychain
    refused = runner.invoke(app, ["snow", "whoami", "-p", "dev"], obj=obj)
    assert isinstance(refused.exception, AuthError)
    assert "no secret is saved as 'snow-dev'" in str(refused.exception)


# Commands that print a secret ----------------------------------------------------------


def with_commands(password, token):
    """A config file whose profiles have a command each, and one that names a kept secret."""
    return f"""
[servicenow.profiles.dev]
instance = "{INSTANCE}"
auth = "basic"
username = "ana"
password_command = {json.dumps(password)}

[servicenow.profiles.prod]
instance = "{INSTANCE}"
auth = "basic"
username = "ana"
password_env = "PROD_PASSWORD"
password_keychain = "snow-prod"

[atlassian.profiles.site]
site = "https://example.atlassian.net"
email = "ana@example.com"
token_command = {json.dumps(token)}
"""


def test_list_shows_the_program_a_command_would_run_without_running_it(monkeypatch, tmp_path):
    ran = tmp_path / "ran"
    words = python(f"open({str(ran)!r}, 'w').close()", "op://Work/ServiceNow")
    config = own_config(monkeypatch, tmp_path, with_commands(words, ["no-such-program", "x"]))
    keychain = FakeKeychain({"snow-prod": "p4ss-word"})
    result = run(["secret", "list", "-o", "json"], keychain, config=config)
    assert result.exit_code == 0, result.output
    rows = json.loads(result.stdout)
    name = Path(sys.executable).name
    keys = ("profile", "setting", "name", "saved", "from", "command")
    assert [tuple(row[key] for key in keys) for row in rows] == [
        ("dev", "password_command", None, None, "command", name),
        ("prod", "password_keychain", "snow-prod", True, "keychain", None),
        ("site", "token_command", None, None, None, None),
    ]
    assert "atlassian site: the program that token_command starts with was not" in result.stderr
    assert "no-such-program" not in result.output  # it may be the secret, put there by mistake
    table = run(["secret", "list"], keychain, config=config)
    dev = next(line for line in table.stdout.splitlines() if "servicenow dev" in line)
    assert dev.split() == [
        "-", "-", "servicenow", "dev", "password_command", "SNOW_INSTANCE_PASSWORD", name,
    ]  # fmt: skip
    assert "nothing" in table.stdout
    assert not ran.exists()
    given = run(
        ["secret", "list", "-o", "json"], keychain, config=config, environ={"JIRA_TOKEN": "t"}
    )
    assert json.loads(given.stdout)[2]["from"] == "environment"


def test_a_command_uses_what_the_profiles_command_prints(monkeypatch, tmp_path):
    from fakes.servicenow import PASSWORD, FakeInstance

    text = with_commands(printing(PASSWORD), ["op"])
    config = own_config(monkeypatch, tmp_path, text)
    whoami = ["snow", "whoami", "-p", "dev"]
    result = runner.invoke(app, whoami, obj=runtime(config, FakeInstance()))
    assert result.exit_code == 0, result.output
    assert "Ana Analyst" in result.stdout
    # The same file somewhere else is not your own, so what it names is not run.
    copy = tmp_path / "copy.toml"
    copy.write_text(text, encoding="utf-8")
    refused = runner.invoke(app, whoami, obj=runtime(copy, FakeInstance()))
    assert isinstance(refused.exception, ConfigError)
    assert "only run from your own config file" in str(refused.exception)
    listed = run(["secret", "list"], FakeKeychain(), config=copy)
    assert listed.exit_code == 0, listed.output
    assert "only run from your own config file" in listed.stderr
