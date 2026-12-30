import json
from datetime import UTC, datetime, timedelta

import pytest

from fakes.aws import (
    ACCESS_KEY,
    ENV,
    NO_PROFILE,
    SECRET_KEY,
    SESSION_TOKEN,
    SIGNED_OUT,
    FakeAwsCli,
    aws_runner,
    exported,
)
from libre_devops_helpers.aws.credentials import (
    CachingCredentials,
    CliCredentials,
    Credentials,
    EnvironmentCredentials,
    credentials_for,
)
from libre_devops_helpers.aws.process import SIGN_IN_HINT, AwsCliError
from libre_devops_helpers.core.errors import AuthError

NOW = datetime(2026, 12, 30, 12, 0, tzinfo=UTC)


def cli(reply: object, profile: str | None = None):
    text = reply if isinstance(reply, str) else json.dumps(reply)
    runner, fake = aws_runner(lambda args: (0, text, ""))
    return CliCredentials(runner, profile), fake


def test_no_part_of_a_credential_is_in_its_repr():
    shown = repr(Credentials(ACCESS_KEY, SECRET_KEY, SESSION_TOKEN, NOW))
    assert ACCESS_KEY not in shown
    assert SECRET_KEY not in shown
    assert SESSION_TOKEN not in shown
    assert "2026" in shown


def test_keys_that_do_not_expire_never_expire():
    assert not Credentials(ACCESS_KEY, SECRET_KEY).expires_within(timedelta(days=9999), now=NOW)
    soon = Credentials(ACCESS_KEY, SECRET_KEY, SESSION_TOKEN, NOW + timedelta(minutes=4))
    assert soon.expires_within(timedelta(minutes=5), now=NOW)
    assert not soon.expires_within(timedelta(minutes=3), now=NOW)


def test_the_environment_gives_its_access_key_and_a_token_when_it_has_one():
    assert not EnvironmentCredentials.available({})
    assert not EnvironmentCredentials.available({"AWS_ACCESS_KEY_ID": ACCESS_KEY})
    assert not EnvironmentCredentials.available({**ENV, "AWS_SECRET_ACCESS_KEY": " "})
    plain = EnvironmentCredentials(ENV).get()
    assert (plain.access_key_id, plain.secret_access_key) == (ACCESS_KEY, SECRET_KEY)
    assert (plain.session_token, plain.expires_on) == ("", None)
    temporary = EnvironmentCredentials({**ENV, "AWS_SESSION_TOKEN": SESSION_TOKEN}).get()
    assert temporary.session_token == SESSION_TOKEN
    with pytest.raises(AuthError, match="no AWS access key") as caught:
        EnvironmentCredentials({}).get()
    assert caught.value.hint == SIGN_IN_HINT


def test_the_aws_cli_gives_what_it_is_signed_in_with():
    source, fake = cli(exported())
    found = source.get()
    assert (found.access_key_id, found.secret_access_key) == (ACCESS_KEY, SECRET_KEY)
    assert found.session_token == SESSION_TOKEN
    assert found.expires_on is not None
    assert found.expires_on.tzinfo is not None
    assert fake.calls == [["configure", "export-credentials", "--format", "process"]]
    # It runs on the same network as everything else, so an SSO renewal gets out.
    assert fake.kwargs[0]["env"]["REQUESTS_CA_BUNDLE"]


def test_a_named_profile_is_the_one_asked_for():
    source, fake = cli(exported(), "audit")
    source.get()
    assert fake.calls[0][-2:] == ["--profile", "audit"]


def test_access_keys_that_do_not_expire_have_no_expiry_and_no_token():
    found = cli(exported(token="", lasts=None))[0].get()
    assert (found.session_token, found.expires_on) == ("", None)


@pytest.mark.parametrize(
    ("text", "expected"),
    [
        ("2026-12-30T15:05:38+00:00", datetime(2026, 12, 30, 15, 5, 38, tzinfo=UTC)),
        ("2026-12-30T15:05:38Z", datetime(2026, 12, 30, 15, 5, 38, tzinfo=UTC)),
        ("2026-12-30T16:05:38+01:00", datetime(2026, 12, 30, 15, 5, 38, tzinfo=UTC)),
        ("2026-12-30T15:05:38", datetime(2026, 12, 30, 15, 5, 38, tzinfo=UTC)),
    ],
    ids=["offset", "zulu", "another-zone", "no-zone"],
)
def test_an_expiry_is_read_as_utc_however_it_is_written(text, expected):
    found = cli({**exported(), "Expiration": text})[0].get()
    assert found.expires_on == expected


@pytest.mark.parametrize(
    ("reply", "message"),
    [
        ("not json", "did not return JSON"),
        ("[1, 2]", "did not return JSON"),
        ({"Version": 1}, "returned no access key"),
        ({**exported(), "SecretAccessKey": ""}, "returned no access key"),
        ({**exported(), "Expiration": "next week"}, "returned no usable expiry"),
    ],
    ids=["text", "list", "empty", "no-secret", "bad-expiry"],
)
def test_a_reply_that_cannot_be_used_is_an_error_without_the_keys_in_it(reply, message):
    with pytest.raises(AwsCliError, match=message) as caught:
        cli(reply)[0].get()
    assert SECRET_KEY not in str(caught.value)


def test_a_sign_in_that_has_run_out_says_how_to_sign_in_again():
    runner, _fake = aws_runner(lambda args: (253, "", SIGNED_OUT))
    with pytest.raises(AuthError, match="the AWS CLI is not signed in for profile audit") as caught:
        CliCredentials(runner, "audit").get()
    assert caught.value.hint == SIGN_IN_HINT
    with pytest.raises(AuthError, match=r"the AWS CLI is not signed in$"):
        CliCredentials(runner).get()


def test_any_other_failure_of_the_aws_cli_is_its_own_error():
    runner, _fake = aws_runner(lambda args: (255, "", NO_PROFILE.format(name="audit")))
    with pytest.raises(AwsCliError, match="could not be found") as caught:
        CliCredentials(runner, "audit").get()
    assert "no profile called audit" in (caught.value.hint or "")


class Counting:
    """A source that counts how often it is asked, each answer lasting ``lasts``."""

    def __init__(self, clock: list[datetime], lasts: timedelta | None) -> None:
        self.clock = clock
        self.lasts = lasts
        self.asked = 0

    def get(self) -> Credentials:
        self.asked += 1
        expires = self.clock[0] + self.lasts if self.lasts else None
        return Credentials(f"KEY{self.asked}", SECRET_KEY, SESSION_TOKEN, expires)


def test_credentials_are_asked_for_once_until_they_are_close_to_expiry():
    clock = [NOW]
    source = Counting(clock, timedelta(hours=1))
    caching = CachingCredentials(source, now=lambda: clock[0])
    assert caching.get().access_key_id == "KEY1"
    clock[0] = NOW + timedelta(minutes=54)
    assert caching.get().access_key_id == "KEY1"
    clock[0] = NOW + timedelta(minutes=56)
    assert caching.get().access_key_id == "KEY2"
    assert source.asked == 2


def test_keys_that_do_not_expire_are_asked_for_once_and_refresh_drops_them():
    clock = [NOW]
    source = Counting(clock, None)
    caching = CachingCredentials(source, now=lambda: clock[0])
    clock[0] = NOW + timedelta(days=400)
    assert [caching.get().access_key_id, caching.get().access_key_id] == ["KEY1", "KEY1"]
    caching.refresh()
    assert caching.get().access_key_id == "KEY2"


def test_credentials_are_chosen_as_the_aws_cli_would_choose_them():
    state = FakeAwsCli({"default": None, "audit": None})
    runner, fake = aws_runner(state)
    # The environment's access key, with no profile named: the AWS CLI is not asked.
    assert credentials_for(None, ENV, runner).get().session_token == ""
    assert fake.calls == []
    # A named profile wins over the environment's key.
    assert credentials_for("audit", ENV, runner).get().session_token == SESSION_TOKEN
    assert fake.calls[-1][-2:] == ["--profile", "audit"]
    # Neither: the AWS CLI's own choice.
    assert credentials_for(None, {}, runner).get().session_token == SESSION_TOKEN
    assert "--profile" not in fake.calls[-1]
