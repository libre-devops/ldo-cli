import pytest

from fakes.clock import FakeClock
from fakes.gcp import ENV, TOKEN, FakeGcloud, gcloud_runner, no_gcloud
from libre_devops_helpers.core.errors import AuthError
from libre_devops_helpers.gcp.process import SIGN_IN_HINT, GcloudError
from libre_devops_helpers.gcp.tokens import (
    REUSE_SECONDS,
    TOKEN_ENV,
    CachingToken,
    EnvironmentToken,
    GcloudToken,
    token_for,
)


def test_the_environment_gives_the_token_a_pipeline_set():
    assert EnvironmentToken(ENV)() == TOKEN
    assert EnvironmentToken(ENV).available
    # Terraform's variable first, then gcloud's own.
    both = {TOKEN_ENV[1]: "second", TOKEN_ENV[0]: " first "}
    assert EnvironmentToken(both)() == "first"
    assert EnvironmentToken({TOKEN_ENV[1]: "second"})() == "second"


def test_an_environment_with_no_token_says_how_to_get_one():
    empty = EnvironmentToken({TOKEN_ENV[0]: "  "})
    assert not empty.available
    with pytest.raises(AuthError, match="holds no Google access token") as caught:
        empty()
    assert "GOOGLE_OAUTH_ACCESS_TOKEN" in caught.value.hint
    assert "gcloud auth login" in caught.value.hint


def test_gcloud_is_asked_for_the_token_of_its_active_configuration_or_a_named_one():
    runner, fake = gcloud_runner(FakeGcloud({"default": None, "audit": None}))
    assert GcloudToken(runner)() == TOKEN
    assert GcloudToken(runner, "audit")() == TOKEN
    assert fake.calls == [
        ["auth", "print-access-token"],
        ["auth", "print-access-token", "--configuration", "audit"],
    ]


def test_a_gcloud_that_is_signed_out_says_how_to_sign_in():
    runner, _fake = gcloud_runner(FakeGcloud(signed_in=False))
    with pytest.raises(AuthError, match=r"gcloud is not signed in$") as caught:
        GcloudToken(runner)()
    assert caught.value.hint == SIGN_IN_HINT
    with pytest.raises(AuthError, match=r"not signed in in the configuration default$"):
        GcloudToken(runner, "default")()


def test_a_configuration_gcloud_does_not_have_is_said_and_not_a_sign_in_that_ran_out():
    runner, _fake = gcloud_runner(FakeGcloud())
    with pytest.raises(GcloudError) as caught:
        GcloudToken(runner, "audit")()
    assert "no configuration called audit" in (caught.value.hint or "")


def test_any_other_failure_of_gcloud_is_its_own_error():
    runner, _fake = gcloud_runner(lambda args: (2, "", "ERROR: gcloud crashed (TypeError)\n"))
    with pytest.raises(GcloudError, match="gcloud crashed") as caught:
        GcloudToken(runner)()
    assert not isinstance(caught.value, AuthError)


def test_a_gcloud_that_prints_nothing_gave_no_token():
    runner, _fake = gcloud_runner(lambda args: (0, "\n", ""))
    with pytest.raises(AuthError, match="gcloud gave no access token"):
        GcloudToken(runner)()


def test_a_token_is_never_shown_by_what_holds_it():
    held = CachingToken(EnvironmentToken(ENV))
    held()
    for thing in (held, EnvironmentToken(ENV), GcloudToken(gcloud_runner(FakeGcloud())[0])):
        assert TOKEN not in repr(thing)


def test_a_token_is_reused_for_a_while_and_then_asked_for_again():
    clock = FakeClock()
    given = iter(["one", "two", "three"])
    held = CachingToken(lambda: next(given), now=clock)
    assert (held(), held()) == ("one", "one")
    clock.sleep(REUSE_SECONDS - 1)
    assert held() == "one"
    clock.sleep(1)
    assert held() == "two"
    # An API that answers 401 has it dropped, so that the next request asks again.
    held.refresh()
    assert held() == "three"


def test_where_a_token_comes_from():
    runner, fake = gcloud_runner(FakeGcloud({"default": None, "audit": None}))
    # The environment's, when it holds one and no configuration is named.
    assert token_for(None, ENV, gcloud_runner(no_gcloud)[0])() == TOKEN
    # gcloud's, for a configuration that is named, whatever the environment holds.
    assert token_for("audit", {TOKEN_ENV[0]: "other"}, runner)() == TOKEN
    assert token_for(None, {}, runner)() == TOKEN
    assert [call[2:] for call in fake.calls] == [["--configuration", "audit"], []]


def test_a_missing_gcloud_matters_only_when_it_is_needed():
    # No runner is made, so no gcloud is looked for, when the environment holds the token.
    assert token_for(None, ENV)() == TOKEN
