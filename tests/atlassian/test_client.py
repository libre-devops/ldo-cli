import pytest

from fakes.atlassian import EMAIL, ENV, SITE, FakeSite
from fakes.commands import printing
from fakes.http import fake_session
from fakes.keychain import FakeKeychain
from libre_devops_helpers.atlassian import ApiToken, AtlassianServiceClient, Profile, token_for
from libre_devops_helpers.atlassian.client import TOKEN_PAGE
from libre_devops_helpers.core.errors import ApiError, AuthError
from libre_devops_helpers.core.secret_command import SecretCommand

PROFILE = Profile("work", SITE, EMAIL)


def test_the_token_goes_with_the_email_and_is_never_shown():
    credential = token_for(PROFILE, ENV)
    assert "atl-token" not in repr(credential)
    assert repr(credential) == "ApiToken(email='ana@example.com')"
    with pytest.raises(AuthError, match="no Atlassian API token in JIRA_TOKEN") as error:
        token_for(PROFILE, {})
    assert error.value.hint.startswith(f"create one at {TOKEN_PAGE}, then export JIRA_TOKEN=")
    assert "token_keychain" in error.value.hint
    assert "token_command" in error.value.hint
    for email, token in (("", "t"), ("a@example.com", "")):
        with pytest.raises(AuthError):
            ApiToken(email, token)


def test_a_wrong_token_is_refused_with_what_to_check():
    session, _ = fake_session(FakeSite())
    client = AtlassianServiceClient.create(SITE, ApiToken(EMAIL, "wrong"), session=session)
    with pytest.raises(ApiError) as error:
        client.api.get("/rest/api/3/myself")
    assert "Client must be authenticated" in str(error.value)
    assert "email" in error.value.hint
    client.close()


def test_a_profile_makes_a_client_for_its_site():
    session, _ = fake_session(FakeSite())
    with AtlassianServiceClient.for_profile(PROFILE, ENV, session=session) as client:
        assert client.api.get("/rest/api/3/myself")["displayName"] == "Ana"


def test_a_token_can_come_from_the_keychain_the_profile_names():
    profile = Profile("work", SITE, EMAIL, token_keychain="jira")
    keychain = FakeKeychain({"jira": ENV["JIRA_TOKEN"]})
    session, _ = fake_session(FakeSite())
    with AtlassianServiceClient.for_profile(
        profile, {}, session=session, keychain=lambda: keychain
    ) as client:
        assert client.api.get("/rest/api/3/myself")["displayName"] == "Ana"
    with pytest.raises(AuthError, match="no secret is saved as 'jira'"):
        token_for(profile, {}, FakeKeychain)


def test_a_token_can_come_from_the_command_the_profile_gives():
    command = SecretCommand("token_command", printing(f" {ENV['JIRA_TOKEN']} "))
    profile = Profile("work", SITE, EMAIL, token_command=command)
    session, _ = fake_session(FakeSite())
    with AtlassianServiceClient.for_profile(profile, {}, session=session) as client:
        assert client.api.get("/rest/api/3/myself")["displayName"] == "Ana"
