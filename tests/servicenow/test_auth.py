import json
import re

import pytest

from fakes.commands import printing, python
from fakes.http import fake_session, form_body
from fakes.keychain import FakeKeychain
from fakes.servicenow import (
    CLIENT_ID,
    CLIENT_SECRET,
    INSTANCE,
    PASSWORD,
    PUBLIC_CLIENT_ID,
    REDIRECT,
    USERNAME,
    FakeInstance,
)
from libre_devops_helpers.core.errors import AuthError, ReauthRequired
from libre_devops_helpers.core.secret_command import SecretCommand
from libre_devops_helpers.core.token_store import FileStore, MemoryStore
from libre_devops_helpers.servicenow.auth import (
    BasicCredential,
    OAuthApp,
    OAuthCredential,
    credential_for,
    sign_out,
)
from libre_devops_helpers.servicenow.config import (
    SDK_CLIENT_ID,
    SDK_REDIRECT_URI,
    SDK_ROLE,
    Profile,
)

KEY = "servicenow|dev12345.service-now.com|client|dev"


def oauth(instance, *, sign_in="password", secret=CLIENT_SECRET, store=None, ask=None, **options):
    session, _ = fake_session(instance)
    notices: list[str] = []
    credential = OAuthCredential(
        OAuthApp(INSTANCE, CLIENT_ID, secret, REDIRECT),
        key=KEY,
        sign_in=sign_in,
        username=USERNAME,
        store=store or MemoryStore(),
        ask=ask,
        session=session,
        notify=notices.append,
        has_browser=lambda: False,
        **options,
    )
    return credential, notices


def test_basic_encodes_the_username_and_password_and_hides_them():
    credential = BasicCredential("ana", "p4ss")
    assert credential.authorization() == "YW5hOnA0c3M="
    assert "p4ss" not in repr(credential)
    with pytest.raises(AuthError, match="needs a password"):
        BasicCredential("ana", "")


def test_the_password_grant_signs_in_once_then_the_kept_refresh_token_serves():
    instance = FakeInstance()
    store = MemoryStore()
    first, _ = oauth(instance, store=store, password=lambda: PASSWORD)
    token = first.get_token()
    assert token.token in instance.access
    assert token.resource == INSTANCE
    # A new credential, as the next command makes: no password needed now.
    later, _ = oauth(instance, store=store)
    assert later.get_token().token in instance.access
    assert instance.grants == ["password", "refresh_token"]
    kept = json.loads(store.load(KEY))
    assert set(kept) == {"refresh_token"}  # the secret came from the environment


def test_without_a_kept_sign_in_or_a_password_it_says_how_to_sign_in():
    credential, _ = oauth(FakeInstance(), sign_in_hint="run ldo snow sign-in")
    with pytest.raises(ReauthRequired, match="no password") as caught:
        credential.get_token()
    assert caught.value.hint == "run ldo snow sign-in"


def test_a_password_can_be_asked_for_hidden():
    instance = FakeInstance()
    asked: list[tuple[str, bool]] = []

    def ask(question, secret):
        asked.append((question, secret))
        return PASSWORD

    credential, _ = oauth(instance, ask=ask)
    credential.get_token()
    assert asked == [(f"ServiceNow password for {USERNAME}", True)]


def test_a_client_secret_typed_in_is_kept_with_the_sign_in(tmp_path):
    instance = FakeInstance()
    store = FileStore(tmp_path / "refresh-tokens.json")

    def answer(question, secret):
        return CLIENT_SECRET if "Client secret" in question else PASSWORD

    credential, _ = oauth(instance, secret=None, store=store, ask=answer)
    credential.get_token()
    assert json.loads(store.load(KEY))["client_secret"] == CLIENT_SECRET
    # The next command needs neither the secret nor the password.
    later, _ = oauth(instance, secret=None, store=store)
    assert later.get_token().token in instance.access


def test_a_refused_refresh_token_is_forgotten_and_it_signs_in_again():
    instance = FakeInstance()
    store = MemoryStore()
    store.save(KEY, json.dumps({"refresh_token": "revoked"}))
    credential, notices = oauth(instance, store=store, password=lambda: PASSWORD)
    assert credential.get_token().token in instance.access
    assert instance.grants == ["refresh_token", "password"]
    assert any("refused" in notice for notice in notices)


def test_a_kept_sign_in_is_not_forgotten_for_want_of_the_client_secret():
    # As in a scheduled run without the variable that holds it: nothing was refused.
    instance = FakeInstance()
    store = MemoryStore()
    store.save(KEY, json.dumps({"refresh_token": "kept"}))
    credential, notices = oauth(instance, secret=None, store=store)
    with pytest.raises(ReauthRequired, match="no client secret"):
        credential.get_token()
    assert json.loads(store.load(KEY)) == {"refresh_token": "kept"}
    assert notices == []
    assert instance.grants == []


def test_an_application_never_shows_its_secret():
    assert CLIENT_SECRET not in repr(OAuthApp(INSTANCE, CLIENT_ID, CLIENT_SECRET, REDIRECT))


def test_the_browser_sign_in_uses_pkce_and_the_pasted_address():
    instance = FakeInstance()
    notices: list[str] = []

    def paste(question, secret):
        url = re.search(r"https://\S+/oauth_auth\.do\?\S+", notices[-1]).group(0)
        return instance.approve(url)

    session, adapter = fake_session(instance)
    credential = OAuthCredential(
        OAuthApp(INSTANCE, CLIENT_ID, CLIENT_SECRET, REDIRECT),
        key=KEY,
        sign_in="browser",
        ask=paste,
        session=session,
        notify=notices.append,
        has_browser=lambda: False,
    )
    assert credential.get_token().token in instance.access
    exchange = form_body(adapter.requests[-1])
    assert exchange["grant_type"] == "authorization_code"
    assert exchange["redirect_uri"] == REDIRECT
    assert "code_verifier" in exchange
    assert "paste it here" in notices[-1]


def test_a_browser_sign_in_with_the_wrong_address_or_a_refusal_fails():
    instance = FakeInstance()
    replies = iter([f"{REDIRECT}?code=abc&state=forged"])
    credential, _ = oauth(instance, sign_in="browser", ask=lambda q, s: next(replies))
    with pytest.raises(AuthError, match="state does not match"):
        credential.get_token()
    notices: list[str] = []

    def deny(question, secret):
        url = re.search(r"https://\S+/oauth_auth\.do\?\S+", notices[-1]).group(0)
        return instance.approve(url, deny=True)

    session, _ = fake_session(instance)
    refused = OAuthCredential(
        OAuthApp(INSTANCE, CLIENT_ID, CLIENT_SECRET, REDIRECT),
        key=KEY,
        ask=deny,
        session=session,
        notify=notices.append,
        has_browser=lambda: False,
    )
    with pytest.raises(AuthError, match="access_denied"):
        refused.get_token()


def test_a_browser_sign_in_with_nobody_to_paste_says_how_to_sign_in():
    credential, _ = oauth(FakeInstance(), sign_in="browser")
    with pytest.raises(ReauthRequired, match="needs a browser"):
        credential.get_token()


def test_a_wrong_client_secret_or_password_is_explained():
    credential, _ = oauth(FakeInstance(), secret="wrong", password=lambda: PASSWORD)
    with pytest.raises(AuthError) as caught:
        credential.get_token()
    assert "client id and secret" in (caught.value.hint or "")
    credential, _ = oauth(FakeInstance(), password=lambda: "wrong")
    with pytest.raises(AuthError) as caught:
        credential.get_token()
    assert "username and password" in (caught.value.hint or "")


def test_sign_in_ignores_the_kept_one_and_sign_out_forgets_it():
    instance = FakeInstance()
    store = MemoryStore()
    credential, _ = oauth(instance, store=store, password=lambda: PASSWORD)
    credential.get_token()
    credential.sign_in()
    assert instance.grants == ["password", "password"]
    assert credential.has_kept_sign_in()
    assert credential.sign_out() is True
    assert not credential.has_kept_sign_in()
    assert "p4ss" not in repr(credential)


def profile(**overrides) -> Profile:
    return Profile("dev", INSTANCE, **overrides)


def test_the_factory_reads_secrets_from_the_environment(tmp_path):
    environ = {"SNOW_INSTANCE_PASSWORD": PASSWORD, "SNOW_CLIENT_SECRET": CLIENT_SECRET}
    basic = credential_for(profile(auth="basic", username="ana"), environ=environ)
    assert isinstance(basic, BasicCredential)
    oauth_credential = credential_for(
        profile(client_id=CLIENT_ID), environ=environ, store=MemoryStore()
    )
    assert isinstance(oauth_credential, OAuthCredential)
    assert oauth_credential.app.client_secret == CLIENT_SECRET
    assert oauth_credential.key == f"servicenow|dev12345.service-now.com|{CLIENT_ID}|dev"
    from_env = credential_for(
        profile(), environ={"SNOW_CLIENT_ID": "env-client"}, store=MemoryStore()
    )
    assert from_env.app.client_id == "env-client"


@pytest.mark.parametrize(
    ("overrides", "environ", "message"),
    [
        ({"auth": "basic"}, {"SNOW_INSTANCE_PASSWORD": "x"}, "has no username"),
        ({"auth": "basic", "username": "ana"}, {}, "needs a password"),
        ({}, {}, "has no OAuth client id"),
        ({"sign_in": "browser"}, {}, 'Or sign_in = "sdk"'),
        ({"client_id": "c", "sign_in": "password"}, {}, "has no username"),
    ],
)
def test_the_factory_says_what_is_missing(overrides, environ, message):
    with pytest.raises(AuthError) as caught:
        credential_for(profile(**overrides), environ=environ, store=MemoryStore())
    assert message in f"{caught.value} {caught.value.hint}"


class LockedStore(MemoryStore):
    """A store whose reading or writing fails, as a locked keychain's does."""

    def __init__(self, reading: bool, writing: bool) -> None:
        super().__init__()
        self.reading, self.writing = reading, writing

    def load(self, key):
        if self.reading:
            raise AuthError("the keychain is locked", hint="unlock it")
        return super().load(key)

    def save(self, key, value):
        if self.writing:
            raise AuthError("the keychain is locked", hint="unlock it")
        super().save(key, value)


@pytest.mark.parametrize(
    ("store", "said"),
    [
        (
            LockedStore(reading=True, writing=False),
            "The kept ServiceNow sign-in cannot be used, so this one is for this command alone",
        ),
        (
            LockedStore(reading=False, writing=True),
            "The ServiceNow sign-in could not be kept for the next command",
        ),
    ],
)
def test_a_store_that_fails_is_reported_once_and_the_sign_in_still_works(store, said):
    credential, notices = oauth(FakeInstance(), store=store, password=lambda: PASSWORD)
    kept = json.dumps({"refresh_token": "as it was"})
    MemoryStore.save(store, credential.key, kept)
    assert credential.sign_in().token
    assert notices == [f"{said}: the keychain is locked. To fix it: unlock it"]
    # What was there is left alone, and is not passed off as this sign-in.
    assert MemoryStore.load(store, credential.key) == kept
    assert not credential.has_kept_sign_in()


@pytest.mark.parametrize(
    "kept", ["not json", json.dumps(["a list"]), json.dumps({"refresh_token": 5})]
)
def test_a_damaged_kept_sign_in_is_treated_as_none(kept):
    store = MemoryStore()
    store.save(KEY, kept)
    credential, _ = oauth(FakeInstance(), store=store, password=lambda: PASSWORD)
    assert not credential.has_kept_sign_in()
    assert credential.get_token().token


def test_a_token_response_without_a_token_is_an_error():
    instance = FakeInstance()
    original = instance._token

    def no_token(form):
        status, body = original(form)
        body.pop("access_token", None)
        return status, body

    instance._token = no_token
    credential, _ = oauth(instance, password=lambda: PASSWORD)
    with pytest.raises(AuthError, match="no access_token"):
        credential.get_token()


def test_the_credential_needs_a_client_id_and_a_username_for_the_password_grant():
    with pytest.raises(AuthError, match="client id"):
        OAuthCredential(OAuthApp(INSTANCE, "", CLIENT_SECRET, REDIRECT), key=KEY)
    with pytest.raises(AuthError, match="needs a username"):
        OAuthCredential(
            OAuthApp(INSTANCE, CLIENT_ID, CLIENT_SECRET, REDIRECT), key=KEY, sign_in="password"
        )


# Signing in through the ServiceNow SDK's application, and public clients --------------


def link_in(notices: list[str]) -> str:
    return re.search(r"https://\S+/oauth_auth\.do\?\S+", notices[-1]).group(0)


def signing_in(instance, overrides, answer, environ=None, store=None):
    """A credential for ``profile(**overrides)``, whose person answers with ``answer``."""
    session, adapter = fake_session(instance)
    notices: list[str] = []
    asked: list[tuple[str, bool]] = []

    def ask(question, secret):
        asked.append((question, secret))
        return answer(link_in(notices))

    credential = credential_for(
        profile(**overrides),
        environ=environ or {},
        store=store or MemoryStore(),
        ask=ask,
        session=session,
        notify=notices.append,
        has_browser=lambda: False,
    )
    return credential, adapter, notices, asked


def test_the_sdk_sign_in_uses_the_instances_own_application_and_the_shown_code():
    instance = FakeInstance()
    store = MemoryStore()
    # A client id and secret in the environment are for another profile: never sent.
    environ = {"SNOW_CLIENT_ID": "stale", "SNOW_CLIENT_SECRET": "stale"}
    credential, adapter, notices, asked = signing_in(
        instance, {"sign_in": "sdk"}, instance.shown_code, environ, store
    )
    assert credential.get_token().token in instance.access
    link = instance.authorised[-1]
    assert (link["client_id"], link["redirect_uri"], link["scope"]) == (
        SDK_CLIENT_ID,
        SDK_REDIRECT_URI,
        "",
    )
    exchange = form_body(adapter.requests[-1])
    assert exchange["client_id"] == SDK_CLIENT_ID
    assert exchange["redirect_uri"] == SDK_REDIRECT_URI
    assert "client_secret" not in exchange
    assert asked == [("The code the page shows", True)]
    assert SDK_ROLE in notices[-1]
    assert credential.key == f"servicenow|dev12345.service-now.com|{SDK_CLIENT_ID}|dev"
    assert "client_secret" not in json.loads(store.load(credential.key))
    # The kept sign-in refreshes without a secret, and without asking.
    again, adapter, _, asked = signing_in(
        instance, {"sign_in": "sdk"}, instance.shown_code, None, store
    )
    assert again.get_token().token in instance.access
    assert instance.grants[-1] == "refresh_token"
    assert "client_secret" not in form_body(adapter.requests[-1])
    assert asked == []


def test_the_sdk_sign_in_also_takes_the_pages_whole_address():
    instance = FakeInstance()
    credential, *_ = signing_in(instance, {"sign_in": "sdk"}, instance.approve)
    assert credential.get_token().token in instance.access


@pytest.mark.parametrize(
    ("answer", "message"),
    [
        (lambda link: "not a code at all", "not the code from the sign-in page"),
        (lambda link: f"{SDK_REDIRECT_URI}?code=abcdefgh&state=forged", "state does not match"),
        (lambda link: f"{SDK_REDIRECT_URI}?error=access_denied", "sign-in failed: access_denied"),
        (lambda link: "abcdefgh1234", "invalid_grant"),
    ],
    ids=["garbage", "forged", "refused", "unknown-code"],
)
def test_a_bad_paste_into_the_sdk_sign_in_fails(answer, message):
    credential, *_ = signing_in(FakeInstance(), {"sign_in": "sdk"}, answer)
    with pytest.raises(AuthError, match=message):
        credential.get_token()


def test_a_bad_paste_says_which_role_the_page_needs():
    credential, *_ = signing_in(FakeInstance(), {"sign_in": "sdk"}, lambda link: "no code")
    with pytest.raises(AuthError) as caught:
        credential.get_token()
    assert SDK_ROLE in (caught.value.hint or "")


def test_an_instance_without_the_sdk_application_is_explained():
    instance = FakeInstance()
    instance.sdk_active = False
    credential, *_ = signing_in(instance, {"sign_in": "sdk"}, instance.shown_code)
    with pytest.raises(AuthError) as caught:
        credential.get_token()
    assert "no active ServiceNow SDK application" in (caught.value.hint or "")


def test_a_public_client_signs_in_without_a_secret():
    instance = FakeInstance()
    store = MemoryStore()
    overrides = {"client_id": PUBLIC_CLIENT_ID, "public_client": True}
    environ = {"SNOW_CLIENT_SECRET": "for-another-profile"}
    credential, adapter, _, asked = signing_in(
        instance, overrides, instance.approve, environ, store
    )
    assert credential.app.client_secret is None
    assert credential.get_token().token in instance.access
    assert "client_secret" not in form_body(adapter.requests[-1])
    assert asked == [("The address you landed on", False)]
    assert "client_secret" not in json.loads(store.load(credential.key))


def test_a_public_client_the_instance_does_not_know_is_explained():
    instance = FakeInstance()
    # CLIENT_ID is a confidential entry, so without its secret the instance refuses it.
    overrides = {"client_id": CLIENT_ID, "public_client": True}
    credential, *_ = signing_in(instance, overrides, instance.approve)
    with pytest.raises(AuthError) as caught:
        credential.get_token()
    assert "is a public client" in (caught.value.hint or "")


@pytest.mark.parametrize(
    ("overrides", "answer"),
    [
        ({"sign_in": "sdk"}, "shown_code"),
        ({"client_id": PUBLIC_CLIENT_ID, "public_client": True}, "approve"),
    ],
    ids=["sdk", "browser"],
)
def test_the_link_opens_in_a_browser_when_there_is_one(overrides, answer):
    instance = FakeInstance()
    session, _ = fake_session(instance)
    opened: list[str] = []
    credential = credential_for(
        profile(**overrides),
        environ={},
        store=MemoryStore(),
        ask=lambda question, secret: getattr(instance, answer)(opened[-1]),
        session=session,
        notify=lambda message: None,
        has_browser=lambda: True,
        open_browser=opened.append,
    )
    assert credential.get_token().token in instance.access
    assert len(opened) == 1
    assert "/oauth_auth.do?" in opened[0]


def test_the_factory_reads_secrets_a_profile_names_from_the_keychain():
    keychain = FakeKeychain({"snow-dev": PASSWORD, "snow-app": CLIENT_SECRET})
    basic = Profile("dev", INSTANCE, username=USERNAME, auth="basic", password_keychain="snow-dev")
    sent = credential_for(basic, environ={}, keychain=lambda: keychain)
    assert sent.authorization() == BasicCredential(USERNAME, PASSWORD).authorization()
    instance = FakeInstance()
    oauth = Profile(
        "dev",
        INSTANCE,
        username=USERNAME,
        client_id=CLIENT_ID,
        sign_in="password",
        password_keychain="snow-dev",
        client_secret_keychain="snow-app",
    )
    credential = credential_for(
        oauth,
        environ={},
        session=fake_session(instance)[0],
        store=MemoryStore(),
        keychain=lambda: keychain,
    )
    assert credential.get_token(INSTANCE, "").token
    assert instance.grants == ["password"]


def test_the_factory_reads_secrets_from_the_commands_a_profile_gives():
    password = SecretCommand("password_command", printing(PASSWORD))
    app = SecretCommand("client_secret_command", printing(CLIENT_SECRET))
    basic = Profile("dev", INSTANCE, username=USERNAME, auth="basic", password_command=password)
    sent = credential_for(basic, environ={})
    assert sent.authorization() == BasicCredential(USERNAME, PASSWORD).authorization()
    instance = FakeInstance()
    oauth = Profile(
        "dev",
        INSTANCE,
        username=USERNAME,
        client_id=CLIENT_ID,
        sign_in="password",
        password_command=password,
        client_secret_command=app,
    )
    credential = credential_for(
        oauth, environ={}, session=fake_session(instance)[0], store=MemoryStore()
    )
    assert credential.get_token(INSTANCE, "").token
    assert instance.grants == ["password"]


def test_the_password_command_is_not_run_while_the_kept_sign_in_serves(tmp_path):
    ran = tmp_path / "ran"
    words = python(f"open({str(ran)!r}, 'a').write('x'); print({PASSWORD!r})")
    profile = Profile(
        "dev",
        INSTANCE,
        username=USERNAME,
        client_id=CLIENT_ID,
        sign_in="password",
        password_command=SecretCommand("password_command", words),
    )
    instance, store = FakeInstance(), MemoryStore()
    for _ in range(3):  # three commands, one after another
        credential = credential_for(
            profile,
            environ={"SNOW_CLIENT_SECRET": CLIENT_SECRET},
            session=fake_session(instance)[0],
            store=store,
        )
        assert credential.get_token(INSTANCE, "").token
    assert instance.grants == ["password", "refresh_token", "refresh_token"]
    assert ran.read_text(encoding="utf-8") == "x"


def test_signing_out_reads_no_secret():
    stops = SecretCommand("password_command", python("raise SystemExit('it was run')"))
    app = SecretCommand("client_secret_command", stops.words)
    own = Profile(
        "dev", INSTANCE, client_id=CLIENT_ID, password_command=stops, client_secret_command=app
    )
    sdk = Profile("sdk", INSTANCE, sign_in="sdk", public_client=True)
    for profile, client in ((own, CLIENT_ID), (sdk, SDK_CLIENT_ID)):
        store = MemoryStore()
        store.save(f"servicenow|{own.host}|{client}|{profile.name}", '{"refresh_token": "kept"}')
        assert sign_out(profile, environ={}, store=store) is True
        assert sign_out(profile, environ={}, store=store) is False
