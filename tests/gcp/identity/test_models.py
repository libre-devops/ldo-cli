from fakes.gcp import EMAIL, SCOPES, SERVICE_ACCOUNT, SUBJECT, token_info
from libre_devops_helpers.gcp.identity import SERVICE_ACCOUNT as SERVICE_ACCOUNT_KIND
from libre_devops_helpers.gcp.identity import USER, Caller


def test_a_persons_token_says_who_they_are():
    caller = Caller.from_json(token_info())
    assert caller == Caller(EMAIL, SUBJECT, tuple(SCOPES.split()), 1516)
    assert caller.kind == USER


def test_a_service_accounts_token_is_told_by_its_address():
    assert Caller.from_json(token_info(SERVICE_ACCOUNT)).kind == SERVICE_ACCOUNT_KIND


def test_a_token_with_no_email_still_has_a_subject_and_no_kind():
    caller = Caller.from_json(token_info(""))
    assert (caller.email, caller.subject, caller.kind) == ("", "client-id-example", "")


def test_a_reply_that_says_nothing_is_an_empty_caller():
    assert Caller.from_json({}) == Caller("", "", (), None)
