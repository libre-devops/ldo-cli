import pytest

from fakes.aws import ACCOUNT, ROLE_ARN, ROOT_ARN, USER_ARN, identity_reply
from libre_devops_helpers.aws.sts import ROOT, CallerIdentity


def identity(arn: str, user_id: str = "AIDAEXAMPLE") -> CallerIdentity:
    result = identity_reply(arn, user_id)["GetCallerIdentityResponse"]["GetCallerIdentityResult"]
    return CallerIdentity.from_json(result)


@pytest.mark.parametrize(
    ("arn", "kind", "name", "session", "root"),
    [
        (ROOT_ARN, ROOT, "", "", True),
        (USER_ARN, "user", "ana", "", False),
        (ROLE_ARN, "assumed-role", "AWSReservedSSO_ReadOnly_0a1b", "ana@example.com", False),
        (f"arn:aws:sts::{ACCOUNT}:federated-user/ben", "federated-user", "ben", "", False),
        (f"arn:aws-cn:iam::{ACCOUNT}:user/cal", "user", "cal", "", False),
    ],
    ids=["root", "user", "role-session", "federated", "china"],
)
def test_an_identity_says_what_it_is_and_whose(arn, kind, name, session, root):
    found = identity(arn)
    assert (found.kind, found.name, found.session, found.root) == (kind, name, session, root)
    assert (found.account_id, found.arn, found.user_id) == (ACCOUNT, arn, "AIDAEXAMPLE")
    assert found.partition == arn.split(":")[1]


def test_the_account_comes_from_the_arn_when_the_reply_leaves_it_out():
    assert CallerIdentity.from_json({"Arn": USER_ARN}).account_id == ACCOUNT


def test_a_reply_whose_arn_cannot_be_read_is_shown_as_it_came():
    found = CallerIdentity.from_json({"Account": ACCOUNT, "Arn": "who knows", "UserId": "X"})
    assert (found.account_id, found.arn, found.user_id) == (ACCOUNT, "who knows", "X")
    assert (found.kind, found.name, found.session, found.partition) == ("", "", "", "")
    assert not found.root
    assert CallerIdentity.from_json({}).arn == ""
