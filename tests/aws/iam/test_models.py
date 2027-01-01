import json
from datetime import UTC, datetime
from urllib.parse import quote

from fakes.aws import ACCOUNT, CREATED, GITHUB, GITHUB_ARN, ROOT_ARN, from_github, role
from fakes.aws import trust_policy as policy
from libre_devops_helpers.aws.iam import (
    Condition,
    OidcProvider,
    Principal,
    Role,
    Statement,
    read_policy,
)
from libre_devops_helpers.aws.iam.models import moment

NEW_YEAR = datetime(2026, 1, 1, tzinfo=UTC)


def test_a_role_is_read_as_iam_lists_it():
    listed = role("deploy", policy({"AWS": ROOT_ARN}), path="/ci/", description="Deploys")
    found = Role.from_json(listed)
    assert (found.name, found.path, found.id) == ("deploy", "/ci/", "AROADEPLOY")
    assert found.arn == f"arn:aws:iam::{ACCOUNT}:role/ci/deploy"
    assert (found.description, found.created, found.max_session) == ("Deploys", NEW_YEAR, 3600)
    assert found.trust == (
        Statement("Allow", (Principal("AWS", ROOT_ARN),), ("sts:AssumeRole",), ()),
    )
    assert found.service_linked is False


def test_a_role_with_little_to_say_is_still_a_role():
    found = Role.from_json({"RoleName": "bare"})
    assert (found.path, found.arn, found.description) == ("", "", "")
    assert (found.created, found.max_session, found.trust, found.trusted) == (None, None, (), ())


def test_a_service_linked_role_is_known_by_its_path():
    listed = role("AWSServiceRoleForSupport", policy({}), path="/aws-service-role/support/")
    assert Role.from_json(listed).service_linked is True


def test_a_policy_is_read_percent_encoded_plain_or_already_json():
    document = policy({"Service": "ec2.amazonaws.com"})
    expected = (
        Statement("Allow", (Principal("Service", "ec2.amazonaws.com"),), ("sts:AssumeRole",), ()),
    )
    assert read_policy(quote(json.dumps(document), safe="")) == expected
    assert read_policy(json.dumps(document)) == expected
    assert read_policy(document) == expected


def test_a_percent_sign_of_the_policys_own_survives_plain_json():
    document = from_github(StringLike={f"{GITHUB}:sub": "repo:example/100%25:*"})
    (statement,) = read_policy(json.dumps(document))
    assert statement.conditions[0].values == ("repo:example/100%25:*",)


def test_a_policy_that_cannot_be_read_has_no_statements():
    for unreadable in ("%7Bnot json", "", None, 7, [], {"Statement": "Allow"}, "[1, 2]"):
        assert read_policy(unreadable) == ()


def test_one_statement_may_stand_bare_and_one_value_too():
    document = {
        "Statement": {
            "Effect": "Allow",
            "Principal": {"AWS": [ROOT_ARN, "AIDAGONE"], "Service": "lambda.amazonaws.com"},
            "Action": ["sts:AssumeRole", "sts:TagSession"],
            "Condition": {"Bool": {"aws:MultiFactorAuthPresent": True}},
        }
    }
    (statement,) = read_policy(document)
    assert statement.principals == (
        Principal("AWS", ROOT_ARN),
        Principal("AWS", "AIDAGONE"),
        Principal("Service", "lambda.amazonaws.com"),
    )
    assert statement.actions == ("sts:AssumeRole", "sts:TagSession")
    assert statement.conditions == (Condition("Bool", "aws:MultiFactorAuthPresent", ("True",)),)
    assert statement.allows
    assert not statement.negated


def test_a_star_is_anyone_and_a_deny_allows_nobody():
    (anyone,) = read_policy(policy("*"))
    assert anyone.principals == (Principal("*", "*"),)
    (deny,) = read_policy(policy({"AWS": "*"}, effect="Deny"))
    assert deny.allows is False
    found = Role.from_json(
        role(
            "fenced",
            {
                "Statement": [
                    policy("*")["Statement"][0],
                    {"Effect": "Deny", "Principal": {"AWS": ROOT_ARN}, "Action": "sts:AssumeRole"},
                ]
            },
        )
    )
    assert found.trusted == (Principal("*", "*"),)


def test_everyone_trusted_is_named_once_in_the_policys_order():
    first = policy({"AWS": ROOT_ARN, "Service": "ec2.amazonaws.com"})["Statement"][0]
    second = policy({"Service": ["ec2.amazonaws.com", "ecs.amazonaws.com"]})["Statement"][0]
    found = Role.from_json(role("shared", {"Statement": [first, second]}))
    assert [item.value for item in found.trusted] == [
        ROOT_ARN,
        "ec2.amazonaws.com",
        "ecs.amazonaws.com",
    ]


def test_a_statement_written_by_leaving_out_says_so():
    document = {
        "Statement": [{"Effect": "Allow", "NotPrincipal": {"AWS": ROOT_ARN}, "Action": "*"}]
    }
    (statement,) = read_policy(document)
    assert statement.negated is True
    assert statement.principals == ()
    (other,) = read_policy({"Statement": [{"Effect": "Allow", "NotAction": "sts:TagSession"}]})
    assert other.negated is True


def test_what_is_not_a_statement_is_passed_over():
    assert read_policy({"Statement": ["Allow", None, policy("*")["Statement"][0]]}) == read_policy(
        policy("*")
    )


def test_a_provider_is_read_with_or_without_the_scheme_in_its_url():
    data = {
        "Url": GITHUB,
        "ClientIDList": ["sts.amazonaws.com"],
        "ThumbprintList": ["1b511abead59c6ce207077c0bf0e0043b1382612"],
        "CreateDate": CREATED,
        "Tags": [{"Key": "managed_by", "Value": "terraform"}, "odd"],
    }
    found = OidcProvider.from_json(GITHUB_ARN, data)
    assert (found.arn, found.url, found.issuer) == (GITHUB_ARN, GITHUB, GITHUB)
    assert found.client_ids == ("sts.amazonaws.com",)
    assert found.thumbprints == ("1b511abead59c6ce207077c0bf0e0043b1382612",)
    assert (found.created, found.tags) == (NEW_YEAR, {"managed_by": "terraform", "": ""})
    with_scheme = OidcProvider.from_json(GITHUB_ARN, {"Url": f"https://{GITHUB}/path"})
    assert with_scheme.issuer == f"{GITHUB}/path"
    assert (with_scheme.client_ids, with_scheme.thumbprints, with_scheme.tags) == ((), (), {})


def test_a_time_is_read_as_seconds_or_as_text():
    assert moment(CREATED) == NEW_YEAR
    assert moment(int(CREATED)) == NEW_YEAR
    assert moment("2026-01-01T00:00:00Z") == NEW_YEAR
    for nothing in (None, True, "soon", {}):
        assert moment(nothing) is None
