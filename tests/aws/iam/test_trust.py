import pytest

from fakes.aws import (
    ACCOUNT,
    GITHUB,
    GITHUB_ARN,
    GITLAB_ARN,
    ROOT_ARN,
    TERRAFORM_ARN,
    from_github,
    iam_roles,
    oidc_providers,
    role,
    trust_policy,
)
from libre_devops_helpers.aws.iam import (
    WEB_IDENTITY,
    Condition,
    OidcProvider,
    Role,
    WebIdentityTrust,
    unread,
    web_identity_trusts,
)

SUB = f"{GITHUB}:sub"
AUD = f"{GITHUB}:aud"


def providers(wanted=None):
    held = oidc_providers()
    return [OidcProvider.from_json(arn, held[arn]) for arn in (held if wanted is None else wanted)]


def trusts(*listed, known=None):
    return web_identity_trusts([Role.from_json(item) for item in listed], providers(known))


def github(**conditions):
    (found,) = trusts(role("r", from_github(**conditions)), known=[GITHUB_ARN])
    return found


def test_an_accounts_ways_in_are_its_providers_then_the_ones_it_has_not_got():
    found = trusts(*iam_roles())
    assert [(item.issuer, item.role, item.state) for item in found] == [
        (GITHUB, "deploy", "limited"),
        (GITHUB, "anyone-from-github", "open"),
        ("app.terraform.io", "", "unused"),
        ("gitlab.com", "old-pipeline", "missing"),
    ]
    deploy = found[0]
    assert deploy.provider_arn == GITHUB_ARN
    assert deploy.role_arn == f"arn:aws:iam::{ACCOUNT}:role/deploy"
    assert (deploy.subjects, deploy.audiences) == (
        ("repo:example/infra:*",),
        ("sts.amazonaws.com",),
    )
    assert deploy.conditions == (
        Condition("StringEquals", AUD, ("sts.amazonaws.com",)),
        Condition("StringLike", SUB, ("repo:example/infra:*",)),
    )
    assert found[2] == WebIdentityTrust(TERRAFORM_ARN, "app.terraform.io", known=True)
    assert found[2].open is False
    assert (found[3].provider_arn, found[3].known, found[3].open) == (GITLAB_ARN, False, False)


def test_with_no_roles_each_provider_stands_unused_and_with_neither_there_is_nothing():
    assert [item.state for item in trusts()] == ["unused", "unused"]
    assert web_identity_trusts([], []) == []


def test_a_role_that_names_no_subject_takes_anyone_the_provider_signs_in():
    found = github(StringEquals={AUD: "sts.amazonaws.com"})
    assert (found.subjects, found.open, found.state) == ((), True, "open")
    assert github().open is True


@pytest.mark.parametrize("operator", ["StringLike", "ForAnyValue:StringLike", "stringlikeifexists"])
@pytest.mark.parametrize("subject", ["*", "**"])
def test_a_subject_like_a_lone_star_is_every_subject(operator, subject):
    found = github(**{operator: {SUB: ["repo:example/infra:*", subject]}})
    assert (found.open, found.state) == (True, "open")
    assert found.subjects == ("repo:example/infra:*", subject)


@pytest.mark.parametrize(
    ("operator", "subject"),
    [
        ("StringEquals", "*"),
        ("StringEqualsIgnoreCase", "*"),
        ("StringLike", ""),
        ("StringLike", "repo:*"),
        ("StringLike", "?*"),
    ],
)
def test_a_star_is_only_a_star_to_the_operators_that_compare_and_part_of_a_name_is_a_name(
    operator, subject
):
    found = github(**{operator: {SUB: subject}})
    assert (found.open, found.state) == (False, "limited")


def test_a_star_for_another_claim_is_not_one_for_the_subject():
    found = github(StringLike={SUB: "repo:example/infra:*", AUD: "*"})
    assert found.open is False


@pytest.mark.parametrize(
    "operator",
    [
        "StringEquals",
        "StringLike",
        "StringEqualsIgnoreCase",
        "stringlike",
        "ForAnyValue:StringLike",
        "ForAllValues:StringEquals",
        "StringEqualsIfExists",
    ],
)
def test_the_operators_that_name_a_subject_are_read(operator):
    found = github(**{operator: {SUB: "repo:example/infra:ref:refs/heads/main"}})
    assert found.subjects == ("repo:example/infra:ref:refs/heads/main",)
    assert found.state == "limited"


@pytest.mark.parametrize("operator", ["StringNotEquals", "StringNotLike", "Null", "ArnLike"])
def test_an_operator_that_names_no_subject_leaves_the_role_open(operator):
    found = github(**{operator: {SUB: "repo:example/other:*"}})
    assert (found.subjects, found.open) == ((), True)
    assert found.conditions == (Condition(operator, SUB, ("repo:example/other:*",)),)


def test_a_condition_keys_name_is_read_in_any_case_and_each_value_once():
    found = github(
        StringLike={SUB.upper(): ["repo:example/a:*", "repo:example/b:*"]},
        StringEquals={SUB: "repo:example/a:*", f"{GITHUB}:AUD": "sts.amazonaws.com"},
    )
    assert found.subjects == ("repo:example/a:*", "repo:example/b:*")
    assert found.audiences == ("sts.amazonaws.com",)


def test_another_issuers_subject_is_not_this_ones():
    found = github(StringEquals={"gitlab.com:sub": "project_path:example/infra"})
    assert found.open is True


@pytest.mark.parametrize(
    "action",
    [
        WEB_IDENTITY,
        "STS:assumerolewithwebidentity",
        "sts:*",
        "*",
        "sts:AssumeRoleWith*",
        "sts:AssumeRoleWithWebIdentit?",
    ],
)
def test_an_action_that_takes_in_a_web_identity_counts(action):
    listed = role("r", trust_policy({"Federated": GITHUB_ARN}, action))
    assert [item.role for item in trusts(listed, known=[GITHUB_ARN])] == ["r"]


@pytest.mark.parametrize(
    "action",
    ["sts:AssumeRole", "sts:AssumeRoleWithSAML", "sts:AssumeRoleWithWebIdentityX", "s3:*", "st.:*"],
)
def test_an_action_that_does_not_is_no_way_in(action):
    listed = role("r", trust_policy({"Federated": GITHUB_ARN}, action))
    assert [item.state for item in trusts(listed, known=[GITHUB_ARN])] == ["unused"]


def test_only_a_federated_oidc_provider_is_a_way_in():
    others = [
        {"AWS": GITHUB_ARN},
        {"Federated": "cognito-identity.amazonaws.com"},
        {"Federated": f"arn:aws:iam::{ACCOUNT}:saml-provider/okta"},
        {"Federated": f"arn:aws:sts::{ACCOUNT}:oidc-provider/gitlab.com"},
        {"Service": "ec2.amazonaws.com"},
        "*",
    ]
    listed = [
        role(f"r{index}", trust_policy(who, WEB_IDENTITY)) for index, who in enumerate(others)
    ]
    assert trusts(*listed, known=[]) == []


def test_a_deny_is_not_a_way_in():
    listed = role("r", trust_policy({"Federated": GITHUB_ARN}, WEB_IDENTITY, effect="Deny"))
    assert [item.state for item in trusts(listed, known=[GITHUB_ARN])] == ["unused"]


def test_a_statement_for_two_providers_is_a_way_in_through_each_named_once():
    who = {"Federated": [GITHUB_ARN, GITLAB_ARN, GITHUB_ARN]}
    conditions = {"StringLike": {SUB: "repo:example/infra:*", "gitlab.com:sub": "project_path:x"}}
    found = trusts(role("both", trust_policy(who, WEB_IDENTITY, **conditions)), known=[GITHUB_ARN])
    assert [(item.issuer, item.subjects, item.state) for item in found] == [
        (GITHUB, ("repo:example/infra:*",), "limited"),
        ("gitlab.com", ("project_path:x",), "missing"),
    ]


def test_each_statement_of_a_role_is_its_own_way_in():
    first = from_github(StringLike={SUB: "repo:example/infra:*"})["Statement"][0]
    second = from_github()["Statement"][0]
    found = trusts(role("two", {"Statement": [first, second]}), known=[GITHUB_ARN])
    assert [item.state for item in found] == ["limited", "open"]


def test_the_issuer_is_the_arns_whatever_the_provider_says_its_url_is():
    held = [OidcProvider.from_json(GITHUB_ARN, {}), OidcProvider.from_json(TERRAFORM_ARN, {})]
    listed = role("deploy", from_github(StringLike={SUB: "repo:example/infra:*"}))
    found = web_identity_trusts([Role.from_json(listed)], held)
    assert [(item.issuer, item.state) for item in found] == [
        (GITHUB, "limited"),
        ("app.terraform.io", "unused"),
    ]
    assert found[0].subjects == ("repo:example/infra:*",)


def test_a_role_open_to_a_provider_the_account_has_not_got_is_missing_and_still_open():
    (found,) = trusts(role("r", from_github()), known=[])
    assert (found.state, found.open, found.known) == ("missing", True, False)


def test_a_provider_with_a_path_in_its_issuer_is_matched_by_it():
    arn = f"arn:aws:iam::{ACCOUNT}:oidc-provider/oidc.eks.eu-west-2.amazonaws.com/id/ABC123"
    issuer = "oidc.eks.eu-west-2.amazonaws.com/id/ABC123"
    policy = trust_policy(
        {"Federated": arn},
        WEB_IDENTITY,
        StringEquals={f"{issuer}:sub": "system:serviceaccount:a:b"},
    )
    held = [OidcProvider.from_json(arn, {"Url": f"https://{issuer}"})]
    (found,) = web_identity_trusts([Role.from_json(role("pod", policy))], held)
    assert (found.issuer, found.subjects, found.state) == (
        issuer,
        ("system:serviceaccount:a:b",),
        "limited",
    )


def test_a_policy_that_allows_by_leaving_out_is_said_to_be_unread():
    negated = {"Statement": [{"Effect": "Allow", "NotPrincipal": {"AWS": ROOT_ARN}, "Action": "*"}]}
    denied = {"Statement": [{"Effect": "Deny", "NotPrincipal": {"AWS": ROOT_ARN}, "Action": "*"}]}
    assert unread(Role.from_json(role("odd", negated))) is True
    assert unread(Role.from_json(role("fenced", denied))) is False
    assert unread(Role.from_json(role("plain", from_github()))) is False
