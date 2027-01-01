from fakes.aws import ENV, REGION, USABLE, FakeAccount, FakeAwsCli, aws_runner
from fakes.http import fake_session
from libre_devops_helpers.aws import Profile
from libre_devops_helpers.cli.runtime import Runtime


def runtime(state=None, environ=None, handler=None):
    runner, fake = aws_runner(state or FakeAwsCli({"default": REGION, "audit": "eu-central-1"}))
    session = fake_session(handler or FakeAccount())[0]
    made = Runtime(aws_runner=runner, environ=environ or {}, session=session)
    return made, fake


def test_a_profile_is_the_aws_clis_own_by_name_or_its_choice():
    made, fake = runtime()
    assert made.aws.profile(None) == Profile(None, REGION)
    assert made.aws.profile("audit") == Profile("audit", "eu-central-1")
    assert made.aws.profile("audit", "us-west-2") == Profile("audit", "us-west-2")
    assert [call[:3] for call in fake.calls] == [["configure", "get", "region"]] * 2
    assert made.aws is made.aws


def test_the_environment_names_the_region_and_the_key_without_the_aws_cli():
    made, fake = runtime(environ={**ENV, "AWS_REGION": "us-east-2"})
    profile = made.aws.profile(None)
    assert profile == Profile(None, "us-east-2")
    assert made.aws.sts(profile).caller_identity().account_id
    assert fake.calls == []


def test_the_aws_cli_is_asked_for_a_profiles_credentials_once():
    made, fake = runtime()
    profile = made.aws.profile("audit")
    first, second = made.aws.sts(profile), made.aws.sts(profile)
    first.caller_identity()
    second.caller_identity()
    asked = [call for call in fake.calls if call[:2] == ["configure", "export-credentials"]]
    assert asked == [
        ["configure", "export-credentials", "--format", "process", "--profile", "audit"]
    ]
    # Another profile is another sign-in.
    made.aws.sts(made.aws.profile(None)).caller_identity()
    assert len([c for c in fake.calls if c[:2] == ["configure", "export-credentials"]]) == 2


def test_each_client_is_closed_when_the_command_ends():
    made, _fake = runtime()
    closed: list[str] = []
    client = made.aws.sts(made.aws.profile(None))
    client.close = lambda: closed.append("sts")  # type: ignore[method-assign]
    made._closers[-1] = client.close
    made.close()
    assert closed == ["sts"]


def test_the_account_and_each_regions_resources_are_read_with_one_sign_in():
    made, fake = runtime()
    profile = made.aws.profile(None)
    assert made.aws.usable_regions(profile) == USABLE
    assert [found.name for found in made.aws.tagging(profile).resources()] == [
        "rotate-keys",
        "example-logs",
    ]
    assert [found.name for found in made.aws.tagging(profile, "us-east-1").resources()] == [
        "deploy"
    ]
    exports = [call for call in fake.calls if call[:2] == ["configure", "export-credentials"]]
    assert len(exports) == 1


def test_iam_is_read_with_the_same_sign_in_and_closed_with_the_rest():
    made, fake = runtime()
    profile = made.aws.profile("audit")
    iam = made.aws.iam(profile)
    assert [item.name for item in iam.roles("/people/")] == ["audit"]
    assert made.aws.sts(profile).caller_identity().account_id
    asked = [call for call in fake.calls if call[:2] == ["configure", "export-credentials"]]
    assert len(asked) == 1
    made.close()
