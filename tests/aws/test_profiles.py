import pytest

from fakes.aws import REGION, FakeAwsCli, aws_runner, no_aws_cli
from libre_devops_helpers.aws.process import AwsCliError, AwsCliRunner
from libre_devops_helpers.aws.profiles import Profile, require_profile_name, resolve
from libre_devops_helpers.core.errors import InputError


@pytest.mark.parametrize(
    "name", ["default", "audit", "AdministratorAccess-123456789012", "ana@example.com", "a/b:c"]
)
def test_a_profile_name_is_taken(name):
    assert require_profile_name(f" {name} ") == name


@pytest.mark.parametrize("name", ["", "-x", "--profile", "two words", "a;b", "a\nb", "x" * 129])
def test_a_name_that_could_be_read_as_an_option_is_refused(name):
    with pytest.raises(InputError, match="is not an AWS CLI profile name") as caught:
        require_profile_name(name)
    assert "aws configure list-profiles" in (caught.value.hint or "")


def test_a_region_that_is_asked_for_wins_and_the_aws_cli_is_not_asked():
    runner, fake = aws_runner(no_aws_cli)
    found = resolve("audit", "EU-WEST-1", {"AWS_REGION": "us-east-2"}, runner)
    assert found == Profile("audit", "eu-west-1")
    assert fake.calls == []
    with pytest.raises(InputError, match="is not an AWS region"):
        resolve(None, "nowhere", {}, runner)


def test_the_environment_names_the_region_before_the_profile_does():
    runner, fake = aws_runner(no_aws_cli)
    assert resolve(None, None, {"AWS_REGION": "us-east-2"}, runner) == Profile(None, "us-east-2")
    assert fake.calls == []


def test_the_profiles_own_region_is_read_from_the_aws_cli():
    state = FakeAwsCli({"default": REGION, "audit": "eu-central-1", "bare": None})
    runner, fake = aws_runner(state)
    assert resolve(None, None, {}, runner) == Profile(None, REGION)
    assert fake.calls[-1] == ["configure", "get", "region"]
    assert resolve("audit", None, {}, runner) == Profile("audit", "eu-central-1")
    assert fake.calls[-1] == ["configure", "get", "region", "--profile", "audit"]
    # A profile that names no region is called where the AWS CLI calls: us-east-1.
    assert resolve("bare", None, {}, runner) == Profile("bare", "us-east-1")


def test_a_profile_the_aws_cli_does_not_have_is_an_error_saying_so():
    runner, _fake = aws_runner(FakeAwsCli())
    with pytest.raises(
        AwsCliError, match=r"The config profile \(nope\) could not be found"
    ) as caught:
        resolve("nope", None, {}, runner)
    assert "no profile called nope" in (caught.value.hint or "")


def test_a_failure_that_says_nothing_still_names_its_exit_code():
    runner, _fake = aws_runner(lambda args: (2, "", ""))
    with pytest.raises(AwsCliError, match="aws configure get region failed: exit code 2"):
        resolve(None, None, {}, runner)


def test_without_an_aws_cli_there_is_no_config_to_read_so_the_default_region_it_is(monkeypatch):
    monkeypatch.setenv("PATH", "")
    assert resolve(None, None, {}, AwsCliRunner()) == Profile(None, "us-east-1")


def test_a_profile_says_what_it_is_called():
    assert Profile("audit", REGION).label == "audit"
    assert Profile(None, REGION).label == "(the AWS CLI's default)"
