import pytest

from libre_devops_helpers.aws import arns
from libre_devops_helpers.core.errors import InputError


@pytest.mark.parametrize(
    ("text", "service", "region", "account", "kind", "name"),
    [
        ("arn:aws:iam::123456789012:root", "iam", "", "123456789012", "root", ""),
        (
            "arn:aws:iam::123456789012:user/people/ana",
            "iam",
            "",
            "123456789012",
            "user",
            "people/ana",
        ),
        (
            "arn:aws:sts::123456789012:assumed-role/Admin/ana@example.com",
            "sts",
            "",
            "123456789012",
            "assumed-role",
            "Admin/ana@example.com",
        ),
        (
            "arn:aws:lambda:eu-west-2:123456789012:function:orders:7",
            "lambda",
            "eu-west-2",
            "123456789012",
            "function",
            "orders:7",
        ),
        ("arn:aws:s3:::my-bucket", "s3", "", "", "my-bucket", ""),
        ("arn:aws:s3:::my-bucket/logs/2026/a:b.gz", "s3", "", "", "my-bucket", "logs/2026/a:b.gz"),
    ],
    ids=["root", "user", "session", "function", "bucket", "object"],
)
def test_an_arn_is_read_into_its_parts(text, service, region, account, kind, name):
    arn = arns.parse(f"  {text}\n")
    assert (arn.partition, arn.service, arn.region, arn.account) == (
        "aws",
        service,
        region,
        account,
    )
    assert (arn.kind, arn.name) == (kind, name)
    assert str(arn) == text


@pytest.mark.parametrize(
    "text",
    [
        "",
        "ana",
        "arn:aws:iam",
        "arn:aws:iam::123456789012:",
        "urn:aws:iam::1:root",
        "arn::iam::1:root",
    ],
)
def test_what_is_not_an_arn_is_refused(text):
    with pytest.raises(InputError, match="is not an ARN") as caught:
        arns.parse(text)
    assert "arn:partition:service" in (caught.value.hint or "")
