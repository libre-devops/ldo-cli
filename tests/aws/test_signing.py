"""aws.signing against the shared cases, recorded from the AWS CLI's own signer."""

import json
from datetime import UTC, datetime, timedelta, timezone

import pytest

from fakes.shared_cases import FOLDER, ids
from libre_devops_helpers.aws.credentials import Credentials
from libre_devops_helpers.aws.signing import Signer, sign

SHARED = json.loads((FOLDER / "aws-sigv4.json").read_text("utf-8"))
CASES = SHARED["cases"]
NOW = datetime.fromisoformat(SHARED["time"].replace("Z", "+00:00"))
URL = "https://example.amazonaws.com/"


def credentials(token: str = "") -> Credentials:
    return Credentials(SHARED["access_key_id"], SHARED["secret_access_key"], token)


@pytest.mark.parametrize("case", CASES, ids=ids(CASES))
def test_a_request_is_signed_as_aws_signs_it(case):
    signed = sign(
        credentials(case["session_token"]),
        case["service"],
        case["region"],
        case["method"],
        case["url"],
        case["headers"],
        case["body"].encode(),
        now=NOW,
    )
    assert signed == case["expect"]


def test_the_shared_cases_hold_the_example_aws_publishes():
    # The first case is AWS's own published example, so the record itself can be checked.
    assert CASES[0]["expect"]["Authorization"].endswith(
        "Signature=5fa00fa31553b73ebf1942676e86291e8372ff2a2260956d9b8aae1d763fbf31"
    )


def test_headers_a_proxy_may_change_are_left_out_of_the_signature():
    plain = sign(credentials(), "service", "us-east-1", "GET", URL, {}, b"", now=NOW)
    noisy = sign(
        credentials(),
        "service",
        "us-east-1",
        "get",
        URL,
        {"User-Agent": "ldo/1", "Accept": "application/json", "Accept-Encoding": "gzip"},
        b"",
        now=NOW,
    )
    assert noisy == plain


def test_the_time_is_signed_in_utc_whatever_zone_it_is_given_in():
    elsewhere = NOW.astimezone(timezone(timedelta(hours=5, minutes=30)))
    assert sign(credentials(), "service", "us-east-1", "GET", URL, {}, b"", now=elsewhere) == sign(
        credentials(), "service", "us-east-1", "GET", URL, {}, b"", now=NOW
    )


def test_the_body_and_the_secret_each_change_the_signature():
    def signature(secret: str, body: bytes) -> str:
        made = Credentials("AKIDEXAMPLE", secret)
        return sign(made, "service", "us-east-1", "POST", URL, {}, body, now=NOW)["Authorization"]

    seen = {signature("one", b""), signature("one", b"x"), signature("two", b"")}
    assert len(seen) == 3


class Rotating:
    """A source whose key changes each time it is asked."""

    def __init__(self) -> None:
        self.asked = 0

    def get(self) -> Credentials:
        self.asked += 1
        return Credentials(f"KEY{self.asked}", "secret", "token")


def test_a_signer_asks_for_credentials_and_the_time_for_every_request():
    source = Rotating()
    times = iter([NOW, NOW + timedelta(seconds=90)])
    signer = Signer(source, "sts", "eu-west-2", now=lambda: next(times))
    first = signer("POST", "https://sts.eu-west-2.amazonaws.com/", {}, b"a=1")
    second = signer("POST", "https://sts.eu-west-2.amazonaws.com/", {}, b"a=1")
    assert first["X-Amz-Date"] == "20150830T123600Z"
    assert second["X-Amz-Date"] == "20150830T123730Z"
    assert "Credential=KEY1/20150830/eu-west-2/sts/aws4_request" in first["Authorization"]
    assert "Credential=KEY2/" in second["Authorization"]
    assert first["X-Amz-Security-Token"] == "token"
    assert "x-amz-security-token" in first["Authorization"]
    assert NOW.tzinfo == UTC
