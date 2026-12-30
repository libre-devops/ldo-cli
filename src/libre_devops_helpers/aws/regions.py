"""AWS regions, the partition each is in, and where a service's API is in one.

A region goes into a hostname, so it is checked before it is used. AWS is three separate
partitions that share nothing, each with its own account numbers and its own domain: the
standard one, China, and GovCloud (US). A region's name says which it is in.
"""

from __future__ import annotations

import re
from collections.abc import Mapping

from libre_devops_helpers.core.errors import InputError

# Where the calls that need no region of their own are made, as the AWS CLI does.
DEFAULT_REGION = "us-east-1"
# The variables the AWS CLI reads a region from, the first that is set winning.
REGION_ENV = ("AWS_REGION", "AWS_DEFAULT_REGION")
_REGION = re.compile(r"[a-z]{2}(-[a-z]+)+-[0-9]{1,2}")
STANDARD = "aws"
# (how a region's name starts, its partition, the domain its endpoints are under).
_PARTITIONS = (
    ("cn-", "aws-cn", "amazonaws.com.cn"),
    ("us-gov-", "aws-us-gov", "amazonaws.com"),
)
_STANDARD_DOMAIN = "amazonaws.com"
# Where each partition keeps the services that have one address for all of it (the account
# API, IAM): they are called there, and signed for there, whichever region a profile names.
_HOME = {STANDARD: DEFAULT_REGION, "aws-cn": "cn-northwest-1", "aws-us-gov": "us-gov-west-1"}


def require_region(value: str) -> str:
    """``value`` as a region name (``eu-west-2``), or an InputError saying what one looks like."""
    region = value.strip().lower()
    if not _REGION.fullmatch(region):
        raise InputError(
            f"{value!r} is not an AWS region", hint="a region is named like eu-west-2 or us-east-1"
        )
    return region


def region_from_env(environ: Mapping[str, str]) -> str | None:
    """The region the environment names, as the AWS CLI reads it, or None when it names none."""
    for name in REGION_ENV:
        value = environ.get(name, "").strip()
        if value:
            return require_region(value)
    return None


def partition(region: str) -> str:
    """The partition ``region`` is in: ``aws``, ``aws-cn`` or ``aws-us-gov``."""
    return _place(region)[0]


def home_region(region: str) -> str:
    """The region that holds the partition-wide services of ``region``'s partition:
    ``us-east-1`` for every standard region."""
    return _HOME[partition(require_region(region))]


def endpoint(service: str, region: str) -> str:
    """The URL of ``service``'s API in ``region``, such as ``https://sts.eu-west-2.amazonaws.com``."""
    checked = require_region(region)
    return f"https://{service}.{checked}.{_place(checked)[1]}"


def _place(region: str) -> tuple[str, str]:
    """A region's partition and the domain its endpoints are under."""
    for prefix, name, domain in _PARTITIONS:
        if region.startswith(prefix):
            return name, domain
    return STANDARD, _STANDARD_DOMAIN
