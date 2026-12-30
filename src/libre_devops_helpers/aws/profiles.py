"""Which AWS CLI profile a command signs in with, and the region it calls.

The AWS CLI's config file already says who you are in each account, so there is no section
of ldo's own config to repeat it in: a profile here is one of the AWS CLI's, by its name
there, or none for the one the AWS CLI would pick itself (``AWS_PROFILE``, else ``default``).

The region is the first of these that is set, as the AWS CLI reads it: the one asked for,
``AWS_REGION``, ``AWS_DEFAULT_REGION``, the profile's own ``region``, and then
``us-east-1``.
"""

from __future__ import annotations

import re
from collections.abc import Mapping
from dataclasses import dataclass

from libre_devops_helpers.aws.process import AwsCliError, AwsCliRunner, clean_stderr, hint_for
from libre_devops_helpers.aws.regions import DEFAULT_REGION, region_from_env, require_region
from libre_devops_helpers.core.errors import InputError

# A profile's name goes to the AWS CLI as an argument, so it may not look like an option.
_NAME = re.compile(r"[A-Za-z0-9_][A-Za-z0-9_.@+=,:/-]{0,127}")
# 'aws configure get' exits with this when the setting is simply not there.
_NOT_SET = 1


@dataclass(frozen=True)
class Profile:
    """An AWS CLI profile (``name`` None for the AWS CLI's own choice) and a region."""

    name: str | None
    region: str

    @property
    def label(self) -> str:
        """The profile's name, or how to say there is none."""
        return self.name or "(the AWS CLI's default)"


def require_profile_name(value: str) -> str:
    """``value`` as an AWS CLI profile's name, or an InputError when it could not be one."""
    name = value.strip()
    if not _NAME.fullmatch(name):
        raise InputError(
            f"{value!r} is not an AWS CLI profile name",
            hint="'aws configure list-profiles' lists the profiles the AWS CLI has",
        )
    return name


def resolve(
    name: str | None,
    region: str | None,
    environ: Mapping[str, str],
    runner: AwsCliRunner | None = None,
) -> Profile:
    """The profile called ``name`` (None: the AWS CLI's own choice), in ``region`` when one
    is given, else in the region the environment or the AWS CLI's config names."""
    chosen = require_profile_name(name) if name else None
    if region:
        return Profile(chosen, require_region(region))
    found = region_from_env(environ) or _configured_region(runner or AwsCliRunner(), chosen)
    return Profile(chosen, found or DEFAULT_REGION)


def _configured_region(runner: AwsCliRunner, profile: str | None) -> str | None:
    """The ``region`` in the AWS CLI's config for ``profile``, or None when it names none."""
    args = ["configure", "get", "region"]
    if profile:
        args += ["--profile", profile]
    try:
        outcome = runner.attempt(*args)
    except AwsCliError:
        # Without an AWS CLI that runs there is no config to read a region from. Asking it
        # for credentials says what is wrong with it, when it is they that are needed.
        return None
    if outcome.code == 0 and outcome.out.strip():
        return require_region(outcome.out)
    if outcome.code in (0, _NOT_SET) and not outcome.err.strip():
        return None
    detail = clean_stderr(outcome.err) or f"exit code {outcome.code}"
    raise AwsCliError(f"aws configure get region failed: {detail}", hint=hint_for(detail))
