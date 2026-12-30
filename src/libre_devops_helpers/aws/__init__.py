"""AWS: sign-in, request signing, and the client base its features build on.

Laid out like the Microsoft package: this shared layer (``process``, ``credentials``,
``signing``, ``profiles``, ``regions``, ``arns``, ``clients``) depends on ``core`` only, and
each feature (``sts``, ``account``, ``tagging``) on this layer.

The sign-in is the AWS CLI's own. Nothing is kept by ldo: credentials are read from the AWS
CLI (or the environment) when a command needs them, and each request is signed with them.

Public API::

    from libre_devops_helpers.aws import AwsServiceClient, credentials_for, resolve
    from libre_devops_helpers.aws.sts import StsClient

    profile = resolve("audit", None, os.environ)  # an AWS CLI profile, and its region
    with StsClient.for_profile(profile, credentials_for(profile.name, os.environ)) as sts:
        print(sts.caller_identity().arn)
"""

from libre_devops_helpers.aws.arns import Arn
from libre_devops_helpers.aws.clients import ERROR_HINTS, AwsServiceClient, across
from libre_devops_helpers.aws.credentials import (
    ACCESS_KEY_ENV,
    SECRET_KEY_ENV,
    SESSION_TOKEN_ENV,
    CachingCredentials,
    CliCredentials,
    Credentials,
    CredentialSource,
    EnvironmentCredentials,
    credentials_for,
)
from libre_devops_helpers.aws.process import (
    INSTALL_HINT,
    SIGN_IN_HINT,
    AwsCliError,
    AwsCliRunner,
)
from libre_devops_helpers.aws.profiles import Profile, require_profile_name, resolve
from libre_devops_helpers.aws.regions import (
    DEFAULT_REGION,
    REGION_ENV,
    endpoint,
    home_region,
    partition,
    region_from_env,
    require_region,
)
from libre_devops_helpers.aws.signing import Signer, sign

__all__ = [
    "ACCESS_KEY_ENV",
    "DEFAULT_REGION",
    "ERROR_HINTS",
    "INSTALL_HINT",
    "REGION_ENV",
    "SECRET_KEY_ENV",
    "SESSION_TOKEN_ENV",
    "SIGN_IN_HINT",
    "Arn",
    "AwsCliError",
    "AwsCliRunner",
    "AwsServiceClient",
    "CachingCredentials",
    "CliCredentials",
    "CredentialSource",
    "Credentials",
    "EnvironmentCredentials",
    "Profile",
    "Signer",
    "across",
    "credentials_for",
    "endpoint",
    "home_region",
    "partition",
    "region_from_env",
    "require_profile_name",
    "require_region",
    "resolve",
    "sign",
]
