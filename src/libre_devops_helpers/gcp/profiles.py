"""Which gcloud configuration a command signs in with, and the project it reads.

gcloud's own configurations already say who you are and which project you work in, so there
is no section of ldo's own config to repeat it in: a profile here is one of gcloud's
configurations, by its name there, or none for the one gcloud has active.

The project is the first of these that is set: the one asked for, ``CLOUDSDK_CORE_PROJECT``,
``GOOGLE_CLOUD_PROJECT``, ``GOOGLE_PROJECT``, and then the configuration's own. There may be
none at all.
"""

from __future__ import annotations

import re
from collections.abc import Mapping
from dataclasses import dataclass

from libre_devops_helpers.core.errors import InputError
from libre_devops_helpers.gcp.process import GcloudError, GcloudRunner, clean_stderr, hint_for

# The variables a project is read from, the first that is set winning: gcloud's, then the
# two that Google's libraries and Terraform's provider read.
PROJECT_ENV = ("CLOUDSDK_CORE_PROJECT", "GOOGLE_CLOUD_PROJECT", "GOOGLE_PROJECT")
# A configuration's name goes to gcloud as an argument, so it may not look like an option.
_NAME = re.compile(r"[a-z][a-z0-9-]{0,63}")
# A project's id, or its number: either goes into a URL's path.
_PROJECT = re.compile(r"[a-z][a-z0-9-]{4,28}[a-z0-9]|[0-9]{1,20}")


@dataclass(frozen=True)
class Profile:
    """A gcloud configuration (``name`` None for the one gcloud has active) and a project,
    which is None when nothing names one."""

    name: str | None
    project: str | None

    @property
    def label(self) -> str:
        """The configuration's name, or how to say there is none."""
        return self.name or "(gcloud's active configuration)"


def require_configuration_name(value: str) -> str:
    """``value`` as a gcloud configuration's name, or an InputError when it could not be one."""
    name = value.strip()
    if not _NAME.fullmatch(name):
        raise InputError(
            f"{value!r} is not a gcloud configuration name",
            hint="'gcloud config configurations list' lists the configurations gcloud has",
        )
    return name


def require_project_id(value: str) -> str:
    """``value`` as a project's id (``my-project-123``) or number, or an InputError saying
    what one looks like."""
    project = value.strip()
    if not _PROJECT.fullmatch(project):
        raise InputError(
            f"{value!r} is not a Google Cloud project",
            hint="give a project's id, such as my-project-123, or its number",
        )
    return project


def project_from_env(environ: Mapping[str, str]) -> str | None:
    """The project the environment names, or None when it names none."""
    for name in PROJECT_ENV:
        value = environ.get(name, "").strip()
        if value:
            return require_project_id(value)
    return None


def resolve(
    name: str | None,
    project: str | None,
    environ: Mapping[str, str],
    runner: GcloudRunner | None = None,
) -> Profile:
    """The configuration called ``name`` (None: gcloud's active one), with ``project`` when
    one is given, else the project the environment or the configuration names."""
    chosen = require_configuration_name(name) if name else None
    if project:
        return Profile(chosen, require_project_id(project))
    found = project_from_env(environ) or _configured_project(runner or GcloudRunner(), chosen)
    return Profile(chosen, found)


def _configured_project(runner: GcloudRunner, configuration: str | None) -> str | None:
    """The project gcloud's ``configuration`` names, or None when it names none."""
    args = ["config", "get-value", "project"]
    if configuration:
        args += ["--configuration", configuration]
    try:
        outcome = runner.attempt(*args)
    except GcloudError:
        # Without a gcloud that runs there is no configuration to read a project from.
        # Asking it for a token says what is wrong with it, when it is that which is needed.
        return None
    if outcome.code != 0:
        detail = clean_stderr(outcome.err) or f"exit code {outcome.code}"
        raise GcloudError(
            f"gcloud config get-value project failed: {detail}", hint=hint_for(detail)
        )
    # gcloud says "(unset)" on stderr, and nothing on stdout, when there is none.
    return require_project_id(outcome.out) if outcome.out.strip() else None
