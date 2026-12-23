"""Publishing an app package to the organisation's app catalog, or a new version of an app
already there.

``read_package`` reads what a plan needs from the package's ``manifest.json``: the app's
id, version and name. ``plan_new`` and ``plan_update`` compare the package with the
catalog as it stands and give the changes a person is shown, so a second run publishes
nothing: an app the catalog holds already is not published again, and a version it has
already is as asked. ``carry_out`` then sends each plan through a client, or only says
what it would do, by the rules everything that changes a tenant shares
(``core.changes``).

Graph decides the rest: a package it cannot read, or a version it refuses, is explained,
not answered. The catalog can take a day or two to list an app just published, so a run
straight after another may not see it yet, and Graph then refuses the second app with the
same manifest id.
"""

from __future__ import annotations

import io
import json
import zipfile
from collections.abc import Iterable
from dataclasses import dataclass, field
from pathlib import Path
from typing import Protocol

from libre_devops_helpers.core import changes as shared
from libre_devops_helpers.core import fields
from libre_devops_helpers.core.changes import (
    AS_ASKED,
    CHANGED,
    FAILED,
    MAX_CHANGES,
    NOT_ATTEMPTED,
    TO_CHANGE,
    Change,
)
from libre_devops_helpers.core.errors import ApiError, InputError
from libre_devops_helpers.core.util import is_guid
from libre_devops_helpers.microsoft.copilot import packages
from libre_devops_helpers.microsoft.copilot.catalog import (
    PUBLISHED,
    REJECTED,
    SUBMITTED,
    AppDefinition,
    CatalogApp,
    version_key,
)

__all__ = [
    "AS_ASKED",
    "CHANGED",
    "FAILED",
    "MAX_CHANGES",
    "NOT_ATTEMPTED",
    "SUBMITTED_FOR_REVIEW",
    "TO_CHANGE",
    "Outcome",
    "Package",
    "Plan",
    "Publisher",
    "carry_out",
    "plan_new",
    "plan_update",
    "read_package",
]

# What became of a package, beside the words every change shares: it went to an
# administrator to review, and is not published until they approve it.
SUBMITTED_FOR_REVIEW = "submitted for review"
MANIFEST = "manifest.json"


@dataclass(frozen=True)
class Package:
    """An app package to publish: where it is, its bytes, and the ``app_id``, ``version``
    and ``name`` its manifest gives."""

    path: Path
    content: bytes = field(repr=False)
    app_id: str
    version: str
    name: str


@dataclass(frozen=True)
class Plan:
    """What publishing one package would change: a new app in the catalog (``app`` None)
    or a new version of ``app``, published or, with ``review``, submitted for review. The
    changes a person is shown are the ``version`` and the ``state`` of the app's latest
    version. ``problem`` says why the package is not published at all."""

    package: Package
    app: CatalogApp | None = None
    review: bool = False
    changes: tuple[Change, ...] = ()
    problem: str = ""


# A plan, and what became of it: to change, changed, submitted for review, as asked
# already, failed, not attempted, or the plan's problem.
Outcome = shared.Outcome[Plan]


class Publisher(Protocol):
    """What ``carry_out`` needs of a client: a way to publish a new app, and a new version
    of one."""

    def publish(self, package: bytes, *, review: bool) -> CatalogApp:
        """Publish ``package`` as a new app."""

    def update(self, app_id: str, package: bytes, *, review: bool) -> AppDefinition | None:
        """Publish ``package`` as a new version of the app ``app_id``."""


def read_package(path: Path) -> Package:
    """The package at ``path``, with what its manifest says of the app: an InputError for
    a file that is not a zip, or is too big to publish, or holds no readable
    ``manifest.json`` at its root, or one whose id is not a GUID or that has no version."""
    most = packages.MAX_FILE
    try:
        with path.open("rb") as file:
            content = file.read(most + 1)
    except OSError as exc:
        raise InputError(f"cannot read {path}: {exc.strerror or exc}") from None
    if len(content) > most:
        raise InputError(f"{path} is too big to publish: more than {most // (1024 * 1024)} MB")
    manifest = _manifest(path, content)
    app_id = fields.text(manifest, "id").strip()
    if not is_guid(app_id):
        raise InputError(
            f"{path}: the manifest's id is not a GUID: {app_id!r}",
            hint="every app in a catalog has a GUID of its own as its id",
        )
    version = fields.text(manifest, "version").strip()
    if not version:
        raise InputError(f"{path}: the manifest gives the app no version")
    name = fields.text(fields.mapping(manifest.get("name")), "short").strip()
    return Package(path, content, app_id, version, name or app_id)


def _manifest(path: Path, content: bytes) -> dict[str, object]:
    """The JSON of the ``manifest.json`` at the root of the zip at ``path``."""
    if not zipfile.is_zipfile(io.BytesIO(content)):
        raise InputError(f"{path} is not a zip", hint="give the app package's .zip")
    text = packages.read_member(path, content, MANIFEST)
    if text is None:
        raise InputError(
            f"{path} has no {MANIFEST} at its root",
            hint="an app package holds manifest.json beside its icons, in no folder",
        )
    try:
        manifest = json.loads(text.decode("utf-8-sig"))
    except (UnicodeDecodeError, ValueError) as exc:
        raise InputError(f"{path}: {MANIFEST} is not JSON: {exc}") from None
    except RecursionError:
        raise InputError(f"{path}: {MANIFEST} is nested too deep to read") from None
    if not isinstance(manifest, dict):
        raise InputError(f"{path}: {MANIFEST} is not a JSON object")
    return manifest


def plan_new(package: Package, found: Iterable[CatalogApp], *, review: bool = False) -> Plan:
    """What publishing ``package`` as a new app would change, given the apps ``found`` in
    the catalog with its manifest's id. One there already is not published again."""
    there = list(found)
    if there:
        app = there[0]
        return Plan(
            package,
            app,
            review,
            problem=f"in the catalog already as {app.id} (a new version goes with --update "
            f"{app.id})",
        )
    problem = _unreadable(package)
    if problem:
        return Plan(package, None, review, problem=problem)
    changes = (
        Change("version", None, package.version),
        Change("state", None, SUBMITTED if review else PUBLISHED),
    )
    return Plan(package, None, review, changes)


def plan_update(package: Package, app: CatalogApp, *, review: bool = False) -> Plan:
    """What publishing ``package`` as a new version of ``app`` would change. A version the
    app has published already is as asked; one waiting for review, or rejected, or older
    than the app's latest, is left alone, with why."""
    problem = _not_updatable(package, app) or _unreadable(package)
    if problem:
        return Plan(package, app, review, problem=problem)
    same = [one for one in app.definitions if one.version == package.version]
    if same:
        return Plan(package, app, review, problem=_held_already(same[-1], review))
    latest = app.latest
    wanted = SUBMITTED if review else PUBLISHED
    changes = [Change("version", latest.version if latest else None, package.version)]
    if latest is None or latest.state != wanted:
        changes.append(Change("state", latest.state if latest else None, wanted))
    return Plan(package, app, review, tuple(changes))


def _not_updatable(package: Package, app: CatalogApp) -> str:
    """Why ``package`` cannot be a new version of ``app``, or nothing."""
    if not app.organisation_owned:
        return f"a {app.distribution_method or 'store'} app, which only its publisher updates"
    if app.external_id.casefold() != package.app_id.casefold():
        return (
            f"published from another manifest: the app's manifest id is {app.external_id}, "
            f"the package's {package.app_id}"
        )
    newer = [
        one.version
        for one in app.definitions
        if (version_key(one.version) or ()) > (version_key(package.version) or ())
    ]
    if newer:
        return (
            f"at version {newer[-1]} in the catalog already, later than the package's "
            f"{package.version}"
        )
    return ""


def _unreadable(package: Package) -> str:
    """Why the catalog would refuse the package's version, or nothing."""
    key = version_key(package.version)
    if key is None:
        return (
            f"given the version {package.version!r}, and the catalog takes only numbers "
            "separated by dots, such as 1.2.0"
        )
    if key[0] < 1:
        return f"given the version {package.version}, and the catalog takes none starting with 0"
    return ""


def _held_already(held: AppDefinition, review: bool) -> str:
    """What becomes of a package whose version the app holds already: nothing, as asked,
    when it is published (or waits for the review asked for); else why it is left alone."""
    if held.state == PUBLISHED or (review and held.state == SUBMITTED):
        return ""
    if held.state == SUBMITTED:
        return f"waiting for review of version {held.version} already"
    if held.state == REJECTED:
        return f"rejected at version {held.version} (a later version can be published)"
    return f"at version {held.version} in the catalog already ({held.state or 'state unknown'})"


def carry_out(
    client: Publisher, plans: Iterable[Plan], *, write: bool, limit: int = MAX_CHANGES
) -> tuple[tuple[Outcome, ...], ApiError | None]:
    """What became of each of ``plans``, in order, and the error that stopped the
    publishing if one did. Nothing is sent unless ``write``, and nothing at all when more
    packages would change than ``limit``. A package submitted for review is
    ``SUBMITTED_FOR_REVIEW`` rather than changed; after a failure the rest are not
    attempted."""

    def send(planned: Plan) -> None:
        content = planned.package.content
        if planned.app is None:
            client.publish(content, review=planned.review)
        else:
            client.update(planned.app.id, content, review=planned.review)

    outcomes, stopped = shared.carry_out(plans, send, write=write, what="apps", limit=limit)
    return tuple(_settled(outcome) for outcome in outcomes), stopped


def _settled(outcome: Outcome) -> Outcome:
    """A package sent for review waits for it, rather than being published."""
    if outcome.result == CHANGED and outcome.plan.review:
        return shared.Outcome(outcome.plan, SUBMITTED_FOR_REVIEW)
    return outcome
