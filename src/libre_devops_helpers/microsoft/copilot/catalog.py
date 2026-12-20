"""The organisation's app catalog, through Graph: list the apps it holds, and publish an app
package (a Microsoft 365 Copilot agent is one) or a new version of one.

Graph keeps an app under an id of its own, and the id in the package's manifest as the
app's ``externalId``. Each version of an app is an app definition, with its publishing
state: ``published``, ``submitted`` (waiting for an administrator's review) or
``rejected``.

Publishing (``publish`` and ``update``) is the only thing here that is not reading, and
Graph takes it only from a signed-in user: it has no application permission for it. A
command offers it behind an explicit flag, after showing what it would do
(``publishing``).

There is no call that reads one app by its id, so ``app`` lists the catalog filtered on the
id. A package with mistakes in its manifest can be answered with an error in a body whose
status is 200, so every answer to a publish is read for an error as well
(https://learn.microsoft.com/graph/api/teamsapp-publish).
"""

from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass
from datetime import datetime
from typing import Any

from libre_devops_helpers.core import fields
from libre_devops_helpers.core.errors import AmbiguousError, ApiError, NotFoundError
from libre_devops_helpers.core.util import odata_string, require_guid
from libre_devops_helpers.microsoft.api_clients import GraphServiceClient

_PATH = "/v1.0/appCatalogs/teamsApps"
ORGANIZATION = "organization"
PUBLISHED = "published"
SUBMITTED = "submitted"
REJECTED = "rejected"
_ZIP = {"Content-Type": "application/zip"}
_EXPAND = {"$expand": "appDefinitions"}
ID_HINT = "give the id apps list shows, or the id in the package's manifest"

# What Graph says when it refuses a package, and what to do about each.
_REFUSALS = (
    (
        "VersionHasMajorLessThan1",
        "the catalog takes no version starting with 0: give the app 1.0.0 or later in its "
        "manifest.json",
    ),
    (
        "VersionContainsOnlyNumbersDotSeparated",
        "the catalog takes versions of numbers separated by dots only, such as 1.2.0",
    ),
    (
        "UnableToParseTeamsAppManifest",
        "the catalog could not read the package's manifest: check it with copilot validate",
    ),
)
WRITE_HINT = (
    "publishing needs a delegated Graph token with AppCatalog.ReadWrite.All, or "
    "AppCatalog.Submit to submit for review only (--review), and updating an app needs the "
    "Teams Service Administrator role or higher"
)


@dataclass(frozen=True)
class AppDefinition:
    """One version of an app in the catalog, and how far it got: published, submitted for
    review, or rejected."""

    id: str
    teams_app_id: str
    name: str
    version: str
    state: str
    short_description: str
    changed: datetime | None

    @classmethod
    def from_json(cls, data: Mapping[str, Any]) -> AppDefinition:
        """A definition from Graph's JSON."""
        return cls(
            id=fields.text(data, "id"),
            teams_app_id=fields.text(data, "teamsAppId"),
            name=fields.text(data, "displayName"),
            version=fields.text(data, "version"),
            state=fields.text(data, "publishingState"),
            short_description=fields.text(data, "shortDescription"),
            changed=fields.when(data, "lastModifiedDateTime"),
        )


@dataclass(frozen=True)
class CatalogApp:
    """An app in the catalog: Graph's ``id`` for it, the id its manifest gives
    (``external_id``), how it was given out (``organization`` for the organisation's own),
    and its versions, oldest first."""

    id: str
    external_id: str
    name: str
    distribution_method: str
    definitions: tuple[AppDefinition, ...] = ()

    @classmethod
    def from_json(cls, data: Mapping[str, Any]) -> CatalogApp:
        """An app from Graph's JSON, with its definitions when they were asked for."""
        definitions = [
            AppDefinition.from_json(fields.mapping(item))
            for item in fields.items(data.get("appDefinitions"))
        ]
        definitions.sort(key=lambda found: version_key(found.version) or ())
        return cls(
            id=fields.text(data, "id"),
            external_id=fields.text(data, "externalId"),
            name=fields.text(data, "displayName"),
            distribution_method=fields.text(data, "distributionMethod"),
            definitions=tuple(definitions),
        )

    @property
    def latest(self) -> AppDefinition | None:
        """The app's latest version, whatever its state, or None when none was read."""
        return self.definitions[-1] if self.definitions else None

    @property
    def organisation_owned(self) -> bool:
        """Whether the app is the organisation's own, which only it can update. Graph
        writes the value both ``organization`` and ``Organization``."""
        return self.distribution_method.casefold() == ORGANIZATION


def version_key(version: str) -> tuple[int, ...] | None:
    """A version of numbers separated by dots, as numbers to compare, or None for one that
    is not written so (the catalog takes no other)."""
    parts = version.strip().split(".")
    if not all(part.isdigit() and part.isascii() for part in parts):
        return None
    return tuple(int(part) for part in parts)


class CatalogClient(GraphServiceClient):
    """The organisation's app catalog. Close it (or use ``with``) when done."""

    API_NAME = "App catalog (Microsoft Graph)"

    def apps(self) -> list[CatalogApp]:
        """The organisation's own apps, each with its versions."""
        params = {"$filter": f"distributionMethod eq {odata_string(ORGANIZATION)}", **_EXPAND}
        return [CatalogApp.from_json(item) for item in self.api.get_all(_PATH, params=params)]

    def app(self, ref: str) -> CatalogApp:
        """The app with Graph's id ``ref``, or else the one whose manifest's id it is: a
        NotFoundError when there is neither, and an AmbiguousError for a manifest id more
        than one app gives."""
        wanted = require_guid(ref, "an app id", hint=ID_HINT)
        found = self._filtered(f"id eq {odata_string(wanted)}")
        if found:
            return found[0]
        found = self.by_external_id(ref)
        if len(found) > 1:
            ids = ", ".join(app.id for app in found)
            raise AmbiguousError(
                f"{len(found)} apps in the catalog give the manifest id {wanted}: {ids}",
                hint="give the one meant by the id apps list shows",
            )
        if not found:
            raise NotFoundError(f"no app in the catalog has the id {wanted}", hint=ID_HINT)
        return found[0]

    def by_external_id(self, external_id: str) -> list[CatalogApp]:
        """The apps whose manifest gives the id ``external_id``: none, or the one that was
        published from it. The id is sent as it is written (once it is known to be a
        GUID), since the catalog keeps a manifest's id as the manifest wrote it."""
        require_guid(external_id, "a manifest id", hint=ID_HINT)
        return self._filtered(f"externalId eq {odata_string(external_id.strip())}")

    def publish(self, package: bytes, *, review: bool) -> CatalogApp:
        """Publish ``package`` (a zip) as a new app, or with ``review`` submit it for an
        administrator to review, and return the app the catalog made."""
        params = {"requiresReview": "true"} if review else None
        made = self._sent(_PATH, package, params)
        return CatalogApp.from_json(made)

    def update(self, app_id: str, package: bytes, *, review: bool) -> AppDefinition | None:
        """Publish ``package`` as a new version of the app ``app_id`` (Graph's id), or with
        ``review`` submit it for review. The new version's definition, when Graph answers
        with one (it does for a review, and answers a direct publish with nothing)."""
        path = f"{_PATH}/{require_guid(app_id, 'an app id', hint=ID_HINT)}/appDefinitions"
        params = {"requiresReview": "true"} if review else None
        made = self._sent(path, package, params)
        return AppDefinition.from_json(made) if made else None

    def _filtered(self, query: str) -> list[CatalogApp]:
        params = {"$filter": query, **_EXPAND}
        return [CatalogApp.from_json(item) for item in self.api.get_all(_PATH, params=params)]

    def _sent(self, path: str, package: bytes, params: Mapping[str, str] | None) -> dict[str, Any]:
        # An app published twice is two apps (or a refusal), so this is never sent again on
        # a timeout or a 5xx.
        try:
            answer = self.api.request(
                "POST",
                path,
                params=params,
                headers=_ZIP,
                content=package,
                allow_empty=True,
                idempotent=False,
            )
        except ApiError as exc:
            raise explained(exc) from None
        if "error" in answer:
            raise explained(refusal(self.api.name, answer))
        return answer


def refusal(name: str, answer: Mapping[str, Any]) -> ApiError:
    """The error an answer holds in its body, with the problems Graph found in the package
    one after another."""
    error = fields.mapping(answer.get("error"))
    inner = fields.mapping(error.get("innerError"))
    code = fields.text(inner, "code") or fields.text(error, "code")
    problems = [_problem(fields.mapping(item)) for item in fields.items(inner.get("details"))]
    said = "; ".join(problems) or fields.text(error, "message") or "the package was refused"
    return ApiError(f"{name}: {said}", code=code or None)


def _problem(detail: Mapping[str, Any]) -> str:
    """One problem Graph found in a package: where, what, and its code."""
    where = fields.text(detail, "target") or "manifest"
    code = fields.text(detail, "code")
    return f"{where}: {fields.text(detail, 'message')}" + (f" ({code})" if code else "")


def explained(exc: ApiError) -> ApiError:
    """``exc`` with what to do about it, when what Graph said is one this knows."""
    text = f"{exc.code or ''} {exc}"
    for marker, hint in _REFUSALS:
        if marker.casefold() in text.casefold():
            return _hinted(exc, hint)
    if exc.status in (401, 403):
        return _hinted(exc, WRITE_HINT)
    return exc


def _hinted(exc: ApiError, hint: str) -> ApiError:
    return ApiError(
        str(exc), status=exc.status, code=exc.code, request_id=exc.request_id, hint=hint
    )
