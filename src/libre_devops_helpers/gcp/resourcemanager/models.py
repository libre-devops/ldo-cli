"""A project as Cloud Resource Manager gives it."""

from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass
from datetime import datetime
from typing import Any

from libre_devops_helpers.core import fields

ACTIVE = "ACTIVE"


@dataclass(frozen=True)
class Project:
    """One project. ``id`` is the name people give it and ``number`` the one Google does;
    ``parent`` is the organisation or folder it is in (``organizations/123``), or empty
    for a project with neither."""

    id: str
    number: str
    name: str
    parent: str
    state: str
    labels: Mapping[str, str]
    created: datetime | None = None

    @property
    def active(self) -> bool:
        """Whether the project is in use, and not waiting to be deleted."""
        return self.state == ACTIVE

    @classmethod
    def from_json(cls, data: Mapping[str, Any]) -> Project:
        """A project as ``projects.get`` and ``projects.search`` give it."""
        labels = {}
        for key, value in fields.mapping(data.get("labels")).items():
            labels[str(key)] = str(value)
        return cls(
            id=fields.text(data, "projectId"),
            # Its resource name is "projects/" and then its number.
            number=fields.text(data, "name").rpartition("/")[2],
            name=fields.text(data, "displayName"),
            parent=fields.text(data, "parent"),
            state=fields.text(data, "state"),
            labels=labels,
            created=fields.when(data, "createTime"),
        )
