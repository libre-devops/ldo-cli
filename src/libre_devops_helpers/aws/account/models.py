"""A region as an account sees it: whether the account may use it."""

from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass
from typing import Any

from libre_devops_helpers.core import fields

# The statuses of a region that can be used now. The older regions are on for every
# account; the newer ones are off until an account opts in, which takes a while each way.
USABLE = frozenset({"ENABLED", "ENABLED_BY_DEFAULT"})


@dataclass(frozen=True)
class Region:
    """One region and where the account stands with it: ``ENABLED_BY_DEFAULT``,
    ``ENABLED``, ``ENABLING``, ``DISABLING`` or ``DISABLED``."""

    name: str
    status: str

    @property
    def enabled(self) -> bool:
        """Whether the account can use the region now."""
        return self.status in USABLE

    @classmethod
    def from_json(cls, data: Mapping[str, Any]) -> Region:
        """A region as ``ListRegions`` gives it."""
        return cls(fields.text(data, "RegionName"), fields.text(data, "RegionOptStatus"))
