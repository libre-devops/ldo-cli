"""Amazon Resource Names: ``arn:partition:service:region:account:resource``.

Read one with ``parse``, never by splitting on ``:`` or ``/``: the resource part holds both,
and the region and account are empty for a resource that has none (an S3 bucket has neither,
an IAM role no region).
"""

from __future__ import annotations

import re
from dataclasses import dataclass

from libre_devops_helpers.core.errors import InputError

_PARTS = 6
_KIND = re.compile(r"[/:]")


@dataclass(frozen=True)
class Arn:
    """One ARN's parts. ``resource`` is all that follows the account, as it was written."""

    partition: str
    service: str
    region: str
    account: str
    resource: str

    @property
    def kind(self) -> str:
        """What sort of resource it is: the resource part up to its first ``/`` or ``:``
        (``role``, ``assumed-role``, ``user``), or all of it when it has neither (``root``)."""
        return _KIND.split(self.resource, maxsplit=1)[0]

    @property
    def name(self) -> str:
        """The resource part after its kind (a role with its path, a function's name), or
        the empty string when the kind is all there is."""
        parts = _KIND.split(self.resource, maxsplit=1)
        return parts[1] if len(parts) > 1 else ""

    def __str__(self) -> str:
        return ":".join(
            ["arn", self.partition, self.service, self.region, self.account, self.resource]
        )


def parse(value: str) -> Arn:
    """``value`` as an ARN, or an InputError when it is not one."""
    parts = value.strip().split(":", _PARTS - 1)
    if len(parts) != _PARTS or parts[0] != "arn" or not all((parts[1], parts[2], parts[5])):
        raise InputError(
            f"{value!r} is not an ARN",
            hint="an ARN reads arn:partition:service:region:account:resource",
        )
    return Arn(*parts[1:])
