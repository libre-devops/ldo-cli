"""The Resource Groups Tagging API: the tagged resources of one region."""

from __future__ import annotations

import re
from collections.abc import Mapping, Sequence
from typing import Any

from libre_devops_helpers.aws.clients import AwsServiceClient
from libre_devops_helpers.aws.tagging.models import TaggedResource
from libre_devops_helpers.core import fields
from libre_devops_helpers.core.errors import InputError

# The most resources AWS gives in one reply.
PAGE = 100
_TARGET = "ResourceGroupsTaggingAPI_20170126.GetResources"
_TYPE = re.compile(r"[a-z0-9-]+(:[A-Za-z0-9_./-]+)?")


class TaggingClient(AwsServiceClient):
    """Reads the tagging API in one region."""

    SERVICE = "tagging"
    API_NAME = "AWS Resource Groups Tagging"

    def resources(
        self, types: Sequence[str] = (), tags: Mapping[str, Sequence[str]] | None = None
    ) -> list[TaggedResource]:
        """The region's resources that are, or once were, tagged.

        ``types`` keeps only those of a service (``s3``) or one of its resource types
        (``ec2:instance``). ``tags`` keeps only those with every tag named, each with one
        of the values given for it, or with any value when none is given.
        """
        payload: dict[str, Any] = {"ResourcesPerPage": PAGE}
        if types:
            payload["ResourceTypeFilters"] = [require_resource_type(item) for item in types]
        if tags:
            payload["TagFilters"] = [
                {"Key": key, "Values": list(values)} for key, values in tags.items()
            ]
        found: list[TaggedResource] = []
        while True:
            reply = self.call(_TARGET, payload)
            listed = fields.items(reply.get("ResourceTagMappingList"))
            found += [TaggedResource.from_json(item) for item in listed]
            token = fields.text(reply, "PaginationToken")
            if not token:
                return found
            payload["PaginationToken"] = token


def require_resource_type(value: str) -> str:
    """``value`` as a resource type to filter by (``ec2:instance``, or ``s3`` for all of a
    service's), or an InputError saying what one looks like."""
    text = value.strip()
    if not _TYPE.fullmatch(text):
        raise InputError(
            f"{value!r} is not an AWS resource type",
            hint="give a service, such as s3, or one of its types, such as ec2:instance",
        )
    return text


def tag_filters(pairs: Sequence[str]) -> dict[str, list[str]]:
    """Tags to filter by, from what a person types: ``KEY=VALUE`` for a tag with that
    value, ``KEY`` for one with any. A key given twice takes either of its values."""
    found: dict[str, list[str]] = {}
    for pair in pairs:
        key, equals, value = pair.partition("=")
        if not key.strip():
            raise InputError(
                f"{pair!r} names no tag", hint="give a tag as KEY=VALUE, or KEY for any value"
            )
        values = found.setdefault(key.strip(), [])
        if equals and value not in values:
            values.append(value)
    return found
