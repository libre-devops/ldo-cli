"""A resource as the tagging API gives it: its ARN and its tags."""

from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass
from typing import Any

from libre_devops_helpers.aws import arns
from libre_devops_helpers.core import fields
from libre_devops_helpers.core.errors import InputError


@dataclass(frozen=True)
class TaggedResource:
    """One resource. ``kind`` and ``name`` are read from its ARN: a function's are
    ``function`` and its name, and a bucket, whose ARN is its name alone, has no kind."""

    arn: str
    tags: Mapping[str, str]
    service: str = ""
    region: str = ""
    account_id: str = ""
    kind: str = ""
    name: str = ""

    @classmethod
    def from_json(cls, data: Mapping[str, Any]) -> TaggedResource:
        """A resource as ``GetResources`` gives it."""
        text = fields.text(data, "ResourceARN")
        tags = {}
        for tag in fields.items(data.get("Tags")):
            pair = fields.mapping(tag)
            tags[fields.text(pair, "Key")] = fields.text(pair, "Value")
        try:
            arn = arns.parse(text)
        except InputError:
            return cls(text, tags)
        named = bool(arn.name)
        return cls(
            arn=text,
            tags=tags,
            service=arn.service,
            region=arn.region,
            account_id=arn.account,
            kind=arn.kind if named else "",
            name=arn.name if named else arn.resource,
        )
