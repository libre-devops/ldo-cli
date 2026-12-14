"""Changing an incident: who has it, where it stands, what it was, its tags and comments.

``plan`` compares what is asked with the incident as it stands and gives only the
difference: the changes a person is shown, the body of the one PATCH that makes them, and a
comment to add. So asking twice changes nothing the second time, and a dry run shows what a
real one would send. ``carry_out`` then makes each plan's changes through a client, or only
says what it would do.

What Graph takes is in its reference for updating an incident. Which determinations a
classification takes is in Defender XDR's own reference: the portal offers the two as one
choice, so one is never given here without the other.
"""

from __future__ import annotations

import re
from collections.abc import Iterable, Mapping, Sequence
from dataclasses import dataclass, field, replace
from typing import Any, Protocol

from libre_devops_helpers.core.errors import ApiError, InputError
from libre_devops_helpers.core.util import ascii_lower
from libre_devops_helpers.microsoft.incidents.models import Incident

# The most incidents one run changes unless told: a slip in a list is caught before it is
# a hundred incidents closed.
MAX_CHANGES = 20
# Graph's value for a classification, or a determination, that has not been set.
NOT_SET = "unknown"
# What a person types, and Graph's value. "not-set" takes a classification away.
CLASSIFICATIONS = {
    "true-positive": "truePositive",
    "informational": "informationalExpectedActivity",
    "false-positive": "falsePositive",
    "not-set": NOT_SET,
}
# The determinations each classification takes, as the Defender portal offers them.
DETERMINATIONS: dict[str, tuple[str, ...]] = {
    "truePositive": (
        "multiStagedAttack",
        "maliciousUserActivity",
        "compromisedAccount",
        "malware",
        "phishing",
        "unwantedSoftware",
        "other",
    ),
    "informationalExpectedActivity": (
        "securityTesting",
        "lineOfBusinessApplication",
        "confirmedActivity",
        "other",
    ),
    "falsePositive": ("notMalicious", "notEnoughDataToValidate", "other"),
}
# The statuses a person may give an incident. Graph has two more: redirected, which it
# gives an incident merged into another, and awaitingAction, which only Defender Experts set.
GIVEN_STATUSES = {"active": "active", "in-progress": "inProgress", "resolved": "resolved"}
RESOLVED = "resolved"
REDIRECTED = "redirected"

# What happened to an incident, or would.
TO_CHANGE = "to change"
CHANGED = "changed"
AS_ASKED = "as asked already"
FAILED = "failed"
NOT_ATTEMPTED = "not attempted"

# The order a PATCH's properties are written in.
_SENT = (
    "assignedTo",
    "status",
    "classification",
    "determination",
    "resolvingComment",
    "customTags",
)
_CAPITAL = re.compile(r"(?<!^)(?=[A-Z])")
_CONTROL = re.compile(r"[\x00-\x1f\x7f]")


@dataclass(frozen=True)
class Asked:
    """What to make of an incident, in Graph's values. Each part is None, or empty, when it
    is to be left alone; ``assigned_to`` of ``""`` assigns the incident to nobody."""

    assigned_to: str | None = None
    status: str | None = None
    classification: str | None = None
    determination: str | None = None
    resolving_comment: str | None = None
    add_tags: tuple[str, ...] = ()
    remove_tags: tuple[str, ...] = ()
    comment: str | None = None


@dataclass(frozen=True)
class Change:
    """One thing about an incident that would change: what (``assigned_to``, ``status``,
    ``classification``, ``determination``, ``resolving_comment``, ``tags`` or ``comment``),
    and its value before and after. Tags are lists; nothing is None."""

    field: str
    before: Any
    after: Any


@dataclass(frozen=True)
class Plan:
    """What would change about one incident: the changes, the body of the PATCH that makes
    them (empty when there is nothing to send), and a comment to add. ``problem`` says why
    an incident cannot be changed at all (it was merged into another)."""

    incident: Incident
    changes: tuple[Change, ...] = ()
    body: Mapping[str, Any] = field(default_factory=dict)
    comment: str | None = None
    problem: str = ""


@dataclass(frozen=True)
class Outcome:
    """A plan, and what became of it: to change, changed, as asked already, failed, not
    attempted, or the plan's problem."""

    plan: Plan
    result: str


class Changer(Protocol):
    """What ``carry_out`` needs of a client: a way to make one plan's changes."""

    def change(self, planned: Plan) -> None:
        """Make the changes ``planned`` holds."""


def typed(value: str) -> str:
    """One of Graph's values as a person types it: ``multiStagedAttack`` is
    ``multi-staged-attack``."""
    return _CAPITAL.sub("-", value).lower()


def status_named(name: str) -> str:
    """Graph's status for the one a person typed. InputError for one that cannot be given."""
    status = GIVEN_STATUSES.get(name.strip().lower())
    if status is None:
        raise InputError(f"unknown status {name!r}", hint=f"use one of {', '.join(GIVEN_STATUSES)}")
    return status


def classified(name: str, determination: str | None) -> tuple[str, str]:
    """Graph's classification and determination for the two a person typed. ``not-set``
    takes none; every other classification needs one of its own."""
    classification = CLASSIFICATIONS.get(name.strip().lower())
    if classification is None:
        raise InputError(
            f"unknown classification {name!r}", hint=f"use one of {', '.join(CLASSIFICATIONS)}"
        )
    if classification == NOT_SET:
        if determination is not None:
            raise InputError("not-set takes no determination")
        return NOT_SET, NOT_SET
    allowed = {typed(value): value for value in DETERMINATIONS[classification]}
    hint = f"{name.strip().lower()} takes one of {', '.join(allowed)}"
    if determination is None:
        raise InputError("a classification needs its determination", hint=hint)
    found = allowed.get(determination.strip().lower())
    if found is None:
        raise InputError(
            f"{determination!r} is not a determination of {name.strip().lower()}", hint=hint
        )
    return classification, found


def check(asked: Asked) -> Asked:
    """``asked`` with its text trimmed, once it is something Graph would take. InputError
    for nothing asked, a value that is not one, or parts that do not go together."""
    if asked == Asked():
        raise InputError("nothing to change")
    cleaned = replace(
        asked,
        assigned_to=None if asked.assigned_to is None else _line(asked.assigned_to, "an owner"),
        resolving_comment=_text(asked.resolving_comment, "the reason an incident was resolved"),
        add_tags=_tags(asked.add_tags),
        remove_tags=_tags(asked.remove_tags),
        comment=_text(asked.comment, "a comment"),
    )
    if cleaned.status is not None and cleaned.status not in GIVEN_STATUSES.values():
        raise InputError(f"an incident cannot be given the status {cleaned.status!r}")
    _check_classification(cleaned)
    if cleaned.resolving_comment is not None and cleaned.status != RESOLVED:
        raise InputError("only an incident being resolved takes the reason it was resolved")
    both = [tag for tag in cleaned.add_tags if tag in cleaned.remove_tags]
    if both:
        raise InputError(f"a tag cannot be both added and removed: {', '.join(both)}")
    return cleaned


def plan(incident: Incident, asked: Asked) -> Plan:
    """What ``asked`` (checked first) would change about ``incident`` as it stands."""
    wanted = check(asked)
    if incident.status == REDIRECTED:
        into = incident.redirected_to or "another incident"
        return Plan(incident, problem=f"merged into {into}")
    changes: list[Change] = []
    body: dict[str, Any] = {}
    for name, sent, before, after in _values(incident, wanted):
        if before != after:
            changes.append(Change(name, before, after))
            body[sent] = after
    if "classification" in body or "determination" in body:
        # The two are one choice, so Graph is sent both whenever either changes.
        body["classification"] = wanted.classification
        body["determination"] = wanted.determination or NOT_SET
    body = {name: body[name] for name in _SENT if name in body}
    comment = wanted.comment
    if comment is not None and comment in {said.strip() for said in incident.comments}:
        # Said already: a comment cannot be taken back, so a second run adds no second one.
        comment = None
    if comment is not None:
        changes.append(Change("comment", None, comment))
    return Plan(incident, tuple(changes), body, comment)


def carry_out(
    client: Changer, plans: Iterable[Plan], *, write: bool, limit: int = MAX_CHANGES
) -> tuple[tuple[Outcome, ...], ApiError | None]:
    """What became of each of ``plans``, in order, and the error that stopped the changes
    if one did. Nothing is changed unless ``write``, and nothing at all when more incidents
    would change than ``limit``. After a failure the rest are not attempted."""
    planned = list(plans)
    to_change = sum(1 for one in planned if one.changes)
    if write and to_change > limit:
        raise InputError(
            f"{to_change} incidents would change, and the most in one run is {limit}",
            hint="run it without writing to see them, then raise the limit",
        )
    outcomes: list[Outcome] = []
    stopped: ApiError | None = None
    for one in planned:
        if not one.changes:
            outcomes.append(Outcome(one, one.problem or AS_ASKED))
        elif not write:
            outcomes.append(Outcome(one, TO_CHANGE))
        elif stopped is not None:
            outcomes.append(Outcome(one, NOT_ATTEMPTED))
        else:
            try:
                client.change(one)
            except ApiError as exc:
                stopped = exc
            outcomes.append(Outcome(one, CHANGED if stopped is None else FAILED))
    return tuple(outcomes), stopped


def _values(
    incident: Incident, wanted: Asked
) -> list[tuple[str, str, str | list[str] | None, str | list[str] | None]]:
    """Each thing asked about: its name, the property Graph calls it, and its value as the
    incident has it and as it was asked for. Something not asked about is not here."""
    values: list[tuple[str, str, str | list[str] | None, str | list[str] | None]] = []
    if wanted.assigned_to is not None:
        owner = incident.assigned_to or None
        asked_for = wanted.assigned_to or None
        if ascii_lower(owner or "") == ascii_lower(asked_for or ""):
            asked_for = owner  # the same name, whatever the case of its letters
        values.append(("assigned_to", "assignedTo", owner, asked_for))
    if wanted.status is not None:
        values.append(("status", "status", incident.status, wanted.status))
    if wanted.classification is not None:
        values.append(
            (
                "classification",
                "classification",
                incident.classification or NOT_SET,
                wanted.classification,
            )
        )
        values.append(
            (
                "determination",
                "determination",
                incident.determination or NOT_SET,
                wanted.determination or NOT_SET,
            )
        )
    if wanted.resolving_comment is not None:
        reason = incident.resolving_comment.strip() or None
        values.append(("resolving_comment", "resolvingComment", reason, wanted.resolving_comment))
    if wanted.add_tags or wanted.remove_tags:
        tags = list(incident.custom_tags)
        values.append(("tags", "customTags", tags, _tagged(tags, wanted)))
    return values


def _tagged(tags: Sequence[str], wanted: Asked) -> list[str]:
    """``tags`` without those to remove, then those to add that are not there."""
    kept = [tag for tag in tags if tag not in wanted.remove_tags]
    for tag in wanted.add_tags:
        if tag not in kept:
            kept.append(tag)
    return kept


def _check_classification(asked: Asked) -> None:
    """A classification and its determination go together, as the portal offers them."""
    if asked.classification is None:
        if asked.determination is not None:
            raise InputError("a determination needs its classification")
        return
    if asked.classification == NOT_SET:
        if asked.determination not in {None, NOT_SET}:
            raise InputError("an incident with no classification has no determination")
        return
    allowed = DETERMINATIONS.get(asked.classification)
    if allowed is None:
        raise InputError(f"unknown classification {asked.classification!r}")
    hint = f"it takes one of {', '.join(allowed)}"
    if asked.determination is None:
        raise InputError(f"{asked.classification} needs its determination", hint=hint)
    if asked.determination not in allowed:
        raise InputError(
            f"{asked.determination!r} is not a determination of {asked.classification}", hint=hint
        )


def _line(value: str, what: str) -> str:
    """``value`` trimmed, when it is one line of text."""
    text = value.strip()
    if _CONTROL.search(text):
        raise InputError(f"{what} is one line of text")
    return text


def _text(value: str | None, what: str) -> str | None:
    """``value`` trimmed, when there is something in it; None when it was not given."""
    if value is None:
        return None
    if not value.strip():
        raise InputError(f"{what} cannot be empty")
    return value.strip()


def _tags(tags: Iterable[str]) -> tuple[str, ...]:
    """The tags, trimmed, once each in the order given."""
    cleaned = []
    for tag in tags:
        text = _line(tag, "a tag")
        if not text:
            raise InputError("a tag cannot be empty")
        cleaned.append(text)
    return tuple(dict.fromkeys(cleaned))
