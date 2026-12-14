"""What everything that changes a tenant or a site shares: one change as a person is shown
it, the words for what became of it, and carrying plans out within a limit.

A feature plans its own changes (``microsoft.incidents.changes``, ``atlassian.jira.changes``).
Its plan is whatever it needs to make them, with the ``changes`` a person is shown and a
``problem`` saying why the thing cannot be changed at all. ``carry_out`` then makes each
plan's changes, or only says what it would do: nothing unless told to write, nothing at all
when more would change than the limit, and nothing more after a change fails.
"""

from __future__ import annotations

from collections.abc import Callable, Iterable
from dataclasses import dataclass
from typing import Any, Generic, Protocol, TypeVar

from libre_devops_helpers.core.errors import ApiError, InputError

# The most one run changes unless told: a slip in a list is caught before it is a hundred
# things changed.
MAX_CHANGES = 20

# What happened to something, or would.
TO_CHANGE = "to change"
CHANGED = "changed"
AS_ASKED = "as asked already"
FAILED = "failed"
NOT_ATTEMPTED = "not attempted"


@dataclass(frozen=True)
class Change:
    """One thing that would change: what (``status``, ``tags``, ``comment`` and so on), and
    its value before and after. A list is a list; nothing is None."""

    field: str
    before: Any
    after: Any


class Planned(Protocol):
    """What ``carry_out`` needs of a plan: its changes, and why it can have none."""

    @property
    def changes(self) -> tuple[Change, ...]:
        """What would change. Empty when everything is as asked already."""

    @property
    def problem(self) -> str:
        """Why the thing cannot be changed at all, or nothing."""


P = TypeVar("P", bound=Planned)


@dataclass(frozen=True)
class Outcome(Generic[P]):
    """A plan, and what became of it: to change, changed, as asked already, failed, not
    attempted, or the plan's problem."""

    plan: P
    result: str


def carry_out(
    plans: Iterable[P],
    change: Callable[[P], None],
    *,
    write: bool,
    what: str,
    limit: int = MAX_CHANGES,
) -> tuple[tuple[Outcome[P], ...], ApiError | None]:
    """What became of each of ``plans``, in order, and the error that stopped the changes
    if one did. ``change`` makes one plan's changes; ``what`` names the things changed
    (``incidents``), for the error. Nothing is changed unless ``write``, and nothing at all
    when more would change than ``limit``. After a failure the rest are not attempted."""
    planned = list(plans)
    to_change = sum(1 for one in planned if one.changes)
    if write and to_change > limit:
        raise InputError(
            f"{to_change} {what} would change, and the most in one run is {limit}",
            hint="run it without writing to see them, then raise the limit",
        )
    outcomes: list[Outcome[P]] = []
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
                change(one)
            except ApiError as exc:
                stopped = exc
            outcomes.append(Outcome(one, CHANGED if stopped is None else FAILED))
    return tuple(outcomes), stopped
