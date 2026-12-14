"""Changing an issue: who has it, where it stands, its labels and its comments.

``plan`` compares what is asked with the issue as it stands and gives only the difference:
the changes a person is shown and, for each, what Jira is sent to make it. So asking twice
changes nothing the second time, and a dry run shows what a real one would send. ``read``
plans for several issues, reading each and then only what the request needs of it: the
people it can be given to, the moves it can make, the comments it has. ``carry_out`` then
makes each plan's changes through a client, or only says what it would do, by the rules
everything that changes a site shares (``core.changes``).

A status is reached by a transition, and which there are depends on the project's workflow
and on where the issue stands. A transition whose screen will not go without a field is
left to Jira, where the screen asks for it.
"""

from __future__ import annotations

import re
from collections.abc import Iterable, Mapping, Sequence
from dataclasses import dataclass, replace
from typing import Any, Protocol

from libre_devops_helpers.atlassian import adf
from libre_devops_helpers.atlassian.jira.models import Issue, Person, Transition
from libre_devops_helpers.core import changes as shared
from libre_devops_helpers.core.changes import (
    AS_ASKED,
    CHANGED,
    FAILED,
    MAX_CHANGES,
    NOT_ATTEMPTED,
    TO_CHANGE,
    Change,
)
from libre_devops_helpers.core.errors import AmbiguousError, ApiError, InputError, NotFoundError
from libre_devops_helpers.core.util import ascii_lower

__all__ = [
    "AS_ASKED",
    "CHANGED",
    "FAILED",
    "MAX_CHANGES",
    "NOT_ATTEMPTED",
    "TO_CHANGE",
    "Asked",
    "Change",
    "Changer",
    "Outcome",
    "Plan",
    "Source",
    "Step",
    "carry_out",
    "check",
    "chosen",
    "plan",
    "read",
]

# The longest label Jira takes.
_LABEL_LENGTH = 255
# How many people a hint names before it stops.
_NAMED = 10
_CONTROL = re.compile(r"[\x00-\x1f\x7f]")
# The control characters a line of a comment cannot hold: all but a tab.
_UNPRINTED = re.compile(r"[\x00-\x08\x0a-\x1f\x7f]")


@dataclass(frozen=True)
class Asked:
    """What to make of an issue. Each part is None, False or empty when it is to be left
    alone. ``assignee`` is the start of a name or an email to find the person by, or ``""``
    for nobody; ``me`` gives the issue to whoever the token is for. ``via`` names the
    transition to take to ``status`` when more than one leads there."""

    assignee: str | None = None
    me: bool = False
    status: str | None = None
    via: str | None = None
    add_labels: tuple[str, ...] = ()
    remove_labels: tuple[str, ...] = ()
    comment: str | None = None


@dataclass(frozen=True)
class Step:
    """One request that makes a change: the change it makes (``assignee``, ``labels``,
    ``status`` or ``comment``) and the body Jira is sent for it."""

    field: str
    body: Mapping[str, Any]


@dataclass(frozen=True)
class Plan:
    """What would change about one issue: the changes (``assignee``, ``labels``, ``status``
    or ``comment``) and the step that makes each, in the order they are sent. ``problem``
    is for the rules shared with other plans: nothing gives an issue one."""

    issue: Issue
    changes: tuple[Change, ...] = ()
    steps: tuple[Step, ...] = ()
    problem: str = ""


# A plan, and what became of it: to change, changed, as asked already, failed or not
# attempted.
Outcome = shared.Outcome[Plan]


class Source(Protocol):
    """What ``read`` needs of a client: an issue, and what planning a change to it takes."""

    def issue(self, key: str, *, description: bool = True) -> Issue:
        """One issue, by its key."""

    def me(self) -> Person:
        """Whoever the token is for."""

    def assignable(self, project: str, query: str) -> list[Person]:
        """The people ``query`` finds who can be given a project's issues."""

    def transitions(self, key: str) -> list[Transition]:
        """The moves an issue can make from where it stands."""

    def comments(self, key: str) -> list[str]:
        """The text of every comment on an issue."""


class Changer(Protocol):
    """What ``carry_out`` needs of a client: a way to make one plan's changes."""

    def change(self, planned: Plan) -> None:
        """Make the changes ``planned`` holds."""


def check(asked: Asked) -> Asked:
    """``asked`` with its text trimmed, once it is something Jira would take. InputError
    for nothing asked, a value that is not one, or parts that do not go together."""
    if asked == Asked():
        raise InputError("nothing to change")
    if asked.me and asked.assignee is not None:
        raise InputError("an issue goes to one person: you, or the one named")
    if asked.via is not None and asked.status is None:
        raise InputError("a transition is named only with the status it leads to")
    cleaned = replace(
        asked,
        assignee=None if asked.assignee is None else _line(asked.assignee, "an assignee"),
        status=_named(asked.status, "a status"),
        via=_named(asked.via, "a transition"),
        add_labels=_labels(asked.add_labels),
        remove_labels=_labels(asked.remove_labels),
        comment=_comment(asked.comment),
    )
    both = [label for label in cleaned.add_labels if label in cleaned.remove_labels]
    if both:
        raise InputError(f"a label cannot be both added and removed: {', '.join(both)}")
    return cleaned


def plan(
    issue: Issue,
    asked: Asked,
    *,
    assignee: Person | None = None,
    transitions: Sequence[Transition] = (),
    comments: Sequence[str] = (),
) -> Plan:
    """What ``asked`` (checked first) would change about ``issue`` as it stands.

    ``assignee`` is the person asked for, once found; ``transitions`` the moves the issue
    can make now; ``comments`` the text of those it has. Each is needed only when ``asked``
    calls for it. InputError when no transition leads to the status asked for, or the one
    that does will not go without a field; AmbiguousError when several lead there.
    """
    wanted = check(asked)
    found = (
        _assigned(issue, wanted, assignee),
        _labelled(issue, wanted),
        _moved(issue, wanted, transitions),
        _commented(wanted, comments),
    )
    made = [one for one in found if one is not None]
    return Plan(issue, tuple(change for change, _ in made), tuple(step for _, step in made))


def read(source: Source, keys: Iterable[str], asked: Asked) -> list[Plan]:
    """What ``asked`` would change about each issue of ``keys``, read as they stand, in the
    order given. An issue named twice, or by a key it had before it moved to another
    project, is planned once. Nothing is changed: an issue that cannot be read, or cannot
    be changed as asked, raises here, before anything is."""
    wanted = check(asked)
    me = source.me() if wanted.me else None
    people: dict[str, Person] = {}
    plans: dict[str, Plan] = {}
    for key in keys:
        issue = source.issue(key, description=False)
        if issue.key in plans:
            continue
        moving = wanted.status is not None and not _same(issue.status, wanted.status)
        plans[issue.key] = plan(
            issue,
            wanted,
            assignee=me or _person(source, issue, wanted, people),
            transitions=source.transitions(issue.key) if moving else (),
            comments=source.comments(issue.key) if wanted.comment is not None else (),
        )
    return list(plans.values())


def carry_out(
    client: Changer, plans: Iterable[Plan], *, write: bool, limit: int = MAX_CHANGES
) -> tuple[tuple[Outcome, ...], ApiError | None]:
    """What became of each of ``plans``, in order, and the error that stopped the changes
    if one did. Nothing is changed unless ``write``, and nothing at all when more issues
    would change than ``limit``. After a failure the rest are not attempted."""
    return shared.carry_out(plans, client.change, write=write, what="issues", limit=limit)


def chosen(found: Sequence[Person], text: str, project: str) -> Person:
    """The one person ``text`` means among those a search ``found`` in ``project``: whoever
    has exactly that name or email, else the only one found. NotFoundError for nobody,
    AmbiguousError when it could be several."""
    active = [person for person in found if person.active]
    exact = [person for person in active if _same(person.email, text) or _same(person.name, text)]
    if len(exact) == 1:
        return exact[0]
    if not exact and len(active) == 1:
        return active[0]
    if not active:
        raise NotFoundError(
            f"nobody who can be given issues in {project} matches {text!r}",
            hint="give the start of their name, or their email, as Jira shows it",
        )
    several = exact or active
    names = ", ".join(person.name for person in several[:_NAMED])
    more = ", ..." if len(several) > _NAMED else ""
    raise AmbiguousError(
        f"{len(several)} people who can be given issues in {project} match {text!r}",
        hint=f"give more of the name, or the email: {names}{more}",
    )


def _person(
    source: Source, issue: Issue, wanted: Asked, people: dict[str, Person]
) -> Person | None:
    """The person asked for by name, as the issue's project knows them. One search a
    project: who can be given issues is the project's to say."""
    if not wanted.assignee:
        return None
    if issue.project not in people:
        found = source.assignable(issue.project, wanted.assignee)
        people[issue.project] = chosen(found, wanted.assignee, issue.project)
    return people[issue.project]


def _assigned(issue: Issue, wanted: Asked, person: Person | None) -> tuple[Change, Step] | None:
    """The issue given to the person asked for, or to nobody, unless they have it."""
    if wanted.assignee is None and not wanted.me:
        return None
    if wanted.assignee == "":
        account, name = "", None
    elif person is None:
        raise ValueError("the person asked for has to be found before the change is planned")
    else:
        account, name = person.account_id, person.name
    if account == issue.assignee_id:
        return None
    return (
        Change("assignee", issue.assignee or None, name),
        Step("assignee", {"accountId": account or None}),
    )


def _labelled(issue: Issue, wanted: Asked) -> tuple[Change, Step] | None:
    """The labels to take away that the issue has, and those to add that it has not."""
    before = list(issue.labels)
    removed = [label for label in wanted.remove_labels if label in before]
    added = [label for label in wanted.add_labels if label not in before]
    if not removed and not added:
        return None
    after = [label for label in before if label not in removed] + added
    # Each label is its own operation, so a label someone else adds meanwhile is kept.
    operations = [{"remove": label} for label in removed] + [{"add": label} for label in added]
    return Change("labels", before, after), Step("labels", {"update": {"labels": operations}})


def _moved(
    issue: Issue, wanted: Asked, transitions: Sequence[Transition]
) -> tuple[Change, Step] | None:
    """The transition that takes the issue to the status asked for, unless it is there."""
    if wanted.status is None or _same(issue.status, wanted.status):
        return None
    move = _move(issue, wanted.status, wanted.via, transitions)
    if move.needs:
        raise InputError(
            f"{issue.key}: {move.name} will not go without {', '.join(move.needs)}",
            hint="make that move in Jira, where its screen asks for them",
        )
    return Change("status", issue.status, move.to), Step("status", {"transition": {"id": move.id}})


def _move(
    issue: Issue, status: str, via: str | None, transitions: Sequence[Transition]
) -> Transition:
    """The one transition that leads to ``status``, by the name ``via`` when one is given."""
    leading = [move for move in transitions if _same(move.to, status)]
    if via is not None:
        leading = [move for move in leading if _same(move.name, via)]
    if len(leading) == 1:
        return leading[0]
    by = f" by {via}" if via is not None else ""
    if leading:
        raise AmbiguousError(
            f"{len(leading)} transitions take {issue.key} from {issue.status} to {status}{by}",
            hint=f"say which to take: {', '.join(move.name for move in leading)}",
        )
    ways = ", ".join(f"{move.to} (by {move.name})" for move in transitions)
    raise InputError(
        f"{issue.key} cannot go from {issue.status} to {status}{by}",
        hint=f"from there it can go to: {ways}"
        if ways
        else "nothing moves it from there for this account: that takes Transition Issues "
        "in the project, and a workflow that allows it",
    )


def _commented(wanted: Asked, comments: Sequence[str]) -> tuple[Change, Step] | None:
    """The comment, unless one says exactly this already: a comment cannot be taken back,
    so a second run adds no second one."""
    if wanted.comment is None or wanted.comment in comments:
        return None
    return (
        Change("comment", None, wanted.comment),
        Step("comment", {"body": adf.from_text(wanted.comment)}),
    )


def _same(first: str, second: str) -> bool:
    """Whether two names are one, whatever the case of their letters (A to Z only)."""
    return ascii_lower(first.strip()) == ascii_lower(second.strip())


def _line(value: str, what: str) -> str:
    """``value`` trimmed, when it is one line of text."""
    text = value.strip()
    if _CONTROL.search(text):
        raise InputError(f"{what} is one line of text")
    return text


def _named(value: str | None, what: str) -> str | None:
    """A name trimmed, when there is one line of it; None when it was not given."""
    if value is None:
        return None
    text = _line(value, what)
    if not text:
        raise InputError(f"{what} cannot be empty")
    return text


def _labels(labels: Iterable[str]) -> tuple[str, ...]:
    """The labels, trimmed, once each in the order given. Jira's labels are single words."""
    cleaned = []
    for label in labels:
        text = _line(label, "a label")
        if not text:
            raise InputError("a label cannot be empty")
        if any(character.isspace() for character in text):
            raise InputError(f"a label has no spaces in it: {text!r}")
        if len(text) > _LABEL_LENGTH:
            raise InputError(f"a label is {_LABEL_LENGTH} characters at most")
        cleaned.append(text)
    return tuple(dict.fromkeys(cleaned))


def _comment(value: str | None) -> str | None:
    """A comment as it is sent and compared: its lines with something in them, each
    trimmed. None when it was not given."""
    if value is None:
        return None
    lines = adf.lines(value)
    if not lines:
        raise InputError("a comment cannot be empty")
    if any(_UNPRINTED.search(line) for line in lines):
        raise InputError("a comment is text: it cannot hold control characters")
    return "\n".join(lines)
