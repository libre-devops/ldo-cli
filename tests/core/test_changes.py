from dataclasses import dataclass

import pytest

from libre_devops_helpers.core import changes
from libre_devops_helpers.core.changes import Change, Outcome, carry_out
from libre_devops_helpers.core.errors import ApiError, InputError


@dataclass(frozen=True)
class Plan:
    """The least a plan can be: a name, what would change, and why nothing can."""

    name: str
    changes: tuple[Change, ...] = ()
    problem: str = ""


def changing(name: str) -> Plan:
    return Plan(name, (Change("status", "open", "closed"),))


class Sender:
    """Makes each plan's changes, refusing the ones named."""

    def __init__(self, *refused: str) -> None:
        self.refused = refused
        self.sent: list[str] = []

    def __call__(self, planned: Plan) -> None:
        self.sent.append(planned.name)
        if planned.name in self.refused:
            raise ApiError("no", status=403)


def results(outcomes) -> list[str]:
    return [outcome.result for outcome in outcomes]


def test_nothing_is_changed_without_write():
    send = Sender()
    plans = [changing("a"), Plan("b"), changing("c")]
    outcomes, stopped = carry_out(plans, send, write=False, what="things")
    assert results(outcomes) == ["to change", "as asked already", "to change"]
    assert [outcome.plan for outcome in outcomes] == plans
    assert (send.sent, stopped) == ([], None)


def test_write_changes_what_differs_and_leaves_the_rest():
    send = Sender()
    outcomes, stopped = carry_out(
        [changing("a"), Plan("b"), changing("c")], send, write=True, what="things"
    )
    assert results(outcomes) == ["changed", "as asked already", "changed"]
    assert (send.sent, stopped) == (["a", "c"], None)


def test_a_plan_with_a_problem_says_it_and_is_never_sent():
    send = Sender()
    outcomes, _ = carry_out([Plan("a", problem="merged into 9")], send, write=True, what="things")
    assert outcomes == (Outcome(Plan("a", problem="merged into 9"), "merged into 9"),)
    assert send.sent == []


def test_after_a_failure_the_rest_are_not_attempted():
    send = Sender("b")
    outcomes, stopped = carry_out(
        [changing("a"), changing("b"), Plan("c"), changing("d")], send, write=True, what="things"
    )
    assert results(outcomes) == ["changed", "failed", "as asked already", "not attempted"]
    assert send.sent == ["a", "b"]
    assert isinstance(stopped, ApiError)
    assert stopped.status == 403


def test_more_than_the_limit_changes_nothing_at_all():
    send = Sender()
    plans = [changing("a"), changing("b"), Plan("c"), changing("d")]
    with pytest.raises(InputError) as caught:
        carry_out(plans, send, write=True, what="things", limit=2)
    assert str(caught.value) == "3 things would change, and the most in one run is 2"
    assert caught.value.hint == "run it without writing to see them, then raise the limit"
    assert send.sent == []


def test_the_limit_counts_only_what_would_change_and_allows_as_many_as_it_says():
    send = Sender()
    plans = [changing("a"), changing("b"), Plan("c"), Plan("d")]
    outcomes, _ = carry_out(plans, send, write=True, what="things", limit=2)
    assert results(outcomes).count("changed") == 2


def test_a_dry_run_past_the_limit_still_says_what_would_change():
    outcomes, _ = carry_out(
        [changing("a"), changing("b")], Sender(), write=False, what="things", limit=1
    )
    assert results(outcomes) == ["to change", "to change"]


def test_one_run_changes_twenty_at_most_unless_told():
    plans = [changing(str(number)) for number in range(changes.MAX_CHANGES + 1)]
    with pytest.raises(InputError, match="21 things would change"):
        carry_out(plans, Sender(), write=True, what="things")
    outcomes, _ = carry_out(plans[:-1], Sender(), write=True, what="things")
    assert results(outcomes) == ["changed"] * 20


def test_an_error_that_is_not_the_services_is_not_swallowed():
    def broken(planned: Plan) -> None:
        raise RuntimeError("a bug")

    with pytest.raises(RuntimeError):
        carry_out([changing("a")], broken, write=True, what="things")
