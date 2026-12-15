import json
from dataclasses import dataclass

import pytest
import typer

from libre_devops_helpers.cli import changes
from libre_devops_helpers.cli.render import Output
from libre_devops_helpers.core.changes import Change, Outcome
from libre_devops_helpers.core.errors import ApiError


@dataclass(frozen=True)
class Plan:
    name: str
    title: str = "A thing"
    changes: tuple[Change, ...] = ()
    problem: str = ""


def named(planned: Plan) -> tuple[str, str]:
    return planned.name, planned.title


def report(outcomes, *, output=Output.CSV, write=False, limit=20, stopped=None, **more) -> None:
    changes.report(
        output,
        outcomes,
        what="thing",
        columns=("name", "title"),
        named=named,
        limit=limit,
        write=write,
        stopped=stopped,
        **more,
    )


MOVED = Plan("a", changes=(Change("status", "open", "closed"), Change("tags", ["x"], ["x", "y"])))
SAID = Plan("b", changes=(Change("comment", None, "Seen it"), Change("tags", ["x"], [])))
SAME = Plan("c")


def test_a_row_for_each_change_and_one_for_a_thing_with_none(capsys):
    outcomes = [
        Outcome(MOVED, "to change"),
        Outcome(SAID, "to change"),
        Outcome(SAME, "as asked already"),
    ]
    with pytest.raises(typer.Exit) as ended:
        report(outcomes)
    assert ended.value.exit_code == 3
    shown = capsys.readouterr()
    assert shown.out.splitlines() == [
        "NAME,TITLE,CHANGE,FROM,TO,RESULT",
        "a,A thing,status,open,closed,to change",
        'a,A thing,tags,x,"x, y",to change',
        "b,A thing,comment,-,Seen it,to change",
        "b,A thing,tags,x,-,to change",
        "c,A thing,-,-,-,as asked already",
    ]
    assert "2 thing(s) to change, 1 as asked already (--write makes the changes)" in shown.err


def test_json_keeps_each_value_as_it_is(capsys):
    with pytest.raises(typer.Exit):
        report([Outcome(SAID, "to change"), Outcome(SAME, "as asked already")], output=Output.JSON)
    assert json.loads(capsys.readouterr().out) == [
        {
            "name": "b",
            "title": "A thing",
            "result": "to change",
            "changes": [
                {"field": "comment", "from": None, "to": "Seen it"},
                {"field": "tags", "from": ["x"], "to": []},
            ],
        },
        {"name": "c", "title": "A thing", "result": "as asked already", "changes": []},
    ]


def test_a_run_that_wrote_ends_quietly_and_says_how_many(capsys):
    report([Outcome(MOVED, "changed"), Outcome(SAME, "as asked already")], write=True)
    shown = capsys.readouterr()
    assert "changed 1 thing(s); 1 as asked already" in shown.err
    assert "--write" not in shown.err


def test_nothing_to_change_ends_quietly_without_write_too(capsys):
    report([Outcome(SAME, "as asked already")])
    assert "0 thing(s) to change, 1 as asked already" in capsys.readouterr().err


def test_more_to_change_than_one_run_changes_is_warned_of(capsys):
    several = [Outcome(MOVED, "to change"), Outcome(SAID, "to change")]
    with pytest.raises(typer.Exit):
        report(several, limit=1)
    assert "that is more than one run changes (1)" in capsys.readouterr().err
    with pytest.raises(typer.Exit):
        report(several, limit=2)
    assert "more than one run" not in capsys.readouterr().err
    report([Outcome(MOVED, "changed"), Outcome(SAID, "changed")], limit=1, write=True)
    assert "more than one run" not in capsys.readouterr().err


def test_a_thing_that_cannot_be_changed_is_said_and_needs_attention(capsys):
    merged = Plan("d", problem="merged into 9")
    with pytest.raises(typer.Exit) as ended:
        report([Outcome(merged, "merged into 9"), Outcome(MOVED, "changed")], write=True)
    assert ended.value.exit_code == 3
    shown = capsys.readouterr()
    assert "d,A thing,-,-,-,merged into 9" in shown.out
    assert "thing d was merged into 9: left alone" in shown.err


def test_the_error_that_stopped_the_changes_is_raised_after_the_table(capsys):
    stopped = ApiError("no", status=403)
    outcomes = [Outcome(MOVED, "changed"), Outcome(SAID, "failed"), Outcome(SAME, "not attempted")]
    with pytest.raises(ApiError) as caught:
        report(outcomes, write=True, stopped=stopped)
    assert caught.value is stopped
    shown = capsys.readouterr()
    assert [line.rsplit(",", 1)[1] for line in shown.out.splitlines()[1:]] == [
        "changed",
        "changed",
        "failed",
        "failed",
        "not attempted",
    ]
    assert "changed 1 thing(s); 0 as asked already" in shown.err


def test_a_table_shows_each_change_beside_its_result(capsys):
    with pytest.raises(typer.Exit):
        report([Outcome(MOVED, "to change")], output=Output.TABLE)
    shown = capsys.readouterr().out
    for said in ("NAME", "RESULT", "status", "open", "closed", "x, y", "to change"):
        assert said in shown


HELD = Plan("e", changes=(Change("state", "off", "on"), Change("duration", None, "PT8H")))


def test_a_change_that_waits_on_someone_is_counted_and_needs_attention(capsys):
    outcomes = [Outcome(HELD, "waiting"), Outcome(MOVED, "changed"), Outcome(SAME, "waiting")]
    with pytest.raises(typer.Exit) as ended:
        report(outcomes, write=True, waiting="waiting")
    assert ended.value.exit_code == 3
    shown = capsys.readouterr()
    assert "e,A thing,state,off,on,waiting" in shown.out
    assert "changed 1 thing(s); 0 as asked already" in shown.err
    assert "2 thing(s) waiting" in shown.err


def test_a_thing_whose_problem_is_that_it_waits_is_warned_of_once(capsys):
    stuck = Plan("f", problem="waiting")
    with pytest.raises(typer.Exit) as ended:
        report([Outcome(stuck, "waiting")], write=True, waiting="waiting")
    assert ended.value.exit_code == 3
    shown = capsys.readouterr()
    assert "thing f was waiting: left alone" in shown.err
    assert "thing(s) waiting" not in shown.err


def test_a_result_of_a_features_own_is_nothing_special_unless_it_is_named(capsys):
    report([Outcome(HELD, "waiting")], write=True)
    assert "thing(s) waiting" not in capsys.readouterr().err
    report([Outcome(MOVED, "changed")], write=True, waiting="waiting")
    assert "thing(s) waiting" not in capsys.readouterr().err


def test_the_error_that_stopped_the_changes_comes_before_what_waits(capsys):
    stopped = ApiError("no", status=400)
    with pytest.raises(ApiError):
        report(
            [Outcome(HELD, "waiting"), Outcome(MOVED, "failed")],
            write=True,
            stopped=stopped,
            waiting="waiting",
        )
    assert "1 thing(s) waiting" in capsys.readouterr().err


def test_a_field_can_be_shown_its_own_way_in_a_table_and_kept_as_it_is_in_json(capsys):
    hours = {"duration": lambda value: value.removeprefix("PT").lower()}
    with pytest.raises(typer.Exit):
        report([Outcome(HELD, "to change")], shown=hours)
    assert capsys.readouterr().out.splitlines()[1:] == [
        "e,A thing,state,off,on,to change",
        "e,A thing,duration,-,8h,to change",
    ]
    with pytest.raises(typer.Exit):
        report([Outcome(HELD, "to change")], output=Output.JSON, shown=hours)
    assert json.loads(capsys.readouterr().out)[0]["changes"] == [
        {"field": "state", "from": "off", "to": "on"},
        {"field": "duration", "from": None, "to": "PT8H"},
    ]


def test_a_plan_can_be_called_something_fuller_than_its_first_name(capsys):
    merged = Plan("d", title="Disk full", problem="merged into 9")
    with pytest.raises(typer.Exit):
        report([Outcome(merged, "merged into 9")], called=lambda plan: f"{plan.name} of many")
    shown = capsys.readouterr()
    assert "thing d of many was merged into 9: left alone" in shown.err
    assert "d,Disk full,-,-,-,merged into 9" in shown.out
