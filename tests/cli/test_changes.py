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


def report(outcomes, *, output=Output.CSV, write=False, limit=20, stopped=None) -> None:
    changes.report(
        output,
        outcomes,
        what="thing",
        columns=("name", "title"),
        named=named,
        limit=limit,
        write=write,
        stopped=stopped,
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
