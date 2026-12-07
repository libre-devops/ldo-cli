"""ldo logicapp eval: running a definition offline, step by step."""

import copy
import json

from fakes.http import routes
from fakes.logicapps import CREATED_RESULT, HANDLER, READ_RESULT, write
from fakes.tenant import run


def offline(config_file, args):
    return run(config_file, routes({}), ["logicapp", *args])


def handler_files(folder):
    return {
        "handler": write(folder, "handler.json", HANDLER),
        "trigger": write(folder, "trigger.json", {"id": 42}),
        "read": write(folder, "read.json", READ_RESULT),
        "created": write(folder, "created.json", CREATED_RESULT),
    }


def eval_args(files, *more):
    return [
        "eval",
        str(files["handler"]),
        "--trigger",
        str(files["trigger"]),
        "--mock",
        f"Read={files['read']}",
        "--mock",
        f"Create={files['created']}",
        *more,
    ]


def test_eval_shows_each_step_and_what_it_produced(config_file, tmp_path):
    files = handler_files(tmp_path)
    result = offline(config_file, eval_args(files, "-o", "json"))
    assert result.exit_code == 0, result.output
    steps = json.loads(result.stdout)
    assert [(step["action"], step["status"]) for step in steps] == [
        ("Read", "Succeeded"),
        ("Compose_the_ticket", "Succeeded"),
        ("Read_failed", "Skipped"),
        ("Create", "Succeeded"),
    ]
    assert steps[1]["outputs"]["short_description"] == "SIR: PHISH REPORTED"
    assert "4 step(s): the run Succeeded" in result.stderr


def test_eval_shows_only_the_actions_asked_for(config_file, tmp_path):
    files = handler_files(tmp_path)
    prefix = write(tmp_path, "parameters.json", {"ticket_prefix": "INC"})
    args = eval_args(files, "--show", "Compose_the_ticket", "--parameters", str(prefix))
    result = offline(config_file, [*args, "-o", "csv"])
    assert result.exit_code == 0, result.output
    lines = result.stdout.splitlines()
    assert lines[0] == "ACTION,TYPE,STATUS,INPUTS,OUTPUTS"
    assert len(lines) == 2
    assert "INC: PHISH REPORTED" in lines[1]


def test_eval_exits_3_naming_the_action_whose_expression_fails(config_file, tmp_path):
    files = handler_files(tmp_path)
    files["read"] = write(tmp_path, "read.json", {"outputs": {"body": {"title": "x"}}})
    result = offline(config_file, eval_args(files))
    assert result.exit_code == 3
    assert "Compose_the_ticket: join() of None" in result.stderr


def test_eval_without_a_mock_says_which_action_needs_one(config_file, tmp_path):
    files = handler_files(tmp_path)
    args = ["eval", str(files["handler"]), "--trigger", str(files["trigger"])]
    result = offline(config_file, args)
    assert result.exit_code == 3
    assert "Read: a Http action cannot run offline" in result.stderr
    assert "give Read a mock result" in result.stderr


def test_eval_takes_a_list_of_mock_results_one_per_run(config_file, tmp_path):
    files = handler_files(tmp_path)
    files["read"] = write(tmp_path, "read.json", [{"status": "Failed"}])
    result = offline(config_file, eval_args(files, "-o", "json"))
    assert [step["action"] for step in json.loads(result.stdout)][-1] == "Read_failed"
    assert "the run Failed" in result.stderr


def test_eval_refuses_what_it_cannot_use(config_file, tmp_path):
    files = handler_files(tmp_path)
    unknown = offline(config_file, eval_args(files, "--show", "Nope"))
    assert "no action called 'Nope'" in str(unknown.exception)
    malformed = offline(config_file, ["eval", str(files["handler"]), "--mock", "Read"])
    assert malformed.exit_code == 2
    listed = write(tmp_path, "list.json", [1, 2])
    not_results = offline(config_file, ["eval", str(files["handler"]), "--mock", f"Read={listed}"])
    assert "must hold a result object" in str(not_results.exception)
    missing = offline(config_file, eval_args(files, "--parameters", str(tmp_path / "nope.json")))
    assert "file not found" in str(missing.exception)
    garbled = write(tmp_path, "garbled.json", "{not json")
    not_json = offline(config_file, eval_args(files, "--parameters", str(garbled)))
    assert "is not JSON" in str(not_json.exception)
    array = write(tmp_path, "array.json", [1])
    not_object = offline(config_file, eval_args(files, "--parameters", str(array)))
    assert "not an object of values" in str(not_object.exception)


def test_eval_takes_the_time_utc_now_gives(config_file, tmp_path):
    stamped = copy.deepcopy(HANDLER)
    stamped["definition"]["actions"]["Compose_the_ticket"]["inputs"]["opened"] = "@utcNow('s')"
    files = handler_files(tmp_path)
    files["handler"] = write(tmp_path, "handler.json", stamped)
    result = offline(config_file, eval_args(files, "--now", "2026-01-31T09:00:00Z", "-o", "json"))
    assert result.exit_code == 0, result.output
    assert json.loads(result.stdout)[1]["outputs"]["opened"] == "2026-01-31T09:00:00"
    unpinned = offline(config_file, eval_args(files))
    assert unpinned.exit_code == 3
    assert "no time was given" in unpinned.stderr
    bad = offline(config_file, eval_args(files, "--now", "tomorrow"))
    assert bad.exit_code == 2


def test_eval_names_the_function_meant_and_where_an_expression_cannot_be_read(
    config_file, tmp_path
):
    broken = copy.deepcopy(HANDLER)
    ticket = broken["definition"]["actions"]["Compose_the_ticket"]["inputs"]
    ticket["hosts"] = "@joyn(body('Read')?['hosts'], ', ')"
    files = handler_files(tmp_path)
    files["handler"] = write(tmp_path, "handler.json", broken)
    misspelt = offline(config_file, eval_args(files))
    assert misspelt.exit_code == 3
    assert "Compose_the_ticket: joyn() is not a function" in misspelt.stderr
    assert "did you mean join()?" in misspelt.stderr
    ticket["hosts"] = "@join(body('Read')?['hosts'], )"
    files["handler"] = write(tmp_path, "handler.json", broken)
    unreadable = offline(config_file, eval_args(files))
    assert unreadable.exit_code == 3
    assert 'a value is needed, not ")"' in unreadable.stderr
