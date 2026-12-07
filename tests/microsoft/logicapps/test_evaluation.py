"""microsoft.logicapps.evaluation: what an expression produces, as strictly as the engine
works it out, against a run's state."""

from datetime import UTC, datetime

import pytest

from libre_devops_helpers.core.errors import InputError
from libre_devops_helpers.microsoft.logicapps.evaluation import (
    EvaluationError,
    Evaluator,
    as_text,
)

TRIGGER = {"title": "Phish", "count": 2, "hosts": ["web01", "web02"], "owner": None}


def evaluate(text: str, **state):
    return Evaluator(trigger=TRIGGER, **state).value(text)


def test_an_evaluation_error_is_an_input_error_naming_its_action():
    error = EvaluationError("length() of null", action="Each/Count")
    assert isinstance(error, InputError)
    assert (str(error), error.action) == ("Each/Count: length() of null", "Each/Count")


@pytest.mark.parametrize(
    ("text", "message"),
    [
        (
            "@concat('a', )",
            "cannot read @concat('a', ): a value is needed, not \")\" (character 14)",
        ),
        ("x @{a(", "cannot read x @{a(: its @{ is never closed with } (character 3)"),
        ("@{a()} @{b(}", "cannot read @{b(}: it ends where a value is needed (character 5)"),
    ],
    ids=["whole", "never-closed", "second-of-two"],
)
def test_an_expression_that_cannot_be_read_says_where(text, message):
    with pytest.raises(EvaluationError) as raised:
        evaluate(text)
    assert str(raised.value) == message


def test_a_function_the_language_does_not_have_names_the_one_meant():
    with pytest.raises(EvaluationError) as raised:
        evaluate("@concatt('a')")
    assert str(raised.value) == (
        "concatt() is not a function the workflow definition language has: did you mean concat()?"
    )


# Evaluating --------------------------------------------------------------------------


def test_a_whole_value_expression_keeps_its_type_and_interpolation_gives_text():
    assert evaluate("@triggerBody()?['count']") == 2
    assert evaluate("@{triggerBody()?['count']}") == "2"
    assert evaluate("Hosts: @{join(triggerBody()?['hosts'], ', ')}!") == "Hosts: web01, web02!"
    assert evaluate("@@{not an expression}") == "@{not an expression}"
    assert Evaluator().value({"a": ["@add(1, 2)", 3]}) == {"a": [3, 3]}


def test_text_is_written_as_interpolation_writes_it():
    assert [as_text(value) for value in (None, True, False, 1.5, {"a": 1}, [1])] == [
        "",
        "true",
        "false",
        "1.5",
        '{"a": 1}',
        "[1]",
    ]


@pytest.mark.parametrize(
    ("text", "expected"),
    [
        ("@concat('a', null, 'b')", "ab"),  # null is empty: if() evaluates both branches
        ("@coalesce(null, triggerBody()?['owner'], 'nobody')", "nobody"),
        ("@if(greater(triggerBody()?['count'], 1), 'many', 'one')", "many"),
        ("@and(true, not(false), or(false, true))", True),
        ("@equals(length(triggerBody()?['hosts']), 2)", True),
        ("@greaterOrEquals(2, 2)", True),
        ("@lessOrEquals(3, 2)", False),
        ("@less(1, 2)", True),
        ("@empty('')", True),
        ("@empty(null)", True),
        ("@first(triggerBody()?['hosts'])", "web01"),
        ("@last('abc')", "c"),
        ("@first(createArray())", None),
        ("@take(skip(createArray(1, 2, 3), 1), 1)", [2]),
        ("@split('a,b', ',')", ["a", "b"]),
        ("@TOLOWER('ABC')", "abc"),  # function names are not case sensitive
        ("@toUpper(trim(' a '))", "A"),
        ("@startsWith('incident', 'inc')", True),
        ("@endsWith('incident', 'dent')", True),
        ("@indexOf('incident', 'c')", 2),
        ("@substring('incident', 2, 3)", "cid"),
        ("@substring('incident', 2)", "cident"),
        ("@replace('a-b', '-', '_')", "a_b"),
        ("@contains('phishing', 'phish')", True),
        ("@contains(json('{\"a\": 1}'), 'a')", True),
        ("@union(createArray(1, 2), createArray(2, 3))", [1, 2, 3]),
        ("@int('7')", 7),
        ("@float('1.5')", 1.5),
        ("@sub(mul(3, 4), 2)", 10),
        ("@string(true)", "true"),
        ("@decodeUriComponent('a%20b')", "a b"),
        ("@encodeUriComponent('a b/c')", "a%20b%2Fc"),
        ("@triggerOutputs()['body']['title']", "Phish"),
        ("@triggerBody().title", "Phish"),
        ("@triggerBody()?.missing", None),
        ("@triggerBody()?['hosts']?[5]", None),
        ("@json('[1]')", [1]),
        ("@json(createArray(1))", [1]),
    ],
)
def test_functions_give_what_the_engine_gives(text, expected):
    assert evaluate(text) == expected


@pytest.mark.parametrize(
    ("text", "message"),
    [
        ("@concat('n=', 1)", r"concat\(\) given 1: wrap it in string\(\)"),
        ("@length(triggerBody()?['owner'])", r"length\(\) of null"),
        ("@join(triggerBody()?['title'], ',')", r"join\(\) of 'Phish'"),
        ("@replace(triggerBody()?['owner'], 'a', 'b')", r"replace\(\) of None"),
        ("@toLower(null)", r"toLower\(\) of None"),
        ("@if('yes', 1, 2)", r"if\(\) of 'yes': it takes true or false"),
        ("@if(true, 1, length(null))", r"length\(\) of null"),  # both branches evaluated
        ("@and(true, 1)", r"and\(\) of 1"),
        ("@first(null)", r"first\(\) of None"),
        ("@contains(1, 1)", r"contains\(\) on 1"),
        ("@substring('abc', 2, 5)", r"substring\(\) past the end"),
        ("@triggerBody()?['owner']['name']", "index 'name' into null"),
        ("@triggerBody()['missing']", "no property 'missing'"),
        ("@triggerBody()?['hosts'][5]", "cannot index an array of 2 with 5"),
        ("@int('seven')", r"int\(\) cannot take \['seven'\]"),
        ("@ticks('2026-01-31')", r"function not modelled: ticks\(\)"),
    ],
)
def test_what_fails_a_run_fails_here(text, message):
    with pytest.raises(EvaluationError, match=message):
        evaluate(text)


def test_the_run_state_functions_read_what_has_run():
    evaluator = Evaluator(
        parameters={"prefix": "SIR"},
        results={
            "Read": {"status": "Succeeded", "outputs": {"statusCode": 200, "body": {"a": 1}}},
            "Compose": {"status": "Succeeded", "outputs": "text"},
            "Skipped": {"status": "Skipped"},
        },
        variables={"rows": [1]},
        items=[("Each", "outer"), (None, "inner")],
        iterations={"Poll": 2},
    )
    assert evaluator.value("@parameters('prefix')") == "SIR"
    assert evaluator.value("@body('Read')") == {"a": 1}
    assert evaluator.value("@outputs('Read')['statusCode']") == 200
    assert evaluator.value("@body('Compose')") == "text"
    assert evaluator.value("@actions('Skipped')?['outputs']?['body']") is None
    assert evaluator.value("@variables('rows')") == [1]
    assert evaluator.value("@item()") == "inner"
    assert evaluator.value("@items('Each')") == "outer"
    assert evaluator.value("@iterationIndexes('Poll')") == 2


@pytest.mark.parametrize(
    ("text", "message"),
    [
        ("@triggerBody()", "no trigger body was given"),
        ("@parameters('nope')", "parameters\\('nope'\\) has no value here"),
        ("@variables('nope')", "before it is initialised"),
        ("@item()", "item\\(\\) outside a Foreach"),
        ("@items('Each')", "outside that Foreach"),
        ("@iterationIndexes('Poll')", "outside that Until"),
        ("@body('Later')", "'Later', which has not run"),
        ("@body('Skipped')", "an action that gave none \\(Skipped\\)"),
    ],
)
def test_the_run_state_functions_refuse_what_is_not_there(text, message):
    evaluator = Evaluator(results={"Skipped": {"status": "Skipped"}})
    with pytest.raises(EvaluationError, match=message) as raised:
        evaluator.value(text)
    if "Skipped" in text:
        assert "null-safe" in str(raised.value.hint)


# Conditions --------------------------------------------------------------------------


def test_a_condition_is_an_expression_or_the_designers_object_form():
    evaluator = Evaluator(trigger=TRIGGER)
    assert evaluator.condition("@equals(triggerBody()?['count'], 2)") is True
    designer = {
        "and": [
            {"equals": ["@triggerBody()?['title']", "Phish"]},
            {"not": {"contains": ["@triggerBody()?['hosts']", "web03"]}},
            {"or": [{"greater": ["@triggerBody()?['count']", 5]}, {"startsWith": ["ab", "a"]}]},
        ]
    }
    assert evaluator.condition(designer) is True


def test_a_condition_must_come_out_true_or_false():
    evaluator = Evaluator(trigger=TRIGGER)
    with pytest.raises(EvaluationError, match="not true or false"):
        evaluator.condition("@triggerBody()?['title']")
    with pytest.raises(EvaluationError, match="one operator"):
        evaluator.condition({"equals": [1, 1], "less": [1, 2]})


# Lists, objects and dates ------------------------------------------------------------


@pytest.mark.parametrize(
    ("text", "expected"),
    [
        ("@min(3, 1, 2)", 1),
        ("@max(createArray(3, 1, 2))", 3),
        ("@sort(createArray(3, 1, 2))", [1, 2, 3]),
        ("@sort(json('[{\"n\": 2}, {\"n\": 1}]'), 'n')", [{"n": 1}, {"n": 2}]),
        ("@reverse(createArray(1, 2))", [2, 1]),
        ("@intersection(createArray(1, 2, 3), createArray(2, 3, 4))", [2, 3]),
        ("@range(2, 3)", [2, 3, 4]),
        ("@lastIndexOf('a.b.c', '.')", 3),
        ("@addProperty(json('{\"a\": 1}'), 'b', 2)", {"a": 1, "b": 2}),
        ("@setProperty(json('{\"a\": 1}'), 'a', 2)", {"a": 2}),
        ("@removeProperty(json('{\"a\": 1, \"b\": 2}'), 'a')", {"b": 2}),
        ("@formatDateTime('2026-01-31T09:05:07Z', 'yyyy-MM-dd')", "2026-01-31"),
        ("@formatDateTime('2026-01-31T09:05:07Z')", "2026-01-31T09:05:07.0000000Z"),
        ("@addToTime('2026-01-31T09:00:00Z', 1, 'Month', 's')", "2026-02-28T09:00:00"),
        ("@subtractFromTime('2026-01-31T09:00:00Z', 2, 'Hour', 's')", "2026-01-31T07:00:00"),
        ("@addDays('2026-01-31T09:00:00Z', -1, 'yyyy-MM-dd')", "2026-01-30"),
        ("@addMinutes('2026-01-31T09:00:00Z', 90, 'HH:mm')", "10:30"),
        ("@addHours('2026-01-31T09:00:00Z', 1, 'HH')", "10"),
        ("@addSeconds('2026-01-31T09:00:00Z', 5, 'ss')", "05"),
        ("@startOfMonth('2026-01-31T09:00:00Z', 'yyyy-MM-dd')", "2026-01-01"),
        ("@startOfDay('2026-01-31T09:00:00Z', 's')", "2026-01-31T00:00:00"),
        ("@startOfHour('2026-01-31T09:30:00Z', 's')", "2026-01-31T09:00:00"),
        ("@dayOfMonth('2026-01-31T09:00:00Z')", 31),
        ("@dayOfWeek('2026-02-01T09:00:00Z')", 0),  # a Sunday, as .NET counts
        ("@dayOfYear('2026-02-01T09:00:00Z')", 32),
    ],
)
def test_list_object_and_date_functions(text, expected):
    assert evaluate(text) == expected


@pytest.mark.parametrize(
    ("text", "message"),
    [
        ("@min(createArray())", r"min\(\) of nothing"),
        ("@sort('abc')", r"sort\(\) of 'abc'"),
        ("@addProperty(json('{\"a\": 1}'), 'a', 2)", "'a' is already there"),
        ("@setProperty(null, 'a', 1)", r"setProperty\(\) of None"),
        ("@removeProperty('x', 'a')", r"removeProperty\(\) of 'x'"),
        ("@subtractFromTime('2026-01-31T09:00:00Z', '2', 'Hour')", "takes a whole number"),
        ("@formatDateTime('31/01/2026')", r"formatDateTime\(\) cannot take .*not an ISO 8601"),
        ("@addDays(null, 1)", r"addDays\(\) cannot take .*a timestamp is text"),
    ],
)
def test_list_object_and_date_functions_refuse_what_the_engine_refuses(text, message):
    with pytest.raises(EvaluationError, match=message):
        evaluate(text)


def test_utc_now_is_the_time_given_and_never_the_clock():
    pinned = Evaluator(now=datetime(2026, 1, 31, 9, 0, tzinfo=UTC))
    assert pinned.value("@utcNow()") == "2026-01-31T09:00:00.0000000Z"
    assert pinned.value("@utcNow('yyyy')") == "2026"
    with pytest.raises(EvaluationError, match="no time was given") as raised:
        Evaluator().value("@utcNow()")
    assert raised.value.hint == "give the run a time to use as now"


def test_guids_count_up_from_one_in_any_format():
    evaluator = Evaluator()
    assert evaluator.value("@guid()") == "00000000-0000-0000-0000-000000000001"
    assert evaluator.value("@guid('N')") == "00000000000000000000000000000002"
    assert evaluator.value("@guid('b')") == "{00000000-0000-0000-0000-000000000003}"
    assert evaluator.value("@guid('P')") == "(00000000-0000-0000-0000-000000000004)"
    with pytest.raises(EvaluationError, match="N, D, B or P"):
        evaluator.value("@guid('X')")


def test_workflow_gives_the_workflows_name_and_a_stand_in_run():
    evaluator = Evaluator(workflow_name="router")
    assert evaluator.value("@workflow()?['name']") == "router"
    assert evaluator.value("@workflow()['run']['name']") == "offline"


def test_result_lists_what_a_container_holds_that_has_run():
    evaluator = Evaluator(
        results={"Call": {"status": "Failed"}},
        scopes={"Try": ["Call", "Never"]},
    )
    assert evaluator.value("@result('Try')") == [{"status": "Failed"}]
    with pytest.raises(EvaluationError, match="holds none, or not yet run"):
        evaluator.value("@result('Call')")


def test_an_unrendered_template_token_is_a_value():
    assert evaluate("@concat('v', TFTPL_TOKEN)") == "vTFTPL_TOKEN"
