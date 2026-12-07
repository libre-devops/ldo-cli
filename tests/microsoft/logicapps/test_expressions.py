"""microsoft.logicapps.expressions: reading Workflow Definition Language expressions, and
what Azure would refuse of them. The shared cases are the PowerShell twin's too."""

import pytest

from fakes.shared_cases import cases, ids
from libre_devops_helpers.core.errors import InputError
from libre_devops_helpers.microsoft.logicapps import expressions
from libre_devops_helpers.microsoft.logicapps.expressions import (
    Call,
    ExpressionError,
    Index,
    Literal,
    calls_in,
    is_expression,
    parse,
    problems,
    segments,
)

CASES = cases("wdl-expressions")


@pytest.mark.parametrize("case", CASES, ids=ids(CASES))
def test_each_shared_case(case):
    found = [
        [problem.severity, problem.rule, problem.message] for problem in problems(case["value"])
    ]
    assert found == case["problems"]


def test_an_expression_reads_as_calls_literals_and_indexing():
    assert parse("body('Read')?['value'][0].id") == Index(
        Index(
            Index(Call("body", (Literal("Read"),)), Literal("value"), safe=True),
            Literal(0),
            safe=False,
        ),
        Literal("id"),
        safe=False,
    )
    assert parse("if(true, null, 'it''s')") == Call(
        "if", (Literal(True), Literal(None), Literal("it's"))
    )
    assert parse("add(-1, .5, 2.25)") == Call("add", (Literal(-1), Literal(0.5), Literal(2.25)))
    assert parse(" utcNow( ) ") == Call("utcNow", ())


def test_a_fault_is_an_input_error_saying_where():
    with pytest.raises(ExpressionError) as raised:
        parse("concat('a', )")
    assert isinstance(raised.value, InputError)
    assert (raised.value.reason, raised.value.position) == ('a value is needed, not ")"', 13)


def test_a_value_in_parts():
    assert segments("plain") == [(False, "plain")]
    assert segments("@body('a')") == [(True, "body('a')")]
    assert segments("@@body") == [(False, "@body")]
    assert segments("@{a()} and @{b('}')}!") == [
        (True, "a()"),
        (False, " and "),
        (True, "b('}')"),
        (False, "!"),
    ]
    assert segments("x @@{a()} @{b()}") == [(False, "x @{a()} "), (True, "b()")]
    with pytest.raises(ExpressionError, match="never closed"):
        segments("x @{a(")


def test_calls_are_found_outermost_first():
    node = parse("toUpper(body(first(variables('names'))))?[string(1)]")
    assert [call.name for call in calls_in(node)] == [
        "toUpper",
        "body",
        "first",
        "variables",
        "string",
    ]


def test_a_value_holds_an_expression_when_it_starts_with_at_or_interpolates():
    assert is_expression("@x()")
    assert is_expression("a @{x()}")
    assert not is_expression("@@x")
    assert not is_expression("soc@example.com")


@pytest.mark.parametrize("name", expressions.FUNCTIONS)
def test_every_function_of_the_language_is_known(name):
    found = problems(f"@{name}()")
    if name in expressions.DEPRECATED:
        assert [problem.rule for problem in found] == ["expression-deprecated"]
    else:
        assert found == []


def test_the_reference_s_functions_are_all_there():
    assert len(expressions.FUNCTIONS) == 137 + 2  # the reference's, and two shorthands
    assert len(set(expressions.FUNCTIONS)) == len(expressions.FUNCTIONS)
