from datetime import UTC, datetime
from typing import Any

import pytest

from libre_devops_helpers.core.errors import InputError
from libre_devops_helpers.microsoft.policy import expressions
from libre_devops_helpers.microsoft.policy.expressions import (
    Call,
    ExpressionError,
    Literal,
    Member,
    TemplateFailure,
)

NOW = datetime(2026, 12, 1, 10, 0, 0, 123456, tzinfo=UTC)


class Scope:
    """A scope with fixed parameters and fields."""

    def __init__(self, **parameters: Any) -> None:
        self.parameters = parameters
        self.fields = {"name": "stapp", "tags": {"env": "prd"}}

    def parameter(self, name: str) -> Any:
        return self.parameters[name]

    def field(self, name: str) -> Any:
        return self.fields.get(name, "")

    def current(self, name: str | None) -> Any:
        return f"current {name}"

    def now(self) -> datetime:
        return NOW

    def request_context(self) -> dict[str, Any]:
        return {"apiVersion": "2023-01-01"}

    def policy(self) -> dict[str, Any]:
        return {"assignmentId": "a"}

    def resource_group(self) -> dict[str, Any]:
        return {"name": "rg-app"}

    def subscription(self) -> dict[str, Any]:
        return {"subscriptionId": "s"}


def run(text: str, **parameters: Any) -> Any:
    return expressions.evaluate_text(f"[{text}]", Scope(**parameters))


def test_parse_reads_calls_members_and_literals():
    node = expressions.parse("concat('it''s', parameters('x').a[0], 1, 2.5, true, null)")
    assert isinstance(node, Call)
    assert node.arguments[0] == Literal("it's")
    member = node.arguments[1]
    assert isinstance(member, Member)
    assert member.key == Literal(0)
    assert node.arguments[2:] == (Literal(1), Literal(2.5), Literal(True), Literal(None))


@pytest.mark.parametrize(
    ("text", "message"),
    [
        ("", "the expression is empty"),
        ("concat('a'", "the expression ends early"),
        ("concat('a') 'b'", "follows a complete expression"),
        ("concat(,)", "cannot start a value"),
        ("concat('a').", "the expression ends early"),
        ("a", "'a' cannot start a value"),
        ("concat('a').1", "a property name after '.' was expected"),
        ("concat('a'}", "cannot be read"),
        ("first('a'[0)", "']' was expected"),
    ],
)
def test_parse_says_where_an_expression_cannot_be_read(text, message):
    with pytest.raises(ExpressionError, match=message):
        expressions.parse(text)


def test_text_that_is_not_an_expression_is_itself():
    scope = Scope()
    assert expressions.evaluate_text("[[not an expression]", scope) == "[not an expression]"
    assert expressions.evaluate_text("plain", scope) == "plain"
    assert expressions.evaluate_text(3, scope) == 3
    assert not expressions.is_expression("[[x]")


def test_calls_in_lists_every_call():
    node = expressions.parse("concat(field('a'), parameters('b').c[first(field('d'))])")
    assert [call.name for call in expressions.calls_in(node)] == [
        "concat",
        "field",
        "parameters",
        "first",
        "field",
    ]


@pytest.mark.parametrize(
    ("text", "expected"),
    [
        ("concat('a', 1, true, null)", "a1True"),
        ("concat(createArray(1), createArray(2, 3))", [1, 2, 3]),
        ("contains('Hello', 'ell')", True),
        ("contains('Hello', 'ELL')", False),
        ("contains(createArray('a'), 'a')", True),
        ("contains(createObject('Key', 1), 'key')", True),
        ("empty('')", True),
        ("empty(null())", True),
        ("empty(createArray(1))", False),
        ("length(createObject('a', 1))", 1),
        ("first('abc')", "a"),
        ("first(createArray())", None),
        ("last(createArray(1, 2))", 2),
        ("last('abc')", "c"),
        ("skip('abcdef', 2)", "cdef"),
        ("take(createArray(1, 2, 3), 2)", [1, 2]),
        ("split('a-b,c', createArray('-', ','))", ["a", "b", "c"]),
        ("indexOf('Hello', 'L')", 2),
        ("lastIndexOf('Hello', 'L')", 3),
        ("indexOf(createArray('a', 'b'), 'b')", 1),
        ("lastIndexOf(createArray('a', 'b', 'a'), 'a')", 2),
        ("lastIndexOf(createArray('a'), 'z')", -1),
        ("startsWith('Hello', 'he')", True),
        ("endsWith('Hello', 'LO')", True),
        ("substring('Hello', 1, 3)", "ell"),
        ("substring('Hello', 2)", "llo"),
        ("replace('a-b', '-', '+')", "a+b"),
        ("padLeft(7, 3, '0')", "007"),
        ("format('{0}-{1}', 'a', 2)", "a-2"),
        ("join(createArray('a', 1), ',')", "a,1"),
        ("string(createObject('a', 1))", '{"a":1}'),
        ("string(2.0)", "2"),
        ("union(createObject('a', 1), createObject('b', 2))", {"a": 1, "b": 2}),
        ("union(createArray(1, 2), createArray(2, 3))", [1, 2, 3]),
        ("intersection(createArray(1, 2, 2), createArray(2, 3))", [2]),
        ("intersection(createObject('a', 1, 'b', 2), createObject('a', 1, 'b', 3))", {"a": 1}),
        ("flatten(createArray(createArray(1), 2))", [1, 2]),
        ("range(2, 3)", [2, 3, 4]),
        ("array('a')", ["a"]),
        ("tryGet(createObject('a', createArray(1)), 'A', 0)", 1),
        ("tryGet(createObject('a', 1), 'b')", None),
        ("tryGet(createArray(1), 5)", None),
        ("objectKeys(createObject('a', 1))", ["a"]),
        ("json('{\"a\": [1]}').a[0]", 1),
        ("add(1, 2)", 3),
        ("sub(5, 2)", 3),
        ("mul(2, 3)", 6),
        ("div(7, 2)", 3),
        ("div(-7, 2)", -3),
        ("div(7.0, 2)", 3.5),
        ("mod(-7, 2)", -1),
        ("max(1, 5, 3)", 5),
        ("min(createArray(4, 2))", 2),
        ("int('42')", 42),
        ("int(4.7)", 4),
        ("float('2.5')", 2.5),
        ("float(2)", 2.0),
        ("bool('TRUE')", True),
        ("bool(0)", False),
        ("bool(false)", False),
        ("and(true, true)", True),
        ("or(false, true)", True),
        ("not(false)", True),
        ("coalesce(null(), 'b')", "b"),
        ("equals(1, 1)", True),
        ("less('a', 'b')", True),
        ("lessOrEquals(2, 2)", True),
        ("greater(3, 2)", True),
        ("greaterOrEquals('b', 'a')", True),
        ("if(true, 'yes', substring('a', 0, 5))", "yes"),
        ("base64('hi')", "aGk="),
        ("base64ToString('aGk=')", "hi"),
        ("base64ToJson('eyJhIjogMX0=').a", 1),
        ("uriComponent('a b/c')", "a%20b%2Fc"),
        ("uriComponentToString('a%20b')", "a b"),
        ("uri('https://example.com/a/', 'b')", "https://example.com/a/b"),
        ("toLower('AB')", "ab"),
        ("toUpper('ab')", "AB"),
        ("trim('  a ')", "a"),
        ("true()", True),
        ("false()", False),
        ("TOLOWER('A')", "a"),
        ("ipRangeContains('10.0.0.0/8', '10.1.0.0/16')", True),
        ("ipRangeContains('10.0.0.1-10.0.0.9', '10.0.0.10')", False),
        ("ipRangeContains('fd00::/8', 'fd00::1')", True),
        ("addDays('2026-01-31T00:00:00Z', 1)", "2026-02-01T00:00:00.0000000Z"),
        ("addDays('2026-01-31T00:00:00.12345678Z', -1)", "2026-01-30T00:00:00.1234560Z"),
        ("addDays('2026-01-31', 1)", "2026-02-01T00:00:00.0000000Z"),
        ("utcNow()", "2026-12-01T10:00:00.1234560Z"),
        ("utcNow('u')", "2026-12-01 10:00:00Z"),
        ("utcNow('d')", "12/01/2026"),
        ("utcNow('o')", "2026-12-01T10:00:00.1234560Z"),
        ("utcNow('yyyyMMdd-HHmmss')", "20261201-100000"),
        ("field('name')", "stapp"),
        ("field('tags').env", "prd"),
        ("current()", "current None"),
        ("current('x')", "current x"),
        ("requestContext().apiVersion", "2023-01-01"),
        ("policy().assignmentId", "a"),
        ("resourceGroup().name", "rg-app"),
        ("subscription().subscriptionId", "s"),
    ],
)
def test_functions_give_what_azure_gives(text, expected):
    assert run(text) == expected


def test_parameters_and_property_names_in_any_case():
    assert run("parameters('p').KEY", p={"key": "v"}) == "v"


@pytest.mark.parametrize(
    ("text", "message"),
    [
        ("createObject('a', 1).b", "has no property 'b'"),
        ("createArray(1)[3]", "outside an array of 1"),
        ("createArray(1)['a']", "has no a string index"),
        ("int('ten')", "cannot read 'ten' as a whole number"),
        ("int(true)", "cannot read a boolean"),
        ("float('x')", "cannot read 'x' as a number"),
        ("float(true)", "cannot read a boolean"),
        ("bool('maybe')", "cannot read 'maybe'"),
        ("substring('ab', 1, 5)", "reaches past the end"),
        ("substring(1, 0)", "needs a string"),
        ("substring('ab', 'x')", "needs a whole number"),
        ("if('yes', 1, 2)", "needs a boolean condition"),
        ("if(true, 1)", "takes 3 arguments"),
        ("div(1, 0)", "cannot divide by zero"),
        ("mod(1, 0)", "cannot divide by zero"),
        ("add('a', 1)", "needs numbers"),
        ("max()", "needs at least one number"),
        ("and(true, 'x')", "needs booleans"),
        ("less(1, 'a')", "compares two numbers or two strings"),
        ("contains(1, 'a')", "needs a string, array or object"),
        ("empty(1)", "needs a string, array or object"),
        ("length(1)", "needs a string, array or object"),
        ("first(1)", "needs a string or array"),
        ("last(1)", "needs a string or array"),
        ("skip(1, 1)", "needs a string or array"),
        ("take(1, 1)", "needs a string or array"),
        ("split('a', '')", "needs a delimiter"),
        ("padLeft('a', 3, 'xy')", "pads with one character"),
        ("format('{1}', 'a')", "has no value for {1}"),
        ("join('a', ',')", "needs an array"),
        ("union(createArray(), createObject())", "all of one kind"),
        ("intersection(createArray(), createObject())", "all of one kind"),
        ("flatten('a')", "needs an array"),
        ("createObject('a')", "in pairs"),
        ("objectKeys('a')", "needs an object"),
        ("json('{')", "is not JSON"),
        ("base64ToString('***')", "cannot decode"),
        ("ipRangeContains('', '10.0.0.1')", "empty range"),
        ("ipRangeContains('10.0.0.0/8', '::1')", "cannot compare IPv4 with IPv6"),
        ("ipRangeContains('10.0.0.9-10.0.0.1', '10.0.0.1')", "as an address range"),
        ("ipRangeContains('nonsense', '10.0.0.1')", "as an address range"),
        ("addDays('soon', 1)", "is not an ISO 8601 date"),
        ("addDays(1, 1)", "is not a date and time"),
        ("toLower(1)", "needs a string"),
        ("first()", "was given nothing"),
    ],
)
def test_what_azure_cannot_evaluate_fails_the_evaluation(text, message):
    with pytest.raises(TemplateFailure, match=message):
        run(text)


@pytest.mark.parametrize(
    ("text", "message"),
    [
        ("resourceId('a', 'b')", "a template function a policy rule cannot call"),
        ("listKeys('a', 'b')", "a template function a policy rule cannot call"),
        ("listSecretsOfMine('a')", "a template function a policy rule cannot call"),
        ("uniqueString('a')", "cannot be evaluated offline"),
        ("nonsense('a')", "is not a function a policy rule can call"),
        ("format('{0:N2}', 1)", "cannot be evaluated offline"),
        ("utcNow('dddd')", "cannot be evaluated offline"),
    ],
)
def test_functions_that_cannot_be_evaluated_are_refused_by_name(text, message):
    with pytest.raises(InputError, match=message) as raised:
        run(text)
    assert not isinstance(raised.value, TemplateFailure)


def test_helpers_describe_values():
    assert [expressions.kind(value) for value in (None, True, 1, "a", [], {})] == [
        "null",
        "a boolean",
        "a number",
        "a string",
        "an array",
        "an object",
    ]
    assert expressions.as_text(None) == ""
    assert expressions.as_text(False) == "False"
    assert expressions.as_text([1, "a"]) == '[1,"a"]'
    assert (
        expressions.policy_time(datetime(2026, 1, 2, tzinfo=UTC)) == "2026-01-02T00:00:00.0000000Z"
    )
    assert expressions.has({"Name": 1}, "name")
    assert expressions.lookup({"a": 1}, "b") is expressions.MISSING
