"""Whether a custom detection rule's query may run continuously (NRT: frequency ``PT0S``).

Defender runs a continuous rule on each event as it arrives, in near real time, rather than
querying on a schedule, so only a query that works on one event at a time may run so.
Microsoft lists the limits in "Create and manage custom detection rules" (Queries you can
run continuously): one table from its list, only the operators and functions of Azure
Monitor's transformations ("Supported KQL features"), no joins, unions or externaldata, no
comments, and each regular expression a quoted string. Where Microsoft's pages disagree (the
custom detections page shows a summarize as fit to run continuously), this follows the list
that page links to.

The query is read with a tokeniser of its own, so nothing here needs .NET. LibreDevOpsHelpers'
twin, Test-LdoDetectionRule, reads it with Kusto.Language instead, and the cases in the
shared detection-continuous.json hold the two to the same problems, at the same places, in the
same words.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from libre_devops_helpers.core import fields, yaml_reader
from libre_devops_helpers.core.errors import InputError
from libre_devops_helpers.core.json_text import Note
from libre_devops_helpers.core.text_files import read_text
from libre_devops_helpers.microsoft.detections import query_errors

# The frequency that runs a rule continuously. The Terraform module compares it in capitals.
CONTINUOUS = "PT0S"

# Microsoft's lists, as https://learn.microsoft.com/defender-xdr/custom-detection-rules and
# https://learn.microsoft.com/azure/azure-monitor/essentials/data-collection-transformations-structure
# give them in December 2026: Defender's tables, not Sentinel's.
TABLES = frozenset(
    {
        "AlertEvidence",
        "CloudAppEvents",
        "DeviceEvents",
        "DeviceFileCertificateInfo",
        "DeviceFileEvents",
        "DeviceImageLoadEvents",
        "DeviceInfo",
        "DeviceLogonEvents",
        "DeviceNetworkEvents",
        "DeviceNetworkInfo",
        "DeviceProcessEvents",
        "DeviceRegistryEvents",
        "EmailAttachmentInfo",
        "EmailEvents",
        "EmailPostDeliveryEvents",
        "EmailUrlInfo",
        "IdentityDirectoryEvents",
        "IdentityLogonEvents",
        "IdentityQueryEvents",
        "UrlClickEvents",
    }
)
# The tabular operators that act on one row: print and datatable are on Microsoft's list too,
# but each starts a query, and a continuous rule starts with its table.
OPERATORS = (
    "where",
    "extend",
    "project",
    "parse",
    "parse-kv",
    "project-away",
    "project-rename",
)
FUNCTIONS = frozenset(
    {
        # Bitwise and conversion.
        *("binary_and", "binary_or", "binary_not", "binary_shift_left", "binary_shift_right"),
        *("binary_xor", "tobool", "todatetime", "todouble", "toreal", "toguid", "tohex"),
        *("toint", "tolong", "tostring", "totimespan"),
        # Dates and times.
        *("ago", "datetime_add", "datetime_diff", "datetime_part", "dayofmonth", "dayofweek"),
        *("dayofyear", "endofday", "endofmonth", "endofweek", "endofyear", "getmonth"),
        *("monthofyear", "getyear", "hourofday", "make_datetime", "make_timespan", "now"),
        *("startofday", "startofmonth", "startofweek", "startofyear", "weekofyear"),
        # Dynamic values and arrays, and addresses.
        *("array_concat", "array_length", "bag_merge", "bag_remove_keys", "pack", "pack_all"),
        *("pack_array", "parse_json", "parse_xml", "zip", "ipv4_is_in_range", "ipv4_is_match"),
        *("ipv4_is_private", "parse_ipv4", "parse_ipv6"),
        # Arithmetic and conditions. Microsoft lists iif, and its own example writes iff: the
        # two are one function.
        *("abs", "bin", "floor", "ceiling", "exp", "exp10", "exp2", "isfinite", "isinf"),
        *("isnan", "log", "log10", "log2", "pow", "round", "sign", "case", "iif", "iff"),
        *("max_of", "min_of"),
        # Strings and types; columnifexists is listed among the operators.
        *("base64_encodestring", "base64_decodestring", "countof", "extract", "extract_all"),
        *("indexof", "isempty", "isnotempty", "replace", "split", "strcat", "strcat_delim"),
        *("strlen", "substring", "tolower", "toupper", "hash_sha256", "gettype", "isnotnull"),
        *("isnull", "columnifexists"),
    }
)
# Kusto's operators that are not on the list, and what to write instead.
INSTEAD = {
    "has_any": "has ... or has ...",
    "has_all": "has ... and has ...",
    "in~": "=~ ... or =~ ..., or tolower(...) in (...)",
    "!in~": "!~ ... and !~ ..., or tolower(...) !in (...)",
    "hasprefix": "startswith",
    "!hasprefix": "!startswith",
    "hasprefix_cs": "startswith_cs",
    "!hasprefix_cs": "!startswith_cs",
    "hassuffix": "endswith",
    "!hassuffix": "!endswith",
    "hassuffix_cs": "endswith_cs",
    "!hassuffix_cs": "!endswith_cs",
    "between": ">= ... and <= ...",
    "!between": "< ... or > ...",
}
# EmailEvents runs continuously without these two columns.
EMAIL_COLUMNS = frozenset({"LatestDeliveryLocation", "LatestDeliveryAction"})

# Words Kusto never reads as a function's name, even with ( after them: its operators,
# literals (datetime(...), dynamic(...)), and the names of an operator's parameters
# (kind=inner (...)), as Kusto.Language reads them; with and on as parse-kv and mv-apply use
# them. toscalar and materialize are left out on purpose: each is named as a function.
_NOT_CALLS = frozenset(
    {
        *("and", "or", "in", "!in", "in~", "!in~", "between"),
        *("!between", "has", "!has", "has_cs", "!has_cs", "has_any", "has_all", "hasprefix"),
        *("!hasprefix", "hasprefix_cs", "!hasprefix_cs", "hassuffix", "!hassuffix"),
        *("hassuffix_cs", "!hassuffix_cs", "contains", "!contains", "contains_cs"),
        *("!contains_cs", "containscs", "notcontains", "notcontainscs", "startswith"),
        *("!startswith", "startswith_cs", "!startswith_cs", "endswith", "!endswith"),
        *("endswith_cs", "!endswith_cs", "like", "likecs", "notlike", "notlikecs", "matches"),
        *("regex", "bool", "boolean", "byte", "char", "date", "datetime", "decimal", "double"),
        *("dynamic", "float", "guid", "int", "int8", "int16", "int32", "int64", "long", "real"),
        *("string", "time", "timespan", "typeof", "uint", "uint8", "uint16", "uint32"),
        *("uint64", "ulong", "uniqueid", "uuid", "datatable", "externaldata", "external_data"),
        *("as", "by", "of", "on", "to", "with", "kind", "flags", "withsource", "with_source"),
        *("bagexpansion", "isfuzzy", "with_itemindex", "with_match_id", "with_step_name"),
        *("asc", "desc", "first", "last", "print", "project", "where", "union", "search"),
        *("find", "invoke", "sample", "set"),
    }
)
# Kusto's tabular operators: one of these opening a bracketed sub-query, as in mv-apply's
# on (summarize ...), is an operator, though no | comes before it.
_TABULAR = frozenset(
    {
        *("as", "assert-schema", "consume", "count", "distinct", "evaluate", "extend", "facet"),
        *("filter", "find", "fork", "getschema", "invoke", "join", "limit", "lookup"),
        *("macro-expand", "make-graph", "make-series", "mv-apply", "mv-expand", "order"),
        *("parse", "parse-kv", "parse-where", "partition", "print", "project", "project-away"),
        *("project-keep", "project-rename", "project-reorder", "range", "reduce", "render"),
        *("sample", "sample-distinct", "scan", "search", "serialize", "sort", "summarize"),
        *("take", "top", "top-hitters", "top-nested", "union", "where"),
    }
)
# What may follow an operator that opens a sub-query: (count) alone is a column.
_ARGUMENTS = frozenset({"word", "number", "string"})
# Statements a query may hold before its own, which Kusto does not read as the query.
_OTHER_STATEMENTS = frozenset({"set", "declare", "alias", "restrict"})
_NEGATED = "in~|in|between|(?:contains|has|hasprefix|hassuffix|startswith|endswith)(?:_cs)?"
# A query's tokens. Strings and comments come first, so nothing inside one is read as code:
# ``` and ~~~ strings span lines, verbatim ones (@"...", h@'...') double their quotes, and
# the others escape with a backslash. A word is a name, a negated operator (!has), in~, or a
# hint's dotted name (hint.strategy).
_TOKEN = re.compile(
    r"""
    (?P<space>\s+)
    |(?P<comment>//[^\n]*)
    |(?P<string>```.*?```|~~~.*?~~~
        |[hH]?@'[^'\n]*(?:''[^'\n]*)*'|[hH]?@"[^"\n]*(?:""[^"\n]*)*"
        |[hH]?'(?:[^'\\\n]|\\.)*'|[hH]?"(?:[^"\\\n]|\\.)*")
    |(?P<number>0[xX][0-9A-Fa-f]+|[0-9]+(?:\.[0-9]+)?(?:[eE][-+]?[0-9]+)?[A-Za-z]*)
    |(?P<word>!(?:"""
    + _NEGATED
    + r""")(?![A-Za-z0-9_~])|in~|hint\.[A-Za-z_][A-Za-z0-9_]*|[A-Za-z_$][A-Za-z0-9_]*)
    |(?P<other>==|=~|!=|!~|<=|>=|=>|\.\.|.)
    """,
    re.VERBOSE | re.DOTALL,
)
_VERBATIM = re.compile(r"[hH]?@")
_OPENS = {"(": ")", "[": "]", "{": "}"}


@dataclass(frozen=True)
class _Token:
    kind: str
    text: str
    start: int

    @property
    def end(self) -> int:
        return self.start + len(self.text)


@dataclass(frozen=True)
class _Found:
    """A problem ``offset`` characters into the query."""

    offset: int
    rule: str
    message: str


@dataclass
class RuleCheck:
    """What checking one rule file found: whether it runs continuously, and each problem,
    at its line and column in the file."""

    path: Path
    continuous: bool = False
    notes: list[Note] = field(default_factory=list)


def is_continuous(frequency: Any) -> bool:
    """Whether a rule's ``frequency`` runs it continuously, as the Terraform module decides."""
    return isinstance(frequency, str) and frequency.strip().upper() == CONTINUOUS


def problems(query: str) -> list[Note]:
    """Everything in ``query`` a continuous rule may not do, in order, each placed by its
    line and position in the query (both from 1)."""
    tokens, comments = _read(query)
    statements = _statements(tokens)
    statement = _query_statement(statements)
    names = _operator_names(tokens)
    table = statement[0].text if statement else ""
    found = [
        *_statement_problems(statements, statement),
        *_operator_problems(tokens, names),
        *_call_problems(tokens, names),
        *_keyword_problems(tokens),
        *_comment_problems(comments),
        *_regex_problems(tokens),
        *_column_problems(tokens, table),
    ]
    found.sort(key=lambda problem: problem.offset)
    return [_note(query, problem) for problem in found]


def check_rule(path: Path) -> RuleCheck:
    """Check the rule file ``path``: when it runs continuously, its query against the limits,
    each problem placed at its line and column in the file. A file that cannot be read as a
    rule is one problem."""
    try:
        text = read_text(path).text
    except InputError as exc:
        return RuleCheck(path, notes=[Note(1, 1, "error", "rule-file", str(exc))])
    scanned = yaml_reader.scan(text)
    if scanned.error is not None or scanned.places is None:
        return RuleCheck(path, notes=[_yaml_note(scanned.error)])
    spec = fields.mapping(scanned.documents[0] if scanned.documents else None)
    if not is_continuous(spec.get("frequency")):
        return RuleCheck(path)
    query = spec.get("query")
    if not isinstance(query, str) or not query.strip():
        line, column = scanned.places.at(0, ["frequency"], key=True)
        message = "the rule runs continuously, and has no query to check"
        return RuleCheck(path, True, [Note(line, column, "error", "rule-query", message)])
    source = query_errors.source_of(path, text, *scanned.places.at(0, ["query"]), query)
    return RuleCheck(path, True, [_placed(source, query, note) for note in problems(query)])


def _yaml_note(error: Exception | None) -> Note:
    """Why a rule file could not be read, where reading stopped, as ``yaml check`` says it."""
    if isinstance(error, yaml_reader.NotYamlError):
        hint = f" ({error.hint})" if error.hint else ""
        return Note(error.line, error.column, "error", "rule-file", error.detail + hint)
    return Note(1, 1, "error", "rule-file", str(error or "the input is empty"))


def _placed(source: query_errors.QuerySource, query: str, note: Note) -> Note:
    """``note``, placed in the query, placed in the rule's file instead: exactly for a
    literal block, and otherwise at the query's start, saying where in the query."""
    exact = source.place(query, note.line, note.column)
    if exact is not None:
        return Note(exact[0], exact[1], note.severity, note.rule, note.message)
    where = f" (line {note.line}, position {note.column} of the query)"
    return Note(source.line, source.column, note.severity, note.rule, note.message + where)


def _note(query: str, problem: _Found) -> Note:
    line = query.count("\n", 0, problem.offset) + 1
    position = problem.offset - (query.rfind("\n", 0, problem.offset) + 1) + 1
    return Note(line, position, "error", problem.rule, problem.message)


# Reading ------------------------------------------------------------------------------------


def _read(query: str) -> tuple[list[_Token], list[_Token]]:
    """The query's tokens, without spaces, and its comments apart."""
    tokens: list[_Token] = []
    comments: list[_Token] = []
    for match in _TOKEN.finditer(query):
        kind = match.lastgroup or "other"
        token = _Token(kind, match.group(), match.start())
        if kind == "comment":
            comments.append(token)
        elif kind != "space":
            tokens.append(token)
    return tokens, comments


def _statements(tokens: list[_Token]) -> list[list[_Token]]:
    """The tokens of each statement: the query split at each ; outside brackets."""
    statements: list[list[_Token]] = [[]]
    closing: list[str] = []
    for token in tokens:
        if token.text in _OPENS:
            closing.append(_OPENS[token.text])
        elif closing and token.text == closing[-1]:
            closing.pop()
        if token.text == ";" and not closing:
            statements.append([])
        else:
            statements[-1].append(token)
    return [statement for statement in statements if statement]


def _query_statement(statements: list[list[_Token]]) -> list[_Token]:
    """The statement that is the query: the first that is not a let, set or other."""
    for statement in statements:
        if statement[0].text != "let" and statement[0].text not in _OTHER_STATEMENTS:
            return statement
    return []


def _operator_names(tokens: list[_Token]) -> dict[int, str]:
    """Each operator, by the index of its first token: its name, with a dashed name's parts
    (project-away) joined. An operator comes after a |, or opens a bracketed sub-query."""
    names: dict[int, str] = {}
    for index, token in enumerate(tokens[:-1]):
        if tokens[index + 1].kind != "word" or token.text not in "|(":
            continue
        name, last = _dashed(tokens, index + 1)
        if token.text == "|" or _opens_query(tokens, name, last):
            names[index + 1] = name
    return names


def _opens_query(tokens: list[_Token], name: str, last: int) -> bool:
    following = tokens[last + 1] if last + 1 < len(tokens) else None
    return name in _TABULAR and following is not None and following.kind in _ARGUMENTS


def _dashed(tokens: list[_Token], index: int) -> tuple[str, int]:
    """The name starting at ``index``, with its dashed parts, and the index of its last."""
    name = tokens[index].text
    end = tokens[index].end
    while index + 2 < len(tokens):
        dash, part = tokens[index + 1], tokens[index + 2]
        if dash.text != "-" or dash.start != end or part.start != dash.end or part.kind != "word":
            break
        name += "-" + part.text
        end = part.end
        index += 2
    return name, index


# Checking -----------------------------------------------------------------------------------


def _statement_problems(statements: list[list[_Token]], statement: list[_Token]) -> list[_Found]:
    """A let before the query, and a query that does not start with a table on the list:
    the Terraform module, too, reads the table from the text before the first |."""
    found = [
        _Found(
            first.start,
            "continuous-let",
            "let: a continuous rule starts with its one table, so write the value into the "
            "query instead",
        )
        for first in (each[0] for each in statements)
        if first.text == "let"
    ]
    if statement and statement[0].text not in TABLES:
        first = statement[0]
        found.append(
            _Found(
                first.start,
                "continuous-table",
                f"{first.text} is not one of the tables a continuous rule can read: put the "
                "rule on a schedule (frequency: PT1H) instead",
            )
        )
    return found


def _operator_problems(tokens: list[_Token], names: dict[int, str]) -> list[_Found]:
    allowed = ", ".join(OPERATORS)
    return [
        _Found(
            tokens[index].start,
            "continuous-operator",
            f"{name} is not one of the operators a continuous rule may use: {allowed}",
        )
        for index, name in names.items()
        if name not in OPERATORS
    ]


def _call_problems(tokens: list[_Token], names: dict[int, str]) -> list[_Found]:
    found: list[_Found] = []
    for index, token in enumerate(tokens[:-1]):
        if not _is_call(tokens, index) or index in names or token.text in FUNCTIONS:
            continue
        message = f"{token.text}() is not one of the functions a continuous rule may use"
        found.append(_Found(token.start, "continuous-function", message))
    return found


def _is_call(tokens: list[_Token], index: int) -> bool:
    """Whether the word at ``index`` names a function it calls: a ( follows, and it is not
    one of Kusto's words, nor the value of an operator's parameter (kind=inner (...))."""
    token = tokens[index]
    if token.kind != "word" or tokens[index + 1].text != "(" or token.text in _NOT_CALLS:
        return False
    named = index >= 2 and tokens[index - 1].text == "="
    return not (named and _is_parameter(tokens[index - 2].text))


def _is_parameter(name: str) -> bool:
    return name in _NOT_CALLS or name.startswith("hint.")


def _keyword_problems(tokens: list[_Token]) -> list[_Found]:
    return [
        _Found(
            token.start,
            "continuous-operator",
            f"{token.text} is not one of the operators a continuous rule may use: write "
            f"{INSTEAD[token.text]} instead",
        )
        for token in tokens
        if token.kind == "word" and token.text in INSTEAD
    ]


def _comment_problems(comments: list[_Token]) -> list[_Found]:
    message = "a continuous rule may hold no comments: say it in the rule's description instead"
    return [_Found(comment.start, "continuous-comment", message) for comment in comments]


def _regex_problems(tokens: list[_Token]) -> list[_Found]:
    """A regular expression that is not a quoted string written after matches regex. With
    nothing after it, the query does not parse, which the KQL syntax check reports."""
    found: list[_Found] = []
    for index, token in enumerate(tokens[:-2]):
        if token.text != "matches" or tokens[index + 1].text != "regex":
            continue
        pattern = tokens[index + 2]
        if pattern.kind != "string":
            message = (
                "a continuous rule's regular expression is written in the query, as a quoted string"
            )
            found.append(_Found(pattern.start, "continuous-regex", message))
        elif _VERBATIM.match(pattern.text):
            message = (
                'write the regular expression quoted, each backslash doubled ("\\\\d" for \\d), '
                'not verbatim (@"..."), as Microsoft asks of a continuous rule'
            )
            found.append(_Found(pattern.start, "continuous-regex", message))
    return found


def _column_problems(tokens: list[_Token], table: str) -> list[_Found]:
    if table != "EmailEvents":
        return []
    return [
        _Found(
            token.start,
            "continuous-column",
            f"a continuous rule cannot read EmailEvents' {token.text}",
        )
        for token in tokens
        if token.kind == "word" and token.text in EMAIL_COLUMNS
    ]
