"""Exclusions: what a custom detection rule should not alert on, kept apart from its query.

A rule that alerts on a service account doing its job is tuned by editing its query, and the
reason, the person who asked and the date it should be looked at again are lost in the diff.
An exclusion keeps them beside the values it leaves out, in a file of its own::

    exclusions:
      - kind: accounts                      # one of the rule's entity mapping groups
        values: [svc-backup@contoso.com]
        rules: [privileged-group-member-added]   # each by its id or file name, or "*"
        reason: The backup service adds itself to Backup Operators each night.
        expires: "2027-03-31"               # the last day it applies (UTC)
        ticket: CHG0012345                  # optional
        columns: [TargetAccountUpn]         # optional: only these of its mapped columns

Each value is compared, in any case, with every column the rule maps for that kind, or with
those of them ``columns`` names, so an account can be named as any of its mapped columns
shows it. The exclusions that apply to a rule become one ``where`` appended to its query,
which a continuous rule may use too::

    | where tolower(tostring(TargetAccountUpn)) !in (@"svc-backup@contoso.com")

The Terraform module appends the same line at deploy, from the same files, and
tests/fakes/shared/detection-exclusions.json is the contract the two meet. An exclusion past
its date is not applied, by either.

Public API::

    from libre_devops_helpers.microsoft.detections import exclusions

    loaded = exclusions.read(paths)            # every entry, and each problem, placed
    line = exclusions.where(names, columns, loaded.exclusions, today)
    exclusions.apply(query, line)              # the query as it is deployed
    exclusions.check(loaded, rules, today)     # expired, unknown rules, unmapped kinds
"""

from __future__ import annotations

import re
from collections.abc import Mapping, Sequence
from dataclasses import dataclass, field
from datetime import date, timedelta
from pathlib import Path
from typing import Any

from libre_devops_helpers.core import fields, util, yaml_check, yaml_reader
from libre_devops_helpers.core.errors import InputError
from libre_devops_helpers.core.json_text import Note
from libre_devops_helpers.core.text_files import read_text

# The Terraform module's entity mapping groups, each a kind of entity a rule can map.
KINDS = (
    *("accounts", "ai_agents", "amazon_resources", "azure_resources", "cloud_applications"),
    *("dns", "files", "google_cloud_resources", "hosts", "ips", "mail_clusters"),
    *("mail_messages", "mailboxes", "oauth_applications", "processes", "registry_keys"),
    *("registry_values", "security_groups", "teams_messages", "urls"),
)
REQUIRED = ("kind", "values", "rules", "reason", "expires")
OPTIONAL = ("ticket", "columns")
EVERY_RULE = "*"
# An exclusion this close to its date is warned of, so it is renewed or let lapse on purpose.
WARN_WITHIN = timedelta(days=30)
RULE = "exclusion"

_DATE = re.compile(r"[0-9]{4}-[0-9]{2}-[0-9]{2}")
_COLUMN = re.compile(r"[A-Za-z_][A-Za-z0-9_]*")
_SHAPE = "write exclusions: followed by a list of entries, each with " + ", ".join(REQUIRED)
# The whitespace the Terraform module's regular expression (RE2's \s) trims from a query's end.
_TRAILING = " \t\n\f\r"
# The one letter Kusto's tolower leaves as it is, where Python writes an i and a combining dot.
_DOTTED_CAPITAL_I = "\u0130"


@dataclass(frozen=True)
class Exclusion:
    """One entry of an exclusions file, read and checked, with where each part of it was
    written (``places``, by key, and ``rules.0`` for a list's first item)."""

    kind: str
    values: tuple[str, ...]
    rules: tuple[str, ...]
    reason: str
    expires: date
    ticket: str = ""
    columns: tuple[str, ...] = ()
    path: Path = Path()
    places: Mapping[str, tuple[int, int]] = field(default_factory=dict)

    def at(self, part: str) -> tuple[int, int]:
        """Where ``part`` was written, or the entry when it was not."""
        return self.places.get(part) or self.places.get("", (1, 1))


@dataclass
class Loaded:
    """Every exclusion files held that could be used, and each problem with them, placed at
    its line and column in its file. An entry with a problem is not among the exclusions."""

    exclusions: list[Exclusion] = field(default_factory=list)
    notes: list[tuple[Path, Note]] = field(default_factory=list)
    files: int = 0

    @property
    def errors(self) -> list[tuple[Path, Note]]:
        """The problems that left an entry out."""
        return [(path, note) for path, note in self.notes if note.severity == "error"]


def read(paths: Sequence[Path]) -> Loaded:
    """The exclusions in every file ``paths`` names, each checked as it is written."""
    loaded = Loaded(files=len(paths))
    for path in paths:
        _read_file(path, loaded)
    return loaded


def _read_file(path: Path, loaded: Loaded) -> None:
    try:
        text = read_text(path).text
    except InputError as exc:
        loaded.notes.append((path, Note(1, 1, "error", RULE, str(exc))))
        return
    scanned = yaml_reader.scan(text)
    if scanned.error is not None or scanned.places is None:
        loaded.notes.append((path, _yaml_note(scanned.error)))
        return
    if len(scanned.documents) > 1:
        # Terraform's yamldecode refuses the whole file, so nothing in it would deploy.
        line, column = scanned.places.at(1, [])
        message = (
            "an exclusions file holds one document, and Terraform refuses a second: move its "
            "entries into the list above, or a file of their own"
        )
        loaded.notes.append((path, Note(line, column, "error", RULE, message)))
        return
    document = scanned.documents[0]
    entries = document.get("exclusions") if isinstance(document, dict) else None
    if not isinstance(entries, list):
        loaded.notes.append((path, Note(1, 1, "error", RULE, f"no exclusions: {_SHAPE}")))
        return
    for extra in sorted(set(document) - {"exclusions"}):
        line, column = scanned.places.at(0, [extra], key=True)
        note = Note(line, column, "error", RULE, f"unknown key {extra}: {_SHAPE}")
        loaded.notes.append((path, note))
    # Each value written plain, by where it is: Terraform reads some as other than text.
    plain = {(found.line, found.column): found.text for found in scanned.plains if not found.key}
    for index, entry in enumerate(entries):
        reader = _Entry(path, scanned.places, index, plain)
        exclusion = reader.read(entry)
        placed = sorted(reader.notes, key=lambda note: (note.line, note.column))
        loaded.notes.extend((path, note) for note in placed)
        if exclusion is not None:
            loaded.exclusions.append(exclusion)


def _yaml_note(error: Exception | None) -> Note:
    if isinstance(error, yaml_reader.NotYamlError):
        hint = f" ({error.hint})" if error.hint else ""
        return Note(error.line, error.column, "error", RULE, error.detail + hint)
    return Note(1, 1, "error", RULE, str(error or "the input is empty"))


class _Entry:
    """Reads one entry, saying where each problem in it is."""

    def __init__(
        self,
        path: Path,
        places: yaml_reader.Places,
        index: int,
        plain: dict[tuple[int, int], str] | None = None,
    ) -> None:
        self.path = path
        self.places = places
        self.index = index
        self.plain = plain or {}
        self.notes: list[Note] = []
        self.where: dict[str, tuple[int, int]] = {"": self._at([], key=True)}

    def _at(self, path: list[str | int], *, key: bool = False) -> tuple[int, int]:
        return self.places.at(0, ["exclusions", self.index, *path], key=key)

    def _problem(self, place: tuple[int, int], message: str) -> None:
        self.notes.append(Note(place[0], place[1], "error", RULE, message))

    def read(self, entry: Any) -> Exclusion | None:
        if not isinstance(entry, dict):
            self._problem(self.where[""], f"an exclusion is a mapping: {_SHAPE}")
            return None
        self._keys(entry)
        kind = self._kind(entry)
        values = self._texts(entry, "values")
        rules = self._rules(entry)
        reason = self._text(entry, "reason")
        expires = self._date(entry)
        ticket = self._text(entry, "ticket") if "ticket" in entry else ""
        columns = self._columns(entry) if "columns" in entry else ()
        if self.notes or kind is None or expires is None:
            return None
        return Exclusion(
            kind, values, rules, reason, expires, ticket, columns, self.path, self.where
        )

    def _keys(self, entry: dict[str, Any]) -> None:
        allowed = ", ".join((*REQUIRED, *OPTIONAL))
        for key in entry:
            if key not in REQUIRED and key not in OPTIONAL:
                self._problem(
                    self._at([key], key=True), f"unknown key {key}: an exclusion has {allowed}"
                )
        for key in REQUIRED:
            if key not in entry:
                self._problem(self.where[""], f"the exclusion has no {key}")
            else:
                self.where[key] = self._at([key])

    def _kind(self, entry: dict[str, Any]) -> str | None:
        if "kind" not in entry:
            return None
        kind = entry["kind"]
        if isinstance(kind, str) and kind in KINDS:
            return kind
        if not isinstance(kind, str):
            message = f"kind is an entity mapping group, one of {', '.join(KINDS)}"
            self._problem(self.where["kind"], message)
            return None
        close = util.closest(kind, KINDS)
        nearest = f": did you mean {close}?" if close else f" (one of {', '.join(KINDS)})"
        self._problem(self.where["kind"], f"{kind} is not an entity mapping group{nearest}")
        return None

    def _text(self, entry: dict[str, Any], key: str) -> str:
        value = entry.get(key)
        if key not in entry:
            return ""
        if not isinstance(value, str) or not value.strip():
            self._problem(self._at([key]), f"{key} is text, and not empty")
            return ""
        return value

    def _list(self, entry: dict[str, Any], key: str) -> list[tuple[int, Any]]:
        value = entry.get(key)
        if key not in entry:
            return []
        if not isinstance(value, list) or not value:
            self._problem(self._at([key]), f"{key} is a list, and not empty")
            return []
        return list(enumerate(value))

    def _texts(self, entry: dict[str, Any], key: str) -> tuple[str, ...]:
        found: list[str] = []
        for number, value in self._list(entry, key):
            place = self._at([key, number])
            self.where[f"{key}.{number}"] = place
            if not isinstance(value, str) or not value.strip():
                self._problem(place, f"each of {key} is text, and not empty: quote a number")
            elif "\n" in value or "\r" in value:
                self._problem(place, f"each of {key} is one line")
            elif (truth := yaml_check.terraform_boolean(self.plain.get(place, ""))) is not None:
                # The module, reading the file with yamldecode, is given true or false, and
                # refuses it: what is left out must be what was written.
                word = "true" if truth else "false"
                self._problem(
                    place, f"{value} is {word} to Terraform's yamldecode, not text: quote it"
                )
            else:
                found.append(value)
        return tuple(found)

    def _rules(self, entry: dict[str, Any]) -> tuple[str, ...]:
        rules = self._texts(entry, "rules")
        if EVERY_RULE in rules and len(rules) > 1:
            self._problem(self.where["rules"], f'"{EVERY_RULE}" means every rule: write it alone')
        return rules

    def _date(self, entry: dict[str, Any]) -> date | None:
        if "expires" not in entry:
            return None
        value = entry["expires"]
        text = value if isinstance(value, str) else ""
        try:
            if _DATE.fullmatch(text):
                return date.fromisoformat(text)
        except ValueError:
            pass
        self._problem(
            self.where["expires"], f"expires is a date, such as 2027-03-31, not {value!r}"
        )
        return None

    def _columns(self, entry: dict[str, Any]) -> tuple[str, ...]:
        columns = self._texts(entry, "columns")
        written = entry["columns"] if isinstance(entry["columns"], list) else []
        # Numbered as written, so that each is placed at its own item, past any left out.
        for number, column in enumerate(written):
            if column in columns and not _COLUMN.fullmatch(column):
                self._problem(self.where[f"columns.{number}"], f"{column} is not a column name")
        return columns


# Rules -----------------------------------------------------------------------------------


def rule_names(path: Path, spec: Mapping[str, Any]) -> tuple[str, ...]:
    """The names an exclusion may give a rule: its id, as the Terraform module keys it (the
    rule's id field, or else its file name), and its file name."""
    stem = path.stem
    given = spec.get("id")
    if isinstance(given, bool) or not isinstance(given, (str, int)) or not str(given).strip():
        return (stem,)
    return tuple(dict.fromkeys((str(given), stem)))


def entity_columns(spec: Mapping[str, Any]) -> dict[str, list[str]]:
    """The columns a rule maps, by kind: each ``..._column`` of each of its entity
    mappings, in the order written."""
    mappings = fields.mapping(fields.mapping(spec.get("alert")).get("entity_mappings"))
    found: dict[str, list[str]] = {}
    for kind, items in mappings.items():
        for item in items if isinstance(items, list) else []:
            for key, column in fields.mapping(item).items():
                if key.endswith("_column") and isinstance(column, str) and column.strip():
                    columns = found.setdefault(kind, [])
                    if column not in columns:
                        columns.append(column)
    return found


def active(exclusions: Sequence[Exclusion], today: date) -> list[Exclusion]:
    """The exclusions still in force on ``today``: those whose date has not passed."""
    return [exclusion for exclusion in exclusions if exclusion.expires >= today]


def applies(exclusion: Exclusion, names: Sequence[str]) -> bool:
    """Whether ``exclusion`` names the rule with ``names``, or every rule."""
    return EVERY_RULE in exclusion.rules or any(name in exclusion.rules for name in names)


def compared(exclusion: Exclusion, columns: Mapping[str, Sequence[str]]) -> list[str]:
    """The columns of a rule mapping ``columns`` that ``exclusion`` compares its values
    with: those mapped for its kind, narrowed to those it names."""
    mapped = columns.get(exclusion.kind, [])
    if not exclusion.columns:
        return list(mapped)
    return [column for column in mapped if column in exclusion.columns]


def where(
    names: Sequence[str],
    columns: Mapping[str, Sequence[str]],
    exclusions: Sequence[Exclusion],
    today: date,
) -> str:
    """The ``where`` leaving out what the exclusions in force on ``today`` say, for the rule
    with ``names`` mapping ``columns``: each column once, in order of name, each with every
    value it is compared with, lowercased, in order; nothing when none apply."""
    by_column: dict[str, set[str]] = {}
    for exclusion in active(exclusions, today):
        if not applies(exclusion, names):
            continue
        for column in compared(exclusion, columns):
            by_column.setdefault(column, set()).update(map(lowered, exclusion.values))
    tests = [_left_out(column, values) for column, values in sorted(by_column.items())]
    return "| where " + " and ".join(tests) if tests else ""


def lowered(value: str) -> str:
    """``value`` as Kusto's tolower writes it, which is what the appended line compares it
    with: each character lowered on its own, so a capital sigma is the same small sigma
    wherever it stands, and the dotted capital I (U+0130) kept. Python's lower() differs on
    both, and a value it lowered would never match. Checked against the Kusto emulator for
    every letter with a lowercase form: only letters newer than the engine's Unicode tables
    (those Unicode 16 added) can differ."""
    return "".join(char if char == _DOTTED_CAPITAL_I else char.lower() for char in value)


def _left_out(column: str, values: set[str]) -> str:
    """The test keeping a row whose ``column`` is none of ``values``, in any case. tostring
    lets it compare a column of any type, and an empty one is kept."""
    listed = ", ".join(_verbatim(value) for value in sorted(values))
    return f"tolower(tostring({column})) !in ({listed})"


def _verbatim(value: str) -> str:
    return '@"' + value.replace('"', '""') + '"'


def apply(query: str, line: str) -> str:
    """``query`` with ``line`` appended on a line of its own, as it is deployed: the query
    unchanged when there is no line."""
    return f"{query.rstrip(_TRAILING)}\n{line}" if line else query


# Checking against the rules ---------------------------------------------------------------


def check(
    loaded: Loaded, rules: Sequence[tuple[Path, Mapping[str, Any]]], today: date
) -> list[tuple[Path, Note]]:
    """What is wrong with exclusions that could be read, given every rule they could name
    (each rule's file and what it holds): an exclusion past its date, or near it; a rule
    named that there is not, or that maps nothing of the exclusion's kind; and a column
    named that no rule it applies to maps."""
    known = [(rule_names(path, spec), entity_columns(spec)) for path, spec in rules]
    found: list[tuple[Path, Note]] = []
    for exclusion in loaded.exclusions:
        notes = _dated(exclusion, today)
        named = _named(exclusion, known)
        # A column is only worth checking against rules that are there and map the kind.
        notes.extend(named or _columned(exclusion, known))
        found.extend((exclusion.path, note) for note in notes)
    return found


def _dated(exclusion: Exclusion, today: date) -> list[Note]:
    line, column = exclusion.at("expires")
    if exclusion.expires < today:
        message = (
            f"expired on {exclusion.expires}, so it is not applied: renew it with a new date "
            "and reason, or delete it"
        )
        return [Note(line, column, "error", RULE, message)]
    left = (exclusion.expires - today).days
    if exclusion.expires - today <= WARN_WITHIN:
        when = "today" if left == 0 else f"in {left} day(s)"
        message = f"expires {when}, on {exclusion.expires}: renew it, or let it lapse"
        return [Note(line, column, "warning", RULE, message)]
    return []


_Known = list[tuple[tuple[str, ...], dict[str, list[str]]]]


def _named(exclusion: Exclusion, known: _Known) -> list[Note]:
    """A rule the exclusion names that there is not, or that maps nothing it compares; for
    every rule, that none does."""
    if EVERY_RULE in exclusion.rules:
        if any(_compares(exclusion, columns) for _names, columns in known):
            return []
        line, column = exclusion.at("rules")
        return [Note(line, column, "error", RULE, f"no rule maps {_mapped(exclusion)}")]
    every = [name for names, _columns in known for name in names]
    found: list[Note] = []
    for number, name in enumerate(exclusion.rules):
        line, column = exclusion.at(f"rules.{number}")
        # A name can be one rule's id and another's file name: it is applied to each, so it
        # is a problem only when none of them maps what it compares, as the module has it.
        named = [mapped for names, mapped in known if name in names]
        if not named:
            close = util.closest(name, every)
            nearest = f": did you mean {close}?" if close else ""
            message = f"no rule is named {name}, by its id or its file name{nearest}"
            found.append(Note(line, column, "error", RULE, message))
        elif not any(_compares(exclusion, columns) for columns in named):
            message = f"{name} does not map {_mapped(exclusion)}, so nothing would be left out"
            found.append(Note(line, column, "error", RULE, message))
    return found


def _columned(exclusion: Exclusion, known: _Known) -> list[Note]:
    """Each column the exclusion names that no rule it applies to maps for its kind."""
    mapped = {
        column
        for names, columns in known
        if applies(exclusion, names)
        for column in columns.get(exclusion.kind, [])
    }
    found: list[Note] = []
    for number, name in enumerate(exclusion.columns):
        if name not in mapped:
            line, column = exclusion.at(f"columns.{number}")
            message = f"no rule it applies to maps {name} as one of its {exclusion.kind}"
            found.append(Note(line, column, "error", RULE, message))
    return found


def _compares(exclusion: Exclusion, columns: Mapping[str, Sequence[str]]) -> bool:
    return bool(compared(exclusion, columns))


def _mapped(exclusion: Exclusion) -> str:
    """What a rule must map for the exclusion to apply to it."""
    if exclusion.columns:
        return f"{' or '.join(exclusion.columns)} as one of its {exclusion.kind}"
    return f"a column as one of its {exclusion.kind}"
