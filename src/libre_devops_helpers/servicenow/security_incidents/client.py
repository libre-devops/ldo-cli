"""Reading security incidents and their fields, finding what a reference field points at,
and making a security incident."""

from __future__ import annotations

import re
from collections.abc import Iterable, Mapping
from typing import Any

from libre_devops_helpers.core import fields
from libre_devops_helpers.core.errors import AmbiguousError, ApiError, InputError, NotFoundError
from libre_devops_helpers.servicenow.security_incidents.models import (
    Choice,
    Field,
    SecurityIncident,
)
from libre_devops_helpers.servicenow.tables import TableClient, condition

# Security Incident Response's table of security incidents (the instance feature names it
# too, to tell whether the application is installed).
TABLE = "sn_si_incident"
# A table's name, as it goes into an encoded query.
_TABLE_NAME = re.compile(r"[a-z0-9_]+")
# A record's sys_id: 32 hexadecimal digits.
_SYS_ID = re.compile(r"[0-9a-f]{32}")
# More tables than any real hierarchy has: a loop in sys_db_object stops here.
_DEPTH = 10
# The field a table's records are shown by when the dictionary names none.
_DEFAULT_DISPLAY = "name"
# People are found by their user ID and email, as well as by name.
_USER_TABLE = "sys_user"
_OVERRIDE_FIELDS = (
    "element",
    "default_value",
    "default_value_override",
    "read_only",
    "read_only_override",
    "mandatory",
    "mandatory_override",
)
_CHOICE_FIELDS = ("name", "element", "value", "label", "sequence", "dependent_value")


def _table_name(name: str) -> str:
    if not _TABLE_NAME.fullmatch(name):
        raise InputError(f"{name!r} is not a ServiceNow table name")
    return name


def is_sys_id(text: str) -> bool:
    """Whether ``text`` is a record's sys_id (32 hexadecimal digits)."""
    return _SYS_ID.fullmatch(text) is not None


class SecurityIncidentClient:
    """Security incidents through the Table API: their fields, the incidents themselves, and
    making one."""

    def __init__(self, tables: TableClient, table: str = TABLE) -> None:
        self.tables = tables
        self.table = _table_name(table)
        self._hierarchies: dict[str, tuple[str, ...]] = {}
        self._displays: dict[str, str] = {}

    def hierarchy(self, table: str | None = None) -> tuple[str, ...]:
        """``table`` (the security incident table unless named) and the tables it extends,
        nearest first: ``sn_si_incident``, ``sm_order``, ``task``."""
        start = _table_name(table or self.table)
        if start not in self._hierarchies:
            found: list[str] = []
            name = start
            while name and name not in found and len(found) < _DEPTH:
                row = self.tables.first(
                    "sys_db_object",
                    query=condition("name", name),
                    fields=("name", "super_class.name"),
                )
                if row is None:
                    break
                found.append(name)
                name = fields.text(row, "super_class.name")
            if not found:
                raise NotFoundError(
                    f"this instance has no {start} table",
                    hint="Security Incident Response is not installed: see snow instance"
                    if start == TABLE
                    else None,
                )
            self._hierarchies[start] = tuple(found)
        return self._hierarchies[start]

    def fields(self) -> list[Field]:
        """Every field a security incident has, by name: each as the table nearest the
        security incident defines it, with that table's overrides and choices."""
        hierarchy = self.hierarchy()
        tables = ",".join(hierarchy)
        defined = self.tables.records(
            "sys_dictionary", query=f"nameIN{tables}^active=true", fields=Field.FIELDS
        )
        nearest = _nearest(defined, hierarchy)
        overrides = self.tables.records(
            "sys_dictionary_override",
            query=condition("name", self.table),
            fields=_OVERRIDE_FIELDS,
        )
        for override in overrides:
            name = fields.text(override, "element")
            if name in nearest:
                nearest[name] = nearest[name].overridden(override)
        choices = self.tables.records(
            "sys_choice",
            query=f"nameIN{tables}^inactive=false^language=en",
            fields=_CHOICE_FIELDS,
        )
        for name, offered in _nearest_choices(choices, hierarchy).items():
            if name in nearest:
                nearest[name] = nearest[name].with_choices(offered)
        return sorted(nearest.values(), key=lambda one: one.name)

    def security_incidents(
        self,
        *,
        active_only: bool = True,
        mine: bool = False,
        query: str | None = None,
        limit: int | None = None,
    ) -> list[SecurityIncident]:
        """Security incidents, newest first: open ones unless ``active_only`` is False, those
        assigned to whoever is signed in with ``mine``, and those matching the encoded
        ``query``."""
        if query is not None and any(mark in query for mark in ("\n", "\r")):
            raise InputError("an encoded query is one line")
        parts = []
        if active_only:
            parts.append("active=true")
        if mine:
            parts.append("assigned_to=javascript:gs.getUserID()")
        if query:
            parts.append(query)
        parts.append("ORDERBYDESCopened_at")
        rows = self.tables.records(
            self.table,
            query="^".join(parts),
            fields=SecurityIncident.FIELDS,
            limit=limit,
            display_value=True,
        )
        return [SecurityIncident.from_record(row) for row in rows]

    def open_with(self, short_description: str) -> SecurityIncident | None:
        """The newest open security incident whose short description is exactly this."""
        found = self.security_incidents(
            query=condition("short_description", short_description), limit=1
        )
        return found[0] if found else None

    def display_field(self, table: str) -> str:
        """The field ``table``'s records are shown by: the one its dictionary (or a table it
        extends) marks as the display, else ``name``."""
        if table not in self._displays:
            tables = ",".join(self.hierarchy(table))
            rows = self.tables.records(
                "sys_dictionary",
                query=f"nameIN{tables}^display=true",
                fields=("name", "element"),
            )
            marked = _nearest_names(rows, self.hierarchy(table))
            self._displays[table] = marked or _DEFAULT_DISPLAY
        return self._displays[table]

    def reference(self, table: str, text: str) -> tuple[str, str]:
        """The record of ``table`` that ``text`` names, as its sys_id and the name it is shown
        by. ``text`` is a sys_id, or the record's display value (a group's or a person's
        name); a person may be named by user ID or email too. An empty name finds nobody:
        asked as it is, it would find whoever has no email."""
        table = _table_name(table)
        display = self.display_field(table)
        nobody = NotFoundError(
            f"no {table} record is {text!r}",
            hint=f"give its {display} exactly, or its sys_id",
        )
        if not text.strip():
            raise nobody
        if is_sys_id(text):
            query = condition("sys_id", text)
        else:
            query = condition(display, text)
            if table == _USER_TABLE:
                query += f"^OR{condition('user_name', text)}^OR{condition('email', text)}"
        rows = self.tables.records(table, query=query, fields=("sys_id", display), limit=2)
        if not rows:
            raise nobody
        if len(rows) > 1:
            raise AmbiguousError(
                f"more than one {table} record is {text!r}",
                hint="give its sys_id instead",
            )
        return fields.text(rows[0], "sys_id"), fields.text(rows[0], display) or text

    def is_member(self, user: str, group: str) -> bool:
        """Whether the user with sys_id ``user`` is a member of the group with sys_id
        ``group``."""
        row = self.tables.first(
            "sys_user_grmember",
            query=f"{condition('user', user)}^{condition('group', group)}",
            fields=("sys_id",),
        )
        return row is not None

    def create(self, values: Mapping[str, str]) -> SecurityIncident:
        """Make a security incident from ``values`` (each field's stored value)."""
        record = self.tables.insert(self.table, values)
        if not fields.text(record, "sys_id"):
            raise ApiError("ServiceNow: the new security incident came back without a sys_id")
        return SecurityIncident.from_record(record)


def _rank(hierarchy: tuple[str, ...]) -> dict[str, int]:
    return {table: place for place, table in enumerate(hierarchy)}


def _nearest(rows: Iterable[Mapping[str, Any]], hierarchy: tuple[str, ...]) -> dict[str, Field]:
    """Each field once, as the table nearest the start of ``hierarchy`` defines it. A row
    with no element is the table's own record, not a field."""
    rank = _rank(hierarchy)
    chosen: dict[str, Field] = {}
    for row in rows:
        one = Field.from_record(row)
        if not one.name or one.table not in rank:
            continue
        held = chosen.get(one.name)
        if held is None or rank[one.table] < rank[held.table]:
            chosen[one.name] = one
    return chosen


def _nearest_choices(
    rows: Iterable[Mapping[str, Any]], hierarchy: tuple[str, ...]
) -> dict[str, tuple[Choice, ...]]:
    """Each field's choices, from the table nearest the start of ``hierarchy`` that has
    any: a table's own choices for a field replace those of the table it extends."""
    rank = _rank(hierarchy)
    by_table: dict[tuple[str, str], list[Choice]] = {}
    for row in rows:
        table, name = fields.text(row, "name"), fields.text(row, "element")
        if table in rank and name:
            by_table.setdefault((name, table), []).append(Choice.from_record(row))
    chosen: dict[str, tuple[str, tuple[Choice, ...]]] = {}
    for (name, table), offered in by_table.items():
        held = chosen.get(name)
        if held is None or rank[table] < rank[held[0]]:
            chosen[name] = (table, tuple(offered))
    return {name: offered for name, (_, offered) in chosen.items()}


def _nearest_names(rows: Iterable[Mapping[str, Any]], hierarchy: tuple[str, ...]) -> str:
    """The element of the row from the table nearest the start of ``hierarchy``."""
    rank = _rank(hierarchy)
    ranked = [
        (rank[fields.text(row, "name")], fields.text(row, "element"))
        for row in rows
        if fields.text(row, "name") in rank and fields.text(row, "element")
    ]
    return min(ranked)[1] if ranked else ""
