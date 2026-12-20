"""Security incidents, and the fields a security incident has on an instance.

A field's definition is spread over the tables ``sn_si_incident`` extends (``sm_order``,
then ``task``): each is defined once, on the table that adds it, and the security incident
table may override its default, whether it is read only, or its choices. ``Field`` is the
result of all that, as a security incident sees it.
"""

from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass, field, replace
from typing import Any

from libre_devops_helpers.core import fields

# Fields the instance fills in itself, which a new record does not set.
_SYSTEM_PREFIX = "sys_"
_FILLED_IN = frozenset({"number", "sys_id"})

# sys_dictionary's choice column: 0 is no choices, 1 a dropdown with a -- None -- entry,
# 2 suggestions (any text goes), 3 a dropdown without one.
SUGGESTIONS = "2"
_KINDS = {"0": "", "1": "dropdown with none", "2": "suggestions", "3": "dropdown"}


def _true(value: object) -> bool:
    return str(value).strip().lower() == "true"


@dataclass(frozen=True)
class Choice:
    """One choice a field offers: the value stored, the label shown, and the value of the
    field it depends on (a subcategory's category), when it depends on one."""

    value: str
    label: str
    depends_on: str = ""
    sequence: float = 0.0

    @classmethod
    def from_record(cls, record: Mapping[str, Any]) -> Choice:
        """A choice as ``sys_choice`` has it."""
        try:
            sequence = float(fields.text(record, "sequence") or 0)
        except ValueError:
            sequence = 0.0
        return cls(
            value=fields.text(record, "value"),
            label=fields.text(record, "label"),
            depends_on=fields.text(record, "dependent_value"),
            sequence=sequence,
        )


@dataclass(frozen=True)
class Field:
    """A field of a security incident: its name and label, its type, the table that
    defines it, and what it takes.

    ``reference`` is the table a reference field (or a list of them) points into.
    ``choice`` is sys_dictionary's choice kind (see ``_KINDS``), and ``choices`` the
    choices themselves. ``read_only`` is as the dictionary has it, which a form's UI
    policies can add to but the API does not.
    """

    name: str
    label: str
    kind: str
    table: str
    reference: str = ""
    mandatory: bool = False
    read_only: bool = False
    max_length: int | None = None
    default: str = ""
    choice: str = "0"
    choices: tuple[Choice, ...] = field(default=(), repr=False)

    FIELDS = (
        "name",
        "element",
        "column_label",
        "internal_type",
        "reference",
        "mandatory",
        "read_only",
        "max_length",
        "default_value",
        "choice",
    )

    @classmethod
    def from_record(cls, record: Mapping[str, Any]) -> Field:
        """A field as ``sys_dictionary`` defines it, without its choices or overrides."""
        length = fields.text(record, "max_length")
        return cls(
            name=fields.text(record, "element"),
            label=fields.text(record, "column_label"),
            kind=fields.text(record, "internal_type"),
            table=fields.text(record, "name"),
            reference=fields.text(record, "reference"),
            mandatory=_true(record.get("mandatory")),
            read_only=_true(record.get("read_only")),
            max_length=int(length) if length.isdigit() and int(length) > 0 else None,
            default=fields.text(record, "default_value"),
            choice=fields.text(record, "choice") or "0",
        )

    @property
    def system(self) -> bool:
        """Whether the instance fills the field in itself (``sys_id``, ``number``,
        ``sys_created_on`` and the like)."""
        return self.name.startswith(_SYSTEM_PREFIX) or self.name in _FILLED_IN

    @property
    def settable(self) -> bool:
        """Whether a new security incident may be given a value for the field."""
        return not self.read_only and not self.system

    @property
    def choice_kind(self) -> str:
        """How the field offers its choices, in words; empty when it offers none."""
        if not self.choices:
            return ""
        return _KINDS.get(self.choice, "dropdown")

    @property
    def free_text(self) -> bool:
        """Whether any value goes, its choices being only suggestions (or there being none)."""
        return not self.choices or self.choice in ("0", SUGGESTIONS)

    def overridden(self, override: Mapping[str, Any]) -> Field:
        """The field with a ``sys_dictionary_override`` row's changes for one table."""
        changed = self
        if _true(override.get("default_value_override")):
            changed = replace(changed, default=fields.text(override, "default_value"))
        if _true(override.get("read_only_override")):
            changed = replace(changed, read_only=_true(override.get("read_only")))
        if _true(override.get("mandatory_override")):
            changed = replace(changed, mandatory=_true(override.get("mandatory")))
        return changed

    def with_choices(self, choices: tuple[Choice, ...]) -> Field:
        """The field offering ``choices``, in their order."""
        ordered = tuple(sorted(choices, key=lambda one: (one.depends_on, one.sequence)))
        return replace(self, choices=ordered)

    def as_record(self) -> dict[str, Any]:
        """The field as ``-o json`` writes it."""
        return {
            "name": self.name,
            "label": self.label,
            "type": self.kind,
            "table": self.table,
            "reference": self.reference or None,
            "mandatory": self.mandatory,
            "read_only": self.read_only,
            "settable": self.settable,
            "max_length": self.max_length,
            "default": self.default or None,
            "choice_kind": self.choice_kind or None,
            "choices": [
                {"value": one.value, "label": one.label, "depends_on": one.depends_on or None}
                for one in self.choices
            ],
        }


@dataclass(frozen=True)
class SecurityIncident:
    """A security incident (``sn_si_incident``), with its fields as people read them:
    a state's label, a group's name."""

    sys_id: str
    number: str
    short_description: str
    state: str
    severity: str
    priority: str
    risk: str
    category: str
    subcategory: str
    assignment_group: str
    assigned_to: str
    opened_at: str
    active: bool
    raw: Mapping[str, Any] = field(default_factory=dict, repr=False)

    FIELDS = (
        "sys_id",
        "number",
        "short_description",
        "state",
        "severity",
        "priority",
        "risk",
        "category",
        "subcategory",
        "assignment_group",
        "assigned_to",
        "opened_at",
        "active",
    )

    @classmethod
    def from_record(cls, record: Mapping[str, Any]) -> SecurityIncident:
        """A security incident as the Table API returns it with display values."""
        return cls(
            sys_id=fields.text(record, "sys_id"),
            number=fields.text(record, "number"),
            short_description=fields.text(record, "short_description"),
            state=fields.text(record, "state"),
            severity=fields.text(record, "severity"),
            priority=fields.text(record, "priority"),
            risk=fields.text(record, "risk"),
            category=fields.text(record, "category"),
            subcategory=fields.text(record, "subcategory"),
            assignment_group=fields.text(record, "assignment_group"),
            assigned_to=fields.text(record, "assigned_to"),
            opened_at=fields.text(record, "opened_at"),
            active=_true(record.get("active")),
            raw=dict(record),
        )

    def as_record(self) -> dict[str, Any]:
        """The security incident as ``-o json`` writes it."""
        return {
            "sys_id": self.sys_id,
            "number": self.number,
            "short_description": self.short_description,
            "state": self.state,
            "severity": self.severity,
            "priority": self.priority,
            "risk": self.risk,
            "category": self.category,
            "subcategory": self.subcategory,
            "assignment_group": self.assignment_group or None,
            "assigned_to": self.assigned_to or None,
            "opened_at": self.opened_at,
            "active": self.active,
        }
