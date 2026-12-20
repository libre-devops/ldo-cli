from libre_devops_helpers.servicenow.security_incidents import Choice, Field, SecurityIncident


def field(**more) -> Field:
    record = {
        "name": "task",
        "element": "state",
        "column_label": "State",
        "internal_type": "integer",
        "max_length": "40",
        "choice": "3",
    }
    record.update(more)
    return Field.from_record(record)


def test_a_field_is_read_from_its_dictionary_row():
    one = field(reference="", mandatory="true", default_value="1")
    assert (one.name, one.label, one.kind, one.table) == ("state", "State", "integer", "task")
    assert (one.mandatory, one.read_only, one.max_length, one.default) == (True, False, 40, "1")
    assert field(max_length="").max_length is None
    assert field(max_length="0").max_length is None


def test_system_fields_and_read_only_ones_cannot_be_set():
    assert field().settable
    assert not field(element="sys_created_on").settable
    assert not field(element="number").settable
    assert field(element="number").system
    assert not field(read_only="true").settable


def test_an_override_changes_the_default_and_whether_it_is_read_only_or_mandatory():
    one = field(default_value="1")
    changed = one.overridden(
        {
            "default_value": "10",
            "default_value_override": "true",
            "read_only": "true",
            "read_only_override": "true",
            "mandatory": "true",
            "mandatory_override": "true",
        }
    )
    assert (changed.default, changed.read_only, changed.mandatory) == ("10", True, True)
    # Values without their override flag are not applied.
    assert one.overridden({"default_value": "10", "read_only": "true"}) == one


def test_choices_are_ordered_and_say_how_they_are_offered():
    one = field().with_choices(
        (Choice("2", "Two", sequence=2), Choice("1", "One", sequence=1), Choice("x", "X", "a"))
    )
    assert [choice.value for choice in one.choices] == ["1", "2", "x"]
    assert one.choice_kind == "dropdown"
    assert not one.free_text
    assert field(choice="2").with_choices((Choice("a", "A"),)).free_text
    assert field().choice_kind == ""
    assert field(choice="7").with_choices((Choice("a", "A"),)).choice_kind == "dropdown"


def test_a_choice_with_an_odd_sequence_sorts_first():
    assert Choice.from_record({"value": "1", "label": "One", "sequence": "n/a"}).sequence == 0.0
    assert Choice.from_record({"value": "1", "label": "One", "sequence": "3"}).sequence == 3.0


def test_a_field_as_json_names_its_choices():
    one = field().with_choices((Choice("35", "Spear phishing", "Phishing"),))
    record = one.as_record()
    assert record["choices"] == [
        {"value": "35", "label": "Spear phishing", "depends_on": "Phishing"}
    ]
    assert (record["reference"], record["default"], record["settable"]) == (None, None, True)


def test_a_security_incident_as_json():
    incident = SecurityIncident.from_record(
        {"sys_id": "a" * 32, "number": "SIR0010001", "active": "true", "assigned_to": ""}
    )
    record = incident.as_record()
    assert (record["number"], record["active"], record["assigned_to"]) == ("SIR0010001", True, None)
