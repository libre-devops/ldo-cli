import pytest

from libre_devops_helpers.core.errors import AmbiguousError, InputError
from libre_devops_helpers.servicenow.security_incidents import Choice, Field, choice, resolve

SEVERITY = Field("severity", "Severity", "integer", "sn_si_incident", choice="3").with_choices(
    (Choice("1", "1 - High"), Choice("2", "2 - Medium"), Choice("3", "3 - Low"))
)
SUBCATEGORY = Field("subcategory", "Subcategory", "string", "sm_order", choice="1").with_choices(
    (
        Choice("35", "Spear phishing", "Phishing"),
        Choice("35", "Unauthorized monitoring", "Reconnaissance activity"),
        Choice("36", "Monitoring", "Reconnaissance activity"),
        Choice("37", "monitoring", "Policy violation"),
    )
)


class Lookup:
    """Finds a reference by turning its name upper case, as a stand-in for the instance."""

    def __init__(self) -> None:
        self.asked: list[tuple[str, str]] = []

    def reference(self, table: str, text: str) -> tuple[str, str]:
        self.asked.append((table, text))
        return text.upper(), f"{text} ({table})"


@pytest.mark.parametrize("text", ["1", "1 - High", "1 - high", "High", "HIGH"])
def test_a_choice_is_found_by_value_label_or_bare_label(text):
    assert choice(SEVERITY, text) == ("1", "1 - High")


def test_a_choice_the_field_has_not_got_is_refused_with_what_it_has():
    with pytest.raises(InputError) as caught:
        choice(SEVERITY, "Hgh")
    assert "did you mean 'High'" not in (caught.value.hint or "")
    assert "1 - High, 2 - Medium, 3 - Low" in (caught.value.hint or "")
    assert "snow sir choices severity" in (caught.value.hint or "")
    with pytest.raises(InputError) as caught:
        choice(SEVERITY, "1 - Hihg")
    assert "did you mean '1 - High'" in (caught.value.hint or "")


def test_a_long_list_of_choices_is_cut_short_in_the_hint():
    many = SEVERITY.with_choices(tuple(Choice(str(n), f"Choice {n}") for n in range(20)))
    with pytest.raises(InputError) as caught:
        choice(many, "nothing like it")
    assert caught.value.hint.endswith(", ... ('ldo snow sir choices severity' lists them)")


def test_a_dependent_choice_is_read_within_what_it_depends_on():
    assert choice(SUBCATEGORY, "35", depends_on="Reconnaissance activity") == (
        "35",
        "Unauthorized monitoring",
    )
    assert choice(SUBCATEGORY, "Spear phishing", depends_on="Phishing") == ("35", "Spear phishing")
    with pytest.raises(InputError):
        choice(SUBCATEGORY, "Port scanning", depends_on="Phishing")


def test_two_choices_with_different_values_are_ambiguous():
    with pytest.raises(AmbiguousError, match=r"monitoring \(37\), Monitoring \(36\)"):
        choice(SUBCATEGORY, "MONITORING")


def test_a_field_that_cannot_be_set_is_refused():
    lookup = Lookup()
    with pytest.raises(InputError, match="the instance fills it in"):
        resolve(Field("number", "Number", "string", "task"), "SIR1", lookup)
    with pytest.raises(InputError, match="it is read only"):
        resolve(Field("score", "Score", "decimal", "x", read_only=True), "1", lookup)


def test_a_reference_is_looked_up_and_a_list_of_them_each_one():
    lookup = Lookup()
    group = Field("assignment_group", "Group", "reference", "task", reference="sys_user_group")
    assert resolve(group, "soc", lookup) == ("SOC", "soc (sys_user_group)")
    watchers = Field("watch_list", "Watch list", "glide_list", "task", reference="sys_user")
    assert resolve(watchers, "ana, bob,", lookup) == (
        "ANA,BOB",
        "ana (sys_user), bob (sys_user)",
    )
    assert lookup.asked[-2:] == [("sys_user", "ana"), ("sys_user", "bob")]


def test_a_list_of_choices_and_a_list_of_plain_values():
    impact = Field("information_impact", "Impact", "glide_list", "x", choice="1").with_choices(
        (Choice("privacy_breach", "Privacy Breach"), Choice("integrity_loss", "Integrity Loss"))
    )
    assert resolve(impact, "privacy breach,Integrity Loss", Lookup()) == (
        "privacy_breach,integrity_loss",
        "Privacy Breach, Integrity Loss",
    )
    tags = Field("tags", "Tags", "glide_list", "x")
    assert resolve(tags, "a,b", Lookup()) == ("a,b", "a, b")
    with pytest.raises(InputError, match="at least one"):
        resolve(tags, " , ", Lookup())


def test_suggestions_take_any_text_and_a_choice_field_takes_its_choices():
    short = Field("short_description", "Short", "string", "task", choice="2").with_choices(
        (Choice("Reset my password", "Reset my password"),)
    )
    assert resolve(short, "Anything", Lookup()) == ("Anything", "Anything")
    assert resolve(SEVERITY, "Low", Lookup()) == ("3", "3 - Low")


@pytest.mark.parametrize(
    ("kind", "text", "stored"),
    [
        ("boolean", "Yes", "true"),
        ("boolean", "0", "false"),
        ("integer", " 42 ", "42"),
        ("decimal", "-1.5", "-1.5"),
        ("glide_date_time", "2026-12-20 09:30:00", "2026-12-20 09:30:00"),
        ("glide_date_time", "2026-12-20 09:30", "2026-12-20 09:30"),
        ("glide_date", "2026-12-20", "2026-12-20"),
        ("string", " kept as written ", " kept as written "),
        ("journal_input", "line one\nline two", "line one\nline two"),
    ],
)
def test_plain_values_are_checked_against_their_type(kind, text, stored):
    assert resolve(Field("f", "F", kind, "x", max_length=100), text, Lookup())[0] == stored


@pytest.mark.parametrize(
    ("kind", "text", "said"),
    [
        ("boolean", "maybe", "true or false"),
        ("integer", "ten", "a number"),
        ("glide_date_time", "yesterday", "a date"),
        ("glide_date_time", "2026-12-20T09:30:00", "a date"),
        ("string", "x" * 11, "10 characters at most"),
    ],
)
def test_a_value_that_does_not_fit_its_type_is_refused(kind, text, said):
    with pytest.raises(InputError, match=said):
        resolve(Field("f", "F", kind, "x", max_length=10), text, Lookup())
