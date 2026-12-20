import json

from fakes.servicenow import INSTANCE, PASSWORD, USERNAME, FakeInstance, add_security_incidents, run
from fakes.tenant import usage_error
from libre_devops_helpers.core.errors import ApiError, InputError

BASIC = {
    "SNOW_INSTANCE_URL": INSTANCE,
    "SNOW_INSTANCE_USERNAME": USERNAME,
    "SNOW_INSTANCE_PASSWORD": PASSWORD,
}


def sir(args, instance=None):
    return run(
        ["snow", "sir", *args], instance or add_security_incidents(FakeInstance()), environ=BASIC
    )


def test_fields_lists_each_field_with_what_it_takes():
    result = sir(["fields"])
    assert result.exit_code == 0, result.output
    severity = next(line for line in result.stdout.splitlines() if line.startswith("severity "))
    assert "sn_si_incident" in severity
    assert "3 (dropdown)" in severity
    opened_by = next(line for line in result.stdout.splitlines() if line.startswith("opened_by"))
    assert "(script)" in opened_by
    assert "field(s)" in result.stderr


def test_fields_searches_and_keeps_to_the_settable_ones():
    result = sir(["fields", "impact", "-o", "json"])
    assert [field["name"] for field in json.loads(result.stdout)] == ["information_impact"]
    settable = json.loads(sir(["fields", "--settable", "-o", "json"]).stdout)
    names = {field["name"] for field in settable}
    assert "confidence_score" not in names
    assert "number" not in names
    assert "severity" in names


def test_choices_lists_every_field_with_choices_or_one():
    every = sir(["choices"])
    assert every.exit_code == 0, every.output
    assert "Spear phishing" in every.stdout
    one = json.loads(sir(["choices", "severity", "-o", "json"]).stdout)
    assert one[0] == {"field": "severity", "value": "1", "label": "1 - High", "depends_on": None}
    subcategories = json.loads(sir(["choices", "subcategory", "-o", "json"]).stdout)
    assert subcategories[0]["depends_on"] == "Phishing"


def test_choices_of_a_field_without_any_is_refused_with_the_nearest():
    result = sir(["choices", "severty"])
    assert isinstance(result.exception, InputError)
    assert "no field 'severty' with choices" in str(result.exception)
    assert "did you mean 'severity'" in (result.exception.hint or "")


def test_list_shows_the_open_ones_or_all():
    result = sir(["list"])
    assert result.exit_code == 0, result.output
    assert "SIR0010001" in result.stdout
    assert "SIR0010002" not in result.stdout
    every = json.loads(sir(["list", "--all", "-o", "json"]).stdout)
    assert [one["number"] for one in every] == ["SIR0010001", "SIR0010002"]
    assert every[1]["active"] is False


def test_list_says_when_the_limit_stopped_it():
    result = sir(["list", "--all", "--limit", "1"])
    assert "--limit 1 stopped the list" in result.stderr


def test_raise_without_write_says_what_it_would_raise_and_sends_nothing():
    instance = add_security_incidents(FakeInstance())
    result = sir(
        [
            "raise",
            "Phishing email",
            "-d",
            "Reported by finance",
            "-s",
            "category=Phishing",
            "-s",
            "severity=High",
            "--set",
            "assignment_group=Security Incident Response",
        ],
        instance,
    )
    assert result.exit_code == 3, result.output
    assert "(new)" in result.stdout
    assert "1 - High" in result.stdout
    assert "Reported by finance" in result.stdout
    assert "--write makes the changes" in result.stderr
    assert instance.inserted == []


def test_raise_with_write_raises_it_once_and_says_where():
    instance = add_security_incidents(FakeInstance())
    result = sir(["raise", "Phishing email", "-s", "severity=1", "--write"], instance)
    assert result.exit_code == 0, result.output
    assert "SIR0010003" in result.stdout
    assert f"raised SIR0010003: {INSTANCE}/sn_si_incident.do?sys_id=" in result.stderr
    assert instance.inserted == [{"short_description": "Phishing email", "severity": "1"}]
    again = sir(["raise", "Phishing email", "--write", "-o", "json"], instance)
    assert again.exit_code == 0, again.output
    assert json.loads(again.stdout)[0]["result"] == "as asked already"
    assert "SIR0010003 is open with that short description already" in again.stderr
    assert len(instance.inserted) == 1


def test_raise_takes_fields_as_field_equals_value():
    result = sir(["raise", "Phishing email", "--set", "severity"])
    assert result.exit_code == 2
    assert "FIELD=VALUE" in usage_error(result)


def test_raise_refused_by_a_business_rule_fails_and_names_it():
    instance = add_security_incidents(FakeInstance())
    instance.abort_inserts = "Group change validation"
    result = sir(["raise", "Phishing email", "--write"], instance)
    assert "failed" in result.stdout
    assert isinstance(result.exception, ApiError)
    assert "Group change validation" in str(result.exception)
