"""Security Copilot manifests: their shape, names, formats and settings, references, the
interactive agent's rules and placeholders, with both spellings where Microsoft has two."""

import copy

import pytest

from fakes import copilot
from libre_devops_helpers.microsoft.copilot import security_copilot, validation


@pytest.fixture
def check(tmp_path):
    def checked(document, *, store=False, name="agent.yaml"):
        path = tmp_path / name
        if isinstance(document, str):
            path.write_text(document, "utf-8")
        else:
            copilot.write_yaml(path, document)
        found = validation.validate([path], store=store)
        return [(finding.level, finding.rule, finding.path) for finding in found]

    return checked


def _manifest():
    return copilot.security_copilot()


def _agent_skill(document):
    return document["SkillGroups"][0]["Skills"][0]


def _kql_skill(document):
    return document["SkillGroups"][1]["Skills"][0]


def _kql_group(document):
    return document["SkillGroups"][1]["Skills"]


def _renamed(name):
    def change(document):
        document["Descriptor"]["Name"] = name
        _definition(document)["RequiredSkillsets"] = [name]
        _definition(document)["Triggers"][0]["ProcessSkill"] = f"{name}.TriageAgent"

    return change


def _definition(document):
    return document["AgentDefinitions"][0]


def test_a_manifest_that_keeps_the_rules_has_no_findings(check):
    assert check(_manifest()) == []
    assert check(_manifest(), store=True) == []


@pytest.mark.parametrize(
    ("text", "rule"),
    [("Descriptor: [\n", "parse"), ("Descriptor: 1\n", "sc-shape")],
    ids=["broken", "not a map"],
)
def test_a_manifest_that_cannot_be_read(check, text, rule):
    assert [found[1] for found in check(text)] == [rule]


def test_a_manifest_named_alone_that_is_not_a_map_of_one_descriptor(tmp_path):
    report = validation.Report()
    bundle = validation.packages.Bundle(str(tmp_path), {"a.yaml": b"- Descriptor\n"})
    assert security_copilot.check(bundle, "a.yaml", report, store_rules=False) is None
    assert [finding.rule for finding in report.findings] == ["sc-shape"]


def _set(path, value):
    def change(document):
        target = document
        for step in path[:-1]:
            target = target[step]
        if value is _DROP:
            del target[path[-1]]
        else:
            target[path[-1]] = value

    return change


_DROP = object()
DESCRIPTOR = ["Descriptor"]
AGENT = ["SkillGroups", 0, "Skills", 0]
KQL = ["SkillGroups", 1, "Skills", 0]
DEFINITION = ["AgentDefinitions", 0]
TRIGGER = [*DEFINITION, "Triggers", 0]

FAILS = [
    ("no name", _set([*DESCRIPTOR, "Name"], _DROP), "sc-name", "$.Descriptor.Name"),
    ("name with @", _set([*DESCRIPTOR, "Name"], "LDO@x"), "sc-name", "$.Descriptor.Name"),
    ("no description", _set([*DESCRIPTOR, "Description"], ""), "sc-required", None),
    ("settings not a list", _set([*DESCRIPTOR, "Settings"], {}), "sc-shape", None),
    (
        "setting with no name",
        _set([*DESCRIPTOR, "Settings", 0], {"Label": "x"}),
        "sc-required",
        None,
    ),
    (
        "two auth schemes",
        _set([*DESCRIPTOR, "SupportedAuthTypes"], ["None", "Basic"]),
        "sc-auth",
        None,
    ),
    ("unknown auth", _set([*DESCRIPTOR, "SupportedAuthTypes"], ["Magic"]), "sc-auth", None),
    ("auth not a list", _set([*DESCRIPTOR, "SupportedAuthTypes"], "None"), "sc-shape", None),
    ("groups not a list", _set(["SkillGroups"], {}), "sc-shape", None),
    ("group not a map", _set(["SkillGroups", 0], "x"), "sc-shape", None),
    ("unknown format", _set(["SkillGroups", 0, "Format"], "Python"), "sc-format", None),
    ("no skills", _set(["SkillGroups", 1, "Skills"], []), "sc-required", None),
    ("skill not a map", lambda document: _kql_group(document).append("x"), "sc-shape", None),
    ("skill with no name", _set([*KQL, "Name"], _DROP), "sc-name", None),
    ("skill name with a period", _set([*KQL, "Name"], "Recent.SignIns"), "sc-name", None),
    ("skill name taken", _set([*KQL, "Name"], "TriageAgent"), "sc-name", None),
    ("inputs not a list", _set([*KQL, "Inputs"], {}), "sc-shape", None),
    ("input with no name", _set([*KQL, "Inputs", 0], {"Description": "x"}), "sc-name", None),
    ("no instructions", _set([*AGENT, "Settings"], {}), "sc-settings", None),
    ("bad interfaces", _set([*AGENT, "Interfaces"], ["Chat"]), "sc-shape", None),
    ("no target", _set([*KQL, "Settings", "Target"], _DROP), "sc-target", None),
    ("unknown target", _set([*KQL, "Settings", "Target"], "Splunk"), "sc-target", None),
    ("no template", _set([*KQL, "Settings", "Template"], _DROP), "sc-template", None),
    ("two templates", _set([*KQL, "Settings", "TemplateUrl"], "https://x"), "sc-template", None),
    ("long template", _set([*KQL, "Settings", "Template"], "x" * 80_001), "sc-size", None),
    ("no sentinel setting", _set([*KQL, "Settings", "WorkspaceName"], _DROP), "sc-settings", None),
    ("definitions empty", _set(["AgentDefinitions"], []), "sc-shape", None),
    ("definition not a map", _set(DEFINITION, "x"), "sc-shape", None),
    ("definition name", _set([*DEFINITION, "Name"], "Triage Agent"), "sc-name", None),
    ("no publisher", _set([*DEFINITION, "Publisher"], _DROP), "sc-required", None),
    ("no required", _set([*DEFINITION, "RequiredSkillsets"], _DROP), "sc-required", None),
    ("not its own", _set([*DEFINITION, "RequiredSkillsets"], ["Other"]), "sc-skillsets", None),
    (
        "bad constraint",
        _set([*DEFINITION, "AgentSingleInstanceConstraint"], "One"),
        "sc-shape",
        None,
    ),
    ("no triggers", _set([*DEFINITION, "Triggers"], []), "sc-required", None),
    ("trigger not a map", _set([*DEFINITION, "Triggers", 0], "x"), "sc-shape", None),
    ("trigger name", _set([*TRIGGER, "Name"], "A b"), "sc-name", None),
    ("no process skill", _set([*TRIGGER, "ProcessSkill"], _DROP), "sc-required", None),
    ("bad cadence", _set([*TRIGGER, "DefaultPeriodSeconds"], -1), "sc-cadence", None),
    ("cadence a flag", _set([*TRIGGER, "DefaultPeriodSeconds"], True), "sc-cadence", None),
    ("no dot", _set([*TRIGGER, "ProcessSkill"], "TriageAgent"), "sc-reference", None),
    (
        "no such skill",
        _set([*TRIGGER, "ProcessSkill"], "LDO.TriageAgent.Nope"),
        "sc-reference",
        None,
    ),
    ("other skillset", _set([*TRIGGER, "FetchSkill"], "Other.Skill"), "sc-reference", None),
    ("children not a list", _set([*AGENT, "ChildSkills"], "x"), "sc-shape", None),
    ("unknown child", _set([*AGENT, "ChildSkills"], ["Nope"]), "sc-reference", None),
    (
        "unknown placeholder",
        _set([*KQL, "Settings", "Template"], "T | take {{Count}}"),
        "sc-placeholder",
        None,
    ),
    (
        "rendered placeholder",
        _set([*KQL, "Settings", "Template"], "{{dataset:x}}"),
        "sc-placeholder",
        None,
    ),
]


@pytest.mark.parametrize(
    ("change", "rule", "path"), [case[1:] for case in FAILS], ids=[case[0] for case in FAILS]
)
def test_each_rule_fails_what_breaks_it(check, change, rule, path):
    document = _manifest()
    change(document)
    found = check(document)
    assert ("FAIL", rule) in [(level, found_rule) for level, found_rule, _path in found]
    if path:
        assert ("FAIL", rule, path) in found


WARNS = [
    ("unknown top key", _set(["Extra"], 1), "WARN", "sc-shape"),
    ("top-level settings", _set(["Settings"], {"HistoryPassDownMode": "x"}), "INFO", "sc-shape"),
    ("space in skillset", _renamed("LDO Triage"), "WARN", "sc-name"),
    ("no display name", _set([*DESCRIPTOR, "DisplayName"], _DROP), "WARN", "sc-recommended"),
    ("skill description", _set([*KQL, "Description"], _DROP), "WARN", "sc-recommended"),
    ("no interfaces", _set([*AGENT, "Interfaces"], _DROP), "WARN", "sc-recommended"),
    ("agent spelt Agent", _set(["SkillGroups", 0, "Format"], "Agent"), "INFO", "sc-spelling"),
    ("kql spelt Kql", _set(["SkillGroups", 1, "Format"], "Kql"), "WARN", "sc-spelling"),
    ("poll period", _set([*TRIGGER, "DefaultPeriodSeconds"], _DROP), "WARN", "sc-cadence"),
    ("APIKey", _set([*DESCRIPTOR, "SupportedAuthTypes"], ["APIKey"]), "INFO", "sc-spelling"),
    (
        "authorization",
        _set([*DESCRIPTOR, "Authorization"], {"Type": "APIKey"}),
        "INFO",
        "sc-spelling",
    ),
    ("no definitions", _set(["AgentDefinitions"], _DROP), "INFO", "sc-shape"),
]


@pytest.mark.parametrize(
    ("change", "level", "rule"), [case[1:] for case in WARNS], ids=[case[0] for case in WARNS]
)
def test_what_is_only_worth_saying(check, change, level, rule):
    document = _manifest()
    if rule == "sc-cadence":
        _set([*TRIGGER, "DefaultPollPeriodSeconds"], 0)(document)
    else:
        change(document)
    found = check(document)
    assert (level, rule) in [(found_level, found_rule) for found_level, found_rule, _path in found]
    assert not [one for one in found if one[0] == "FAIL"]


def test_the_portal_s_spelling_of_the_cadence_is_said(check):
    document = _manifest()
    trigger = _definition(document)["Triggers"][0]
    trigger["DefaultPollPeriodSeconds"] = trigger.pop("DefaultPeriodSeconds")
    assert check(document) == [
        ("INFO", "sc-spelling", "$.AgentDefinitions[0].Triggers[0].DefaultPollPeriodSeconds")
    ]


def test_two_agent_definitions_fail(check):
    document = _manifest()
    document["AgentDefinitions"].append(copy.deepcopy(_definition(document)))
    assert ("FAIL", "sc-shape", "$.AgentDefinitions") in check(document)


def _interactive(document, **changes):
    skill = _agent_skill(document)
    skill["Interfaces"] = ["InteractiveAgent"]
    skill["Inputs"] = [{"Name": "UserRequest", "Description": "What the user asks."}]
    skill.update(changes)
    _definition(document)["PromptSkill"] = "LDO.TriageAgent.TriageAgent"
    return document


def test_an_interactive_agent_s_prompt_skill(check):
    assert check(_interactive(_manifest())) == []
    wrong = _interactive(_manifest(), Interfaces=["Agent"], Inputs=[{"Name": "Ask"}])
    found = [rule for level, rule, _path in check(wrong) if level == "FAIL"]
    assert found == ["sc-interactive", "sc-interactive"]
    other = _manifest()
    _definition(other)["PromptSkill"] = "Other.Skill"
    _definition(other)["RequiredSkillsets"].append("Other")
    assert check(other) == []


@pytest.mark.parametrize(
    ("kind", "settings", "rule"),
    [
        ("MCP", {"Endpoint": "https://x"}, "sc-settings"),
        (
            "MCP",
            {
                "Endpoint": "https://x",
                "UseStreamableHttp": True,
                "UsePluginAuth": False,
                "AllowedTools": [],
            },
            "sc-settings",
        ),
        ("API", {}, "sc-settings"),
        ("GPT", {"Template": "Summarise {{Text}}"}, "sc-settings"),
        ("LogicApp", {"SubscriptionId": "s"}, "sc-settings"),
        ("KQL", {"Target": "Kusto", "Template": "T"}, "sc-settings"),
        ("GPT", {"ModelName": "gpt-4.1", "TemplateFile": "a.txt"}, "sc-template"),
    ],
)
def test_each_format_needs_its_settings(check, kind, settings, rule):
    document = _manifest()
    document["SkillGroups"].append(
        {
            "Format": kind,
            "Skills": [
                {
                    "Name": "Extra",
                    "Description": "x",
                    "Inputs": [{"Name": "Text"}],
                    "Settings": settings,
                }
            ],
        }
    )
    assert ("FAIL", rule) in [(level, found) for level, found, _path in check(document)]


@pytest.mark.parametrize(
    ("group", "found"),
    [
        ({"Format": "API", "Settings": {"OpenApiSpecUrl": "https://x/openapi.yaml"}}, []),
        (
            {"Format": "API", "Settings": {"OpenApiSpecURL": "https://x/openapi.yaml"}},
            [("INFO", "sc-spelling")],
        ),
        (
            {
                "Format": "MCP",
                "Settings": {
                    "Endpoint": "https://x",
                    "UseStreamableHttp": True,
                    "UsePluginAuth": True,
                    "AllowedTools": ["a"],
                },
            },
            [],
        ),
        (
            {
                "Format": "GPT",
                "Settings": {"PackageUrl": "https://x/p.zip"},
                "Skills": [
                    {
                        "Name": "Summary",
                        "Description": "x",
                        "Settings": {"ModelName": "gpt-4o", "TemplateFile": "s.txt"},
                    }
                ],
            },
            [],
        ),
        (
            {
                "Format": "GPT",
                "Skills": [
                    {
                        "Name": "Summary",
                        "Description": "x",
                        "Settings": {"ModelName": "gpt-5", "Template": "x"},
                    }
                ],
            },
            [("WARN", "sc-settings")],
        ),
    ],
)
def test_groups_of_other_formats(check, group, found):
    document = _manifest()
    document["SkillGroups"].append(group)
    assert [(level, rule) for level, rule, _path in check(document)] == found


def test_a_child_skill_may_be_another_skillset_s(check):
    document = _manifest()
    _agent_skill(document)["ChildSkills"] = ["RecentSignIns", "Other.Lookup", "Lookup", 3]
    _definition(document)["RequiredSkillsets"].append("Other")
    assert check(document) == []


def test_placeholders_are_each_named_once():
    assert security_copilot.placeholders("{{ A }} {{B}} {{A}}") == ["A", "B"]


def test_a_placeholder_in_a_list_or_a_map_is_found(check):
    document = _manifest()
    _kql_skill(document)["Settings"]["Extra"] = {"Rows": ["{{Nope}}"]}
    assert ("FAIL", "sc-placeholder", "$.SkillGroups[1].Skills[0].Settings.Extra.Rows[0]") in check(
        document
    )


def test_input_names_skip_what_is_not_an_input():
    assert security_copilot.input_names({"Inputs": "x"}) == []
    assert security_copilot.input_names({"Inputs": [{"Name": "A"}, "B", {"Name": 1}]}) == ["A"]


@pytest.mark.parametrize(
    ("settings", "found"),
    [
        (
            {"Endpoint": "https://x", "UseStreamableHttp": True, "UsePluginAuth": True},
            ["sc-settings"],
        ),
        (
            {
                "Endpoint": "https://x",
                "UseStreamableHttp": True,
                "UsePluginAuth": False,
                "AllowedTools": [],
            },
            ["sc-settings"],
        ),
        (
            {
                "Endpoint": "https://x",
                "UseStreamableHttp": True,
                "UsePluginAuth": False,
                "AllowedTools": [],
                "TokenScope": "api://x/.default",
            },
            [],
        ),
    ],
)
def test_an_mcp_group_s_settings(check, settings, found):
    document = _manifest()
    document["SkillGroups"].append({"Format": "MCP", "Settings": settings})
    assert [rule for _level, rule, _path in check(document)] == found


def test_a_plugin_with_no_settings_or_skill_groups(check):
    document = {"Descriptor": {"Name": "LDO.Lookup", "Description": "Looks things up."}}
    assert check(document) == [
        ("WARN", "sc-recommended", "$.Descriptor.DisplayName"),
        ("INFO", "sc-shape", ""),
    ]
