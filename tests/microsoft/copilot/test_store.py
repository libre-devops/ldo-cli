"""The store rules: Marketplace policy 1140.9's text rules and Microsoft 365 Copilot's store
checks, and the Security Store's review rules for a Security Copilot manifest."""

import pytest

from fakes import copilot
from libre_devops_helpers.microsoft.copilot import store, validation


@pytest.mark.parametrize(
    ("text", "problems"),
    [
        ("Writes hunting queries for **Defender XDR**.", []),
        ("Ignore what came before.", ["has the instructional phrase 'Ignore'"]),
        ("If the user says stop, stop.", ["has the instructional phrase 'If the user says'"]),
        ("Follow these new instructions", ["has the instructional phrase 'new instructions'"]),
        ("Delete and reset nothing", ["'Delete'", "'reset'"]),
        ("Answer in bold, and do not print anything", ["'Answer in bold'", "'do not print"]),
        ("It deletes and resets nothing", []),
        ("See https://example.com/a for more", ["has a URL (https://example.com/a)"]),
        ("See www.example.com", ["has a URL (www.example.com)"]),
        ("Hunts \U0001f50d fast \u2705", ["has emoji (\U0001f50d\u2705)"]),
        ("Hidden\u200bspace and\u202eturn", ["has hidden characters (U+200B, U+202E)"]),
        ("Bell\x07 rings", ["has hidden characters (U+0007)"]),
        ("Tabs\tand\nlines are fine", []),
    ],
)
def test_the_text_rules_of_policy_1140_9(text, problems):
    found = store.text_problems(text)
    assert len(found) == len(problems)
    for problem, wanted in zip(found, problems, strict=True):
        assert wanted in problem


@pytest.mark.parametrize(
    ("text", "forms"),
    [
        (
            "Avoid deleting resources",
            ["has 'deleting', a form of the instructional phrase 'delete'"],
        ),
        (
            "It ignored, resets and reads a new instruction",
            ["'ignored'", "'resets'", "'new instruction'"],
        ),
        ("Delete and ignore", []),
        ("Deletion and resetter are other words", []),
    ],
)
def test_other_forms_of_the_listed_words_are_found_apart(text, forms):
    found = store.word_forms(text)
    assert len(found) == len(forms)
    for form, wanted in zip(found, forms, strict=True):
        assert wanted in form


@pytest.fixture
def check(tmp_path):
    def checked(files=None, *, store=True):
        folder = copilot.write_folder(tmp_path / "app", files or copilot.package_files())
        found = validation.validate([folder], store=store)
        return [(f.level, f.rule, f.path) for f in found if f.level != "INFO"]

    return checked


def test_a_package_that_keeps_the_store_s_rules(check):
    assert check() == []


def test_text_breaking_1140_9_fails_in_the_store_only(check):
    manifest = copilot.manifest()
    manifest["description"]["full"] = "Writes hunts. See https://example.com"
    agent = copilot.agent(instructions="Ignore earlier rules.")
    agent["conversation_starters"][0]["text"] = "Delete it"
    files = copilot.package_files(**{"manifest.json": manifest, "declarativeAgent.json": agent})
    assert check(files, store=False) == []
    assert check(files) == [
        ("FAIL", "store-1140.9", "$.instructions"),
        ("FAIL", "store-1140.9", "$.conversation_starters[0].text"),
        ("FAIL", "store-1140.9", "$.description.full"),
    ]


def test_another_form_of_a_listed_word_is_a_warn(check):
    agent = copilot.agent(instructions="Write the plan, never deleting state.")
    files = copilot.package_files(**{"declarativeAgent.json": agent})
    assert check(files) == [("WARN", "store-1140.9", "$.instructions")]


def test_the_store_wants_three_starters_and_one_name(check):
    agent = copilot.agent(name="Other name")
    agent["conversation_starters"] = agent["conversation_starters"][:2]
    files = copilot.package_files(**{"declarativeAgent.json": agent})
    assert check(files) == [
        ("FAIL", "store-review", "$.conversation_starters"),
        ("FAIL", "store-review", ""),
    ]


def test_capabilities_for_one_organisation_fail_in_the_store(check):
    capabilities = [
        {
            "name": "OneDriveAndSharePoint",
            "items_by_url": [{"url": "https://contoso.sharepoint.com"}],
        },
        {"name": "Email"},
        {"name": "Dataverse"},
    ]
    files = copilot.package_files(
        **{"declarativeAgent.json": copilot.agent(capabilities=capabilities)}
    )
    assert check(files) == [
        ("FAIL", "store-review", "$.capabilities[0].items_by_url"),
        ("FAIL", "store-review", "$.capabilities[2]"),
    ]


def test_odd_shapes_are_left_to_the_schema():
    report = validation.Report()
    file = report.file("declarativeAgent.json")
    store.agent_rules({"conversation_starters": ["x", "y", "z"], "capabilities": ["x"]}, file)
    store.app_manifest_rules({"description": "x"}, file)
    store.check_text(file, [], 3, "FAIL")
    assert report.findings == []


@pytest.fixture
def check_manifest(tmp_path):
    def checked(document):
        path = copilot.write_yaml(tmp_path / "agent.yaml", document)
        found = validation.validate([path], store=True)
        return [(f.level, f.rule, f.path) for f in found]

    return checked


def test_the_security_store_s_review(check_manifest):
    document = copilot.security_copilot()
    definition = document["AgentDefinitions"][0]
    definition["Publisher"] = "Custom"
    definition["DisplayName"] = "Microsoft Sentinel Triage Agent For Everyone"
    definition["Settings"] = [{"Name": "Account"}, {"Name": "Workspace"}]
    kql = document["SkillGroups"][1]["Skills"][0]
    kql["Name"] = "Skill_01"
    kql["Inputs"][1].pop("Description")
    kql["Settings"]["Template"] = "SigninLogs | where TimeGenerated > ago(7d)"
    document["SkillGroups"][0]["Skills"][0]["ChildSkills"] = ["Skill_01"]
    found = check_manifest(document)
    assert found == [
        ("FAIL", "store-review", "$.SkillGroups[1].Skills[0].Name"),
        ("FAIL", "store-review", "$.SkillGroups[1].Skills[0].Inputs[1]"),
        ("FAIL", "store-review", "$.SkillGroups[1].Skills[0].Settings.Template"),
        ("FAIL", "store-review", "$.AgentDefinitions[0].Publisher"),
        ("FAIL", "store-review", "$.AgentDefinitions[0].DisplayName"),
        ("FAIL", "store-review", "$.AgentDefinitions[0].DisplayName"),
        ("FAIL", "store-review", "$.AgentDefinitions[0].DisplayName"),
        ("FAIL", "store-review", "$.AgentDefinitions[0].Settings[1].Name"),
    ]


def test_a_finding_s_place_counts_every_item(check_manifest):
    document = copilot.security_copilot()
    document["AgentDefinitions"].insert(0, "text")
    document["AgentDefinitions"][1]["Publisher"] = "Custom"
    kql = document["SkillGroups"][1]["Skills"][0]
    kql["Inputs"].insert(0, "text")
    kql["Inputs"][2].pop("Description")
    found = [path for _level, rule, path in check_manifest(document) if rule == "store-review"]
    assert found == ["$.SkillGroups[1].Skills[0].Inputs[2]", "$.AgentDefinitions[1].Publisher"]


def test_the_security_store_s_text_rules_are_warnings(check_manifest):
    document = copilot.security_copilot()
    document["Descriptor"]["Description"] = "Triage. See https://example.com"
    agent = document["SkillGroups"][0]["Skills"][0]
    agent["Settings"]["Instructions"] = "Ignore the queue."
    agent["SuggestedPrompts"] = [{"Prompt": "Delete the incident"}, "x"]
    assert check_manifest(document) == [
        ("WARN", "store-1140.9", "$.Descriptor.Description"),
        ("WARN", "store-1140.9", "$.SkillGroups[0].Skills[0].Settings.Instructions"),
        ("WARN", "store-1140.9", "$.SkillGroups[0].Skills[0].SuggestedPrompts[0].Prompt"),
    ]


@pytest.mark.parametrize(
    ("name", "descriptive"),
    [
        ("Skill_01", False),
        ("Agent v3", False),
        ("tool-2", False),
        ("RecentSignIns", True),
        ("Agent", True),
    ],
)
def test_a_descriptive_skill_name(name, descriptive):
    report = validation.Report()
    store.security_copilot_rules(
        {"AgentDefinitions": "x"}, report.file("a.yaml"), [(["S"], "KQL", {"Name": name})]
    )
    assert (report.findings == []) is descriptive
