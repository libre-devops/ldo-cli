"""Microsoft 365 Copilot app packages: the manifest against its schema and the rules the
schemas leave out, the agents, plugins and skills it names, and the package's files."""

import pytest

from fakes import copilot
from libre_devops_helpers.microsoft.copilot import m365, validation


@pytest.fixture
def check(tmp_path):
    def checked(files=None, *, zipped=False, levels=("FAIL", "WARN")):
        files = files if files is not None else copilot.package_files()
        if zipped:
            path = copilot.write_zip(tmp_path / "app.zip", files)
        else:
            path = copilot.write_folder(tmp_path / "app", files)
        found = validation.validate([path])
        return [(f.level, f.rule, f.path) for f in found if f.level in levels]

    return checked


def _with(**files):
    return copilot.package_files(**files)


def _manifest(**extra):
    return _with(**{"manifest.json": copilot.manifest(**extra)})


def _agent(**extra):
    return _with(**{"declarativeAgent.json": copilot.agent(**extra)})


def test_a_package_that_keeps_the_rules(check):
    assert check() == []
    assert check(zipped=True) == []
    assert check(levels=("INFO",)) == [("INFO", "agent-licence", "$.capabilities")]


@pytest.mark.parametrize(
    ("version", "copilot_agents", "found"),
    [
        ("1.18", True, [("FAIL", "manifest-version", "$.manifestVersion")]),
        ("1.17", False, [("WARN", "manifest-version", "$.manifestVersion")]),
        ("1.40", True, [("WARN", "manifest-version", "$.manifestVersion")]),
        ("devPreview", True, [("WARN", "manifest-version", "$.manifestVersion")]),
    ],
)
def test_the_manifest_s_version(check, version, copilot_agents, found):
    manifest = copilot.manifest(manifestVersion=version)
    if not copilot_agents:
        del manifest["copilotAgents"]
    assert check(_with(**{"manifest.json": manifest})) == found


def test_a_manifest_with_no_version_or_another_schema_url(check):
    manifest = copilot.manifest()
    del manifest["manifestVersion"]
    assert check(_with(**{"manifest.json": manifest})) == [
        ("FAIL", "manifest-version", "$.manifestVersion")
    ]
    assert check(_manifest(**{"$schema": "https://example.com/v1.19/schema.json"})) == [
        ("WARN", "manifest-version", "$['$schema']")
    ]


def test_what_the_schema_refuses_fails_where_it_is(check):
    assert ("FAIL", "schema", "$.accentColor") in check(_manifest(accentColor="white"))


def test_the_1_18_package_copilot_agents_renders_fails(check):
    manifest = copilot.manifest(manifestVersion="1.18")
    manifest["$schema"] = manifest["$schema"].replace("1.25", "1.18")
    assert check(_with(**{"manifest.json": manifest})) == [
        ("FAIL", "manifest-version", "$.manifestVersion")
    ]


@pytest.mark.parametrize(
    ("version", "rule"),
    [("0.1.0", "app-version"), ("1.0", "app-version"), ("1.0.0-beta.1", None)],
)
def test_the_app_s_version(check, version, rule):
    found = [one for one in check(_manifest(version=version)) if one[1] == "app-version"]
    assert found == ([("FAIL", rule, "$.version")] if rule else [])


def test_developer_pages_are_https_and_descriptions_differ(check):
    manifest = copilot.manifest()
    manifest["developer"]["privacyUrl"] = "http://example.com/privacy"
    manifest["description"]["full"] = manifest["description"]["short"]
    found = check(_with(**{"manifest.json": manifest}))
    assert ("FAIL", "app-https", "$.developer.privacyUrl") in found
    assert ("WARN", "app-description", "$.description") in found


@pytest.mark.parametrize(
    ("files", "found"),
    [
        ({"color.png": None}, [("FAIL", "missing-file", "$.icons.color")]),
        ({"color.png": b"GIF89a"}, [("FAIL", "icon", "$.icons.color")]),
        ({"color.png": copilot.png(96, 96)}, [("FAIL", "icon", "$.icons.color")]),
        ({"outline.png": copilot.png(32, 32, alpha=False)}, [("WARN", "icon", "$.icons.outline")]),
    ],
)
def test_the_icons(check, files, found):
    assert check(_with(**files)) == found


def test_an_icon_outside_the_package_is_missing(check):
    manifest = copilot.manifest()
    manifest["icons"]["color"] = "../color.png"
    assert ("FAIL", "missing-file", "$.icons.color") in check(_with(**{"manifest.json": manifest}))


def test_a_png_s_header():
    assert m365.png_header(copilot.png(192, 192)) == (192, 192, True)
    assert m365.png_header(copilot.png(32, 32, alpha=False)) == (32, 32, False)
    assert m365.png_header(b"\x89PNG\r\n\x1a\n") is None
    rgb = copilot.png(32, 32, alpha=False)
    at = rgb.find(b"IDAT") - 4
    with_trns = (
        rgb[:at] + b"\x00\x00\x00\x06tRNS\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00" + rgb[at:]
    )
    assert m365.png_header(with_trns) == (32, 32, True)


@pytest.mark.parametrize(
    ("base", "reference", "found"),
    [
        ("manifest.json", "color.png", "color.png"),
        ("agents/da.json", "plugin.json", "agents/plugin.json"),
        ("agents/da.json", "../color.png", "color.png"),
        ("manifest.json", "../x", None),
        ("manifest.json", "/etc/x", None),
        ("manifest.json", "https://example.com/x", None),
        ("manifest.json", "a\\b", None),
    ],
)
def test_a_file_named_is_found_from_the_file_naming_it(base, reference, found):
    assert m365.resolve(base, reference) == found


def test_the_declarative_agent_must_be_there_and_readable(check):
    assert check(_with(**{"declarativeAgent.json": None})) == [
        ("FAIL", "missing-file", "$.copilotAgents.declarativeAgents[0].file")
    ]
    assert check(_with(**{"declarativeAgent.json": "{"})) == [("FAIL", "parse", "")]


@pytest.mark.parametrize(
    ("version", "found"),
    [
        ("v1.5", [("WARN", "schema-version", "$.version")]),
        ("1.9", []),
        ("latest", [("FAIL", "schema-version", "$.version")]),
    ],
)
def test_the_agent_is_checked_against_the_schema_of_its_version(check, version, found):
    agent = copilot.agent()
    agent["version"] = version
    result = [
        one
        for one in check(_with(**{"declarativeAgent.json": agent}))
        if one[0] != "FAIL" or one[1] != "schema"
    ]
    assert result == found


def test_an_agent_with_no_instructions_or_starters(check):
    agent = copilot.agent()
    del agent["instructions"], agent["conversation_starters"]
    assert check(_with(**{"declarativeAgent.json": agent})) == [
        ("WARN", "agent-instructions", "$.instructions"),
        ("WARN", "agent-starters", "$.conversation_starters"),
    ]


def test_capabilities_what_a_user_needs_and_what_is_not_usable(check):
    capabilities = [
        {
            "name": "WebSearch",
            "sites": [
                {"url": "https://learn.microsoft.com/a/b/c"},
                {"url": "https://x.com/?q=1"},
                "x",
            ],
        },
        {"name": "EmbeddedKnowledge", "files": [{"file": "k.txt"}]},
        {"name": "Email"},
        "x",
    ]
    found = check(_agent(capabilities=capabilities), levels=("FAIL", "WARN", "INFO"))
    rules = [(level, rule, path) for level, rule, path in found if rule != "schema"]
    assert rules == [
        ("WARN", "agent-capability", "$.capabilities[1]"),
        ("FAIL", "agent-web-search", "$.capabilities[0].sites[0].url"),
        ("FAIL", "agent-web-search", "$.capabilities[0].sites[1].url"),
        ("INFO", "agent-licence", "$.capabilities"),
    ]


def test_the_licence_a_user_needs_is_said(tmp_path):
    agent = copilot.agent(capabilities=[{"name": "OneDriveAndSharePoint"}, {"name": "People"}])
    folder = copilot.write_folder(tmp_path / "app", _with(**{"declarativeAgent.json": agent}))
    found = [f.message for f in validation.validate([folder]) if f.rule == "agent-licence"]
    assert found == ["a user needs: licence, because of People"]


def test_a_plugin_and_the_files_it_names(check):
    plugin = copilot.plugin()
    plugin["runtimes"].append(
        {
            "type": "RemoteMCPServer",
            "spec": {"url": "https://x", "mcp_tool_description": {"file": "tools.json"}},
        }
    )
    plugin["runtimes"].append("x")
    plugin["functions"][0]["capabilities"] = {
        "response_semantics": {"static_template": {"file": "card.json"}}
    }
    files = _agent(
        actions=[{"id": "hunts", "file": "plugin.json"}, {"id": "gone", "file": "gone.json"}, "x"]
    )
    files.update({"plugin.json": plugin, "openapi.yaml": "openapi: 3.0.0\n", "tools.json": "{}"})
    found = [one for one in check(files) if one[1] != "schema"]
    template = "$.functions[0].capabilities.response_semantics.static_template.file"
    assert found == [
        ("FAIL", "missing-file", template),
        ("FAIL", "missing-file", "$.actions[1].file"),
    ]


def test_a_plugin_that_cannot_be_read(check):
    files = _agent(actions=[{"id": "hunts", "file": "plugin.json"}])
    files["plugin.json"] = "["
    assert check(files) == [("FAIL", "parse", "")]


def test_an_agent_s_skills(check):
    files = _agent(
        agent_skills=[
            {"folder": "skills/write-hunts"},
            {"folder": "skills\\other"},
            {"folder": "../outside"},
            {"folder": "skills/missing"},
            "x",
        ]
    )
    files["skills/write-hunts/SKILL.md"] = copilot.skill_md()
    files["skills/write-hunts/references/kql.md"] = "notes"
    found = [one for one in check(files) if one[1] != "schema"]
    assert found == [
        ("FAIL", "skill-folder", "$.agent_skills[1].folder"),
        ("FAIL", "skill-folder", "$.agent_skills[2].folder"),
        ("FAIL", "skill-folder", "$.agent_skills[3].folder"),
    ]


def test_skills_a_manifest_carries_and_other_files_it_names(check):
    manifest = copilot.manifest(
        agentSkills=[{"folder": "skills/write-hunts"}, "x"],
        agentConnectors=[
            {"toolSource": {"remoteMcpServer": {"mcpToolDescription": {"file": "tools.json"}}}},
            "x",
        ],
        localizationInfo={
            "defaultLanguageTag": "en-gb",
            "defaultLanguageFile": "en-gb.json",
            "additionalLanguages": [{"languageTag": "fr", "file": "fr.json"}, "x"],
        },
    )
    files = _with(**{"manifest.json": manifest})
    files.update(
        {"skills/write-hunts/SKILL.md": copilot.skill_md(), "tools.json": "{}", "en-gb.json": "{}"}
    )
    found = [one for one in check(files, zipped=True) if one[1] != "schema"]
    assert found == [("FAIL", "missing-file", "")]


def test_a_zip_holds_what_its_manifests_name_and_no_hidden_files(check, tmp_path, monkeypatch):
    files = _with(**{".DS_Store": b"x", "notes.md": "x"})
    assert check(files, zipped=True) == [
        ("FAIL", "package-layout", ""),
        ("WARN", "package-layout", ""),
    ]
    assert check(files, levels=("INFO",))[-1] == ("INFO", "package-layout", "")
    monkeypatch.setattr(m365, "MAX_PACKAGE", 10)
    assert ("WARN", "package-size", "") in check(zipped=True)


def test_a_manifest_that_cannot_be_read(check):
    assert check(_with(**{"manifest.json": "{"})) == [("FAIL", "parse", "")]


@pytest.mark.parametrize("text", ["[]", "null", '"text"'])
def test_json_that_is_not_an_object_fails(check, text):
    assert check(_with(**{"manifest.json": text})) == [("FAIL", "parse", "")]
    assert ("FAIL", "parse", "") in check(_with(**{"declarativeAgent.json": text}))
    files = _agent(actions=[{"id": "hunts", "file": "plugin.json"}])
    assert ("FAIL", "parse", "") in check({**files, "plugin.json": text})


def test_an_address_that_cannot_be_read_is_a_finding(check):
    sites = [{"url": "https://example.com"}, {"url": "https://[example"}]
    files = _agent(capabilities=[{"name": "WebSearch", "sites": sites}])
    assert ("FAIL", "agent-web-search", "$.capabilities[0].sites[1].url") in check(files)
    files = _agent(actions=[{"id": "hunts", "file": "https://[example"}])
    assert ("FAIL", "missing-file", "$.actions[0].file") in check(files)


def test_an_address_that_cannot_be_read_is_a_missing_file_wherever_it_is(check):
    odd = "https://[example"
    files = _agent(actions=[{"id": "hunts", "file": "plugin.json"}])
    plugin = copilot.plugin()
    plugin["runtimes"][0]["spec"] = {"url": odd}
    found = check({**files, "plugin.json": plugin})
    assert ("FAIL", "missing-file", "$.runtimes[0].spec.url") in found
    language = {"defaultLanguageTag": "en", "defaultLanguageFile": odd}
    assert ("FAIL", "missing-file", "") in check(_manifest(localizationInfo=language))


def test_a_finding_s_place_counts_every_item(check):
    files = _agent(capabilities=["text", None, {"name": "EmbeddedKnowledge"}])
    assert ("WARN", "agent-capability", "$.capabilities[2]") in check(files)


def test_the_store_wants_the_agent_s_names_to_match(tmp_path):
    files = _agent(actions=[{"id": "hunts", "file": "plugin.json"}])
    files.update(
        {"plugin.json": copilot.plugin(name_for_human="Hunts"), "openapi.yaml": "openapi: 3.0.0\n"}
    )
    folder = copilot.write_folder(tmp_path / "app", files)
    found = [
        f.message for f in validation.validate([folder], store=True) if f.rule == "store-review"
    ]
    assert found == [
        "the agent's names differ, and the store wants them identical (manifest.json name.short: "
        "'Hunt Author'; declarativeAgent.json name: 'Hunt Author'; plugin.json "
        "name_for_human: 'Hunts')"
    ]
