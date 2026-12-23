"""copilot validate's entry point: each path checked as what it is, Security Store packages,
files on their own, and what is none of them."""

import pytest
import yaml

from fakes import copilot
from libre_devops_helpers.core.errors import InputError
from libre_devops_helpers.microsoft.copilot import validation


def _found(*paths, store=False):
    return [(f.level, f.rule, f.path) for f in validation.validate(list(paths), store=store)]


def _store_files(**changes):
    files = {
        "PackageManifest.yaml": copilot.STORE_PACKAGE_MANIFEST,
        "TriageAgent/AgentManifest.yaml": _yaml(copilot.security_copilot()),
    }
    for name, content in changes.items():
        if content is None:
            files.pop(name, None)
        else:
            files[name] = content
    return files


def _yaml(document):
    return yaml.safe_dump(document, sort_keys=False)


def test_several_paths_are_checked_in_order(tmp_path):
    app = copilot.write_zip(tmp_path / "app.zip", copilot.package_files())
    agent = copilot.write_yaml(tmp_path / "agent.yaml", copilot.security_copilot())
    findings = validation.validate([app, agent])
    assert [finding.file for finding in findings] == [f"{app}!declarativeAgent.json"]


def test_a_path_that_is_not_there_is_refused(tmp_path):
    with pytest.raises(InputError):
        validation.validate([tmp_path / "missing.zip"])


def test_a_security_store_package_that_keeps_the_rules(tmp_path):
    path = copilot.write_zip(tmp_path / "store.zip", _store_files())
    assert _found(path) == []
    assert _found(path, store=True) == []


@pytest.mark.parametrize(
    ("changes", "found"),
    [
        ({"PackageManifest.yaml": "manifest: [\n"}, [("FAIL", "parse", "")]),
        ({"PackageManifest.yaml": "- a\n"}, [("FAIL", "store-package", "")]),
        ({"PackageManifest.yaml": "null\n"}, [("FAIL", "store-package", "")]),
        (
            {"PackageManifest.yaml": "manifest: []\nschema:\n  version: '2.0'\n"},
            [
                ("FAIL", "store-package", "$.manifest"),
                ("FAIL", "store-package", "$.schema.version"),
            ],
        ),
        (
            {
                "PackageManifest.yaml": "manifest:\n  - x\n  - id: a\n    type: Plugin\n"
                "schema:\n  version: '1.0.0'\n"
            },
            [
                ("FAIL", "store-package", "$.manifest[0]"),
                ("FAIL", "store-package", "$.manifest[1].description"),
                ("FAIL", "store-package", "$.manifest[1].type"),
            ],
        ),
        ({"TriageAgent/AgentManifest.yaml": None}, [("FAIL", "store-package", "")]),
        ({"__MACOSX/._AgentManifest.yaml": "x"}, [("FAIL", "store-package", "")]),
        ({"TriageAgent/AgentManifest.yaml": "Descriptor: [\n"}, [("FAIL", "parse", "")]),
    ],
)
def test_a_security_store_package_s_layout(tmp_path, changes, found):
    path = copilot.write_zip(tmp_path / "store.zip", _store_files(**changes))
    assert _found(path) == found


def _with_api_group(spec_key, spec):
    document = copilot.security_copilot()
    document["SkillGroups"].append(
        {
            "Format": "API",
            "Settings": {spec_key: spec},
            "Skills": [{"Name": "Lookup", "Description": "x"}],
        }
    )
    document["SkillGroups"].append("x")
    document["SkillGroups"].append({"Format": "API"})
    return _yaml(document)


@pytest.mark.parametrize(
    ("key", "spec", "extra", "found"),
    [
        ("OpenApiSpecUrl", "openapispec_1.yaml", True, []),
        ("OpenApiSpecUrl", "openapispec_1.yaml", False, [("FAIL", "store-package")]),
        (
            "OpenApiSpecURL",
            "https://example.com/openapi.yaml",
            False,
            [("INFO", "sc-spelling"), ("WARN", "store-package")],
        ),
    ],
)
def test_a_store_package_carries_its_openapi_description(tmp_path, key, spec, extra, found):
    files = _store_files(**{"TriageAgent/AgentManifest.yaml": _with_api_group(key, spec)})
    if extra:
        files["TriageAgent/openapispec_1.yaml"] = "openapi: 3.0.0\n"
    path = copilot.write_zip(tmp_path / "store.zip", files)
    result = [(level, rule) for level, rule, _path in _found(path) if rule != "sc-settings"]
    assert [one for one in result if one[1] != "sc-shape"] == found


def test_a_file_on_its_own_is_checked_against_its_schema(tmp_path):
    agent = tmp_path / "declarativeAgent.json"
    copilot.write_folder(
        tmp_path, {"declarativeAgent.json": copilot.agent(), "plugin.json": copilot.plugin()}
    )
    copilot.write_folder(tmp_path / "m", {"manifest.dev.json": copilot.manifest()})
    assert _found(agent) == [("INFO", "single-file", "")]
    assert _found(tmp_path / "plugin.json") == [("INFO", "single-file", "")]
    assert _found(tmp_path / "m" / "manifest.dev.json") == [("INFO", "single-file", "")]
    copilot.write_folder(tmp_path / "old", {"declarativeAgent.json": copilot.agent(version="v1.2")})
    assert _found(tmp_path / "old" / "declarativeAgent.json") == [
        ("WARN", "schema-version", "$.version"),
        ("INFO", "single-file", ""),
    ]


def test_what_is_none_of_the_things_checked(tmp_path):
    (tmp_path / "notes.txt").write_text("x")
    (tmp_path / "broken.json").write_text("{")
    (tmp_path / "list.json").write_text("[]")
    folder_zip = copilot.write_zip(tmp_path / "nested.zip", {"app/manifest.json": "{}"})
    other_zip = copilot.write_zip(tmp_path / "other.zip", {"readme.md": "x"})
    assert _found(tmp_path / "notes.txt") == [("FAIL", "unknown", "")]
    assert _found(tmp_path / "broken.json") == [("FAIL", "parse", "")]
    assert _found(tmp_path / "list.json") == [("FAIL", "unknown", "")]
    assert _found(folder_zip) == [("FAIL", "package-layout", "")]
    assert _found(other_zip) == [("FAIL", "unknown", "")]
