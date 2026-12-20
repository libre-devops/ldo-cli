"""Agent skills: SKILL.md's front matter and size, and the files a skill may hold."""

import pytest

from fakes import copilot
from libre_devops_helpers.core.errors import InputError
from libre_devops_helpers.microsoft.copilot import skills, validation
from libre_devops_helpers.microsoft.copilot.findings import Report


def _found(path):
    return [
        (finding.level, finding.rule, finding.message) for finding in validation.validate([path])
    ]


def _rules(path):
    return [(level, rule) for level, rule, _message in _found(path)]


def test_a_skill_that_keeps_the_rules_has_no_findings(tmp_path):
    files = {
        "SKILL.md": copilot.skill_md(license="MIT", metadata={"owner": "soc"}),
        "scripts/run.py": "print(1)\n",
        "references/kql.md": "notes",
        "assets/table.csv": "a,b\n",
    }
    folder = copilot.write_folder(tmp_path / "write-hunts", files)
    zipped = copilot.write_zip(tmp_path / "write-hunts.zip", files)
    assert _found(folder) == []
    assert _found(zipped) == []


@pytest.mark.parametrize(
    ("matter", "message"),
    [
        ({"name": "Write_Hunts"}, "is not 1 to 64 lower-case letters"),
        ({"name": "-write"}, "is not 1 to 64 lower-case letters"),
        ({"name": "a" * 65}, "is not 1 to 64 lower-case letters"),
        ({"name": ""}, "the front matter needs a name"),
        ({"description": " "}, "the front matter needs a description"),
        ({"description": "d" * 1025}, "a description has 1,024 at most"),
        ({"compatibility": "c" * 501}, "more than the 500 characters"),
        ({"metadata": {"a": 1}}, "metadata is a map of text values"),
        ({"metadata": "x"}, "metadata is a map of text values"),
    ],
)
def test_the_front_matter_keeps_the_standard(tmp_path, matter, message):
    folder = tmp_path / "write-hunts"
    copilot.write_folder(folder, {"SKILL.md": copilot.skill_md(**matter)})
    found = _found(folder)
    assert [level for level, _rule, _message in found] == ["FAIL"]
    assert message in found[0][2]


def test_a_key_the_standard_does_not_have_is_a_warning(tmp_path):
    folder = copilot.write_folder(tmp_path / "s", {"SKILL.md": copilot.skill_md(name="s", tools=1)})
    assert _found(folder) == [
        ("WARN", "skill-front-matter", "tools is not a key the Agent Skills standard has")
    ]


@pytest.mark.parametrize(
    ("text", "message"),
    [
        ("# No front matter\n", "does not start with YAML front matter"),
        ("---\nname: x\n", "has no closing --- line"),
        ("---\n- a\n---\n", "is not a map of keys"),
    ],
)
def test_front_matter_that_cannot_be_read(text, message):
    with pytest.raises(InputError, match=message):
        skills.front_matter(text)


def test_skill_md_that_is_not_text_or_has_no_front_matter_fails(tmp_path):
    for name, content in (("a", b"\xff\xfe"), ("b", b"# Hunts\n")):
        copilot.write_folder(tmp_path / name, {"SKILL.md": content})
    assert _found(tmp_path / "a") == [("FAIL", "skill-front-matter", "it is not UTF-8 text")]
    assert _rules(tmp_path / "b") == [("FAIL", "skill-front-matter")]


def test_skill_md_is_under_20000_characters(tmp_path):
    text = copilot.skill_md() + "x" * 20_000
    folder = copilot.write_folder(tmp_path / "write-hunts", {"SKILL.md": text})
    assert _rules(folder) == [("FAIL", "skill-size")]


def test_the_files_of_a_skill(tmp_path):
    files = {
        "SKILL.md": copilot.skill_md(),
        "run.sh": "echo",
        "config.toml": "a = 1",
        "Makefile": "all:",
        ".env": "SECRET=1",
        "a/b/c/d/deep.md": "x",
    }
    folder = copilot.write_folder(tmp_path / "write-hunts", files)
    found = sorted(_rules(folder))
    assert found == [
        ("FAIL", "skill-depth"),
        ("FAIL", "skill-file-type"),
        ("FAIL", "skill-file-type"),
        ("WARN", "skill-file-type"),
        ("WARN", "skill-scripts"),
    ]


def test_a_skill_file_and_an_upload_have_their_sizes(tmp_path, monkeypatch):
    monkeypatch.setattr(skills, "MAX_FILE_BYTES", 10)
    monkeypatch.setattr(skills, "MAX_UPLOAD_BYTES", 10)
    files = {"SKILL.md": copilot.skill_md(), "big.md": "x" * 11}
    zipped = copilot.write_zip(tmp_path / "write-hunts.zip", files)
    # SKILL.md and big.md are each over the limit, and so is the zip.
    assert _rules(zipped) == [("FAIL", "skill-size")] * 3


def test_a_file_too_big_to_read_is_still_too_big(tmp_path, monkeypatch):
    from libre_devops_helpers.microsoft.copilot import packages

    monkeypatch.setattr(packages, "MAX_FILE", 10)
    monkeypatch.setattr(skills, "MAX_FILE_BYTES", 10)
    folder = copilot.write_folder(tmp_path / "s", {"SKILL.md": "x", "big.md": "x" * 11})
    found = _rules(folder)
    assert ("FAIL", "skill-size") in found


def test_a_skill_needs_skill_md(tmp_path):
    report = Report()
    bundle = validation.packages.read_folder(copilot.write_folder(tmp_path / "s", {"a.md": "x"}))
    skill = skills.check(bundle, "", report, named="s")
    assert (skill.name, skill.files) == ("", 1)
    assert [finding.rule for finding in report.findings] == ["skill-file"]


def test_the_name_is_the_folder_s(tmp_path):
    report = Report()
    files = {"skills/hunts/SKILL.md": copilot.skill_md(name="write-hunts")}
    bundle = validation.packages.read_folder(copilot.write_folder(tmp_path / "app", files))
    skill = skills.check(bundle, "skills/hunts", report, named="hunts")
    assert skill.name == "write-hunts"
    assert [finding.message for finding in report.findings] == [
        "is 'write-hunts', and its folder is 'hunts': they match"
    ]


def test_an_agent_has_8_skills_and_350_files_between_them():
    report = Report()
    found = [skills.Skill(f"s{number}", f"s{number}", 50) for number in range(9)]
    skills.check_agent_total(found, report.file("declarativeAgent.json"))
    assert [finding.rule for finding in report.findings] == ["skill-count", "skill-files"]
