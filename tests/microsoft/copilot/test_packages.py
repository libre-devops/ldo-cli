"""Reading what copilot validate is given: folders, zips and files, each found to be what it
is, and a folder of them searched."""

import pytest

from fakes import copilot
from libre_devops_helpers.core.errors import InputError
from libre_devops_helpers.microsoft.copilot import packages
from libre_devops_helpers.microsoft.copilot.packages import Bundle


def _kinds(targets):
    return [(target.kind, target.bundle.shown, target.member) for target in targets]


def test_a_path_that_is_not_there_is_refused(tmp_path):
    with pytest.raises(InputError, match="does not exist"):
        packages.find(tmp_path / "missing")


def test_a_folder_with_nothing_to_check_is_refused(tmp_path):
    (tmp_path / "notes.yaml").write_text("just: notes\n")
    with pytest.raises(InputError, match="holds nothing this checks"):
        packages.find(tmp_path)


def test_a_folder_is_what_the_file_at_its_root_says(tmp_path):
    app = copilot.write_folder(tmp_path / "app", copilot.package_files())
    store = copilot.write_folder(tmp_path / "store", {"PackageManifest.yaml": "a: 1\n"})
    skill = copilot.write_folder(tmp_path / "write-hunts", {"SKILL.md": copilot.skill_md()})
    assert _kinds(packages.find(app)) == [(packages.APP_PACKAGE, str(app), "")]
    assert _kinds(packages.find(store)) == [(packages.STORE_PACKAGE, str(store), "")]
    assert _kinds(packages.find(skill)) == [(packages.SKILL, str(skill), "")]


def test_a_folder_of_agents_is_searched_but_not_its_hidden_folders(tmp_path):
    copilot.write_folder(tmp_path / "a" / "app", copilot.package_files())
    copilot.write_folder(tmp_path / ".git" / "app", copilot.package_files())
    copilot.write_zip(tmp_path / "b.zip", copilot.package_files())
    copilot.write_yaml(tmp_path / "agent.yaml", copilot.security_copilot())
    (tmp_path / "inventory.json").write_text('{"agents": []}')
    (tmp_path / "broken.yaml").write_text("a: [\n")
    (tmp_path / ".hidden.yaml").write_text("Descriptor: {}\n")
    found = _kinds(packages.find(tmp_path))
    assert found == [
        (packages.APP_PACKAGE, str(tmp_path / "a" / "app"), ""),
        (packages.SECURITY_COPILOT, str(tmp_path), "agent.yaml"),
        (packages.APP_PACKAGE, str(tmp_path / "b.zip"), ""),
    ]


def test_a_folder_is_searched_only_so_deep(tmp_path, monkeypatch):
    copilot.write_folder(tmp_path / "a" / "b" / "app", copilot.package_files())
    monkeypatch.setattr(packages, "MAX_DEPTH", 1)
    with pytest.raises(InputError):
        packages.find(tmp_path)


def test_a_zip_is_what_the_file_at_its_root_says(tmp_path):
    app = copilot.write_zip(tmp_path / "app.zip", copilot.package_files())
    store = copilot.write_zip(tmp_path / "store.zip", {"PackageManifest.yaml": "a: 1\n"})
    skill = copilot.write_zip(tmp_path / "skill.zip", {"SKILL.md": copilot.skill_md()})
    other = copilot.write_zip(tmp_path / "other.zip", {"folder/manifest.json": "{}"})
    assert [packages.find(path)[0].kind for path in (app, store, skill, other)] == [
        packages.APP_PACKAGE,
        packages.STORE_PACKAGE,
        packages.SKILL,
        packages.UNKNOWN,
    ]
    target = packages.find(app)[0]
    assert target.bundle.zipped
    assert target.bundle.size == app.stat().st_size
    assert target.bundle.name("manifest.json") == f"{app}!manifest.json"


def test_a_file_that_is_not_a_zip_is_refused(tmp_path):
    path = tmp_path / "app.zip"
    path.write_bytes(b"not a zip")
    with pytest.raises(InputError, match="cannot be read as a zip"):
        packages.find(path)


def test_a_package_s_manifest_named_alone_is_its_package(tmp_path):
    app = copilot.write_folder(tmp_path / "app", copilot.package_files())
    assert _kinds(packages.find(app / "manifest.json")) == [(packages.APP_PACKAGE, str(app), "")]


@pytest.mark.parametrize(
    ("name", "content", "kind"),
    [
        ("agent.yaml", "Descriptor:\n  Name: X\n", packages.SECURITY_COPILOT),
        ("agent.json", '{"Descriptor": {}}', packages.SECURITY_COPILOT),
        ("declarativeAgent.json", '{"version": "v1.9", "name": "x"}', packages.DECLARATIVE_AGENT),
        ("plugin.json", '{"schema_version": "v2.4", "namespace": "x"}', packages.API_PLUGIN),
        ("other.json", '{"manifestVersion": "1.25"}', packages.APP_MANIFEST_FILE),
        ("list.json", "[1, 2]", packages.UNKNOWN),
        ("broken.json", "{", packages.UNKNOWN),
        ("binary.json", b"\xff\xfe\x00", packages.UNKNOWN),
        ("notes.txt", "text", packages.UNKNOWN),
        ("plain.json", '{"version": "1.0"}', packages.UNKNOWN),
    ],
)
def test_a_file_is_what_its_keys_say(tmp_path, name, content, kind):
    path = tmp_path / name
    path.write_bytes(content if isinstance(content, bytes) else content.encode())
    target = packages.find(path)[0]
    assert (target.kind, target.member) == (kind, name)
    assert target.bundle.files[name] == path.read_bytes()


def test_a_file_too_big_is_left_unread(tmp_path, monkeypatch):
    monkeypatch.setattr(packages, "MAX_FILE", 10)
    files = {"SKILL.md": "small", "big.txt": "x" * 20}
    folder = packages.read_folder(copilot.write_folder(tmp_path / "app", files))
    zipped = packages.read_zip(copilot.write_zip(tmp_path / "app.zip", files)).bundle
    assert folder.skipped == {"big.txt": 20}
    assert zipped.skipped == {"big.txt": 20}
    assert "big.txt" not in folder.files
    (tmp_path / "huge.json").write_text("x" * 20)
    with pytest.raises(InputError, match="too big"):
        packages.find(tmp_path / "huge.json")


def test_a_bundle_reads_its_files_as_text_and_by_folder():
    bundle = Bundle("app", {"a/b.md": b"\xef\xbb\xbfhi", "a/c/d.md": b"x", "e.md": b"\xff"})
    assert bundle.text("a/b.md") == "hi"
    assert bundle.under("a") == {"b.md": b"\xef\xbb\xbfhi", "c/d.md": b"x"}
    assert bundle.under("") == bundle.files
    assert bundle.name("a/b.md").endswith("b.md")
    assert bundle.name("") == "app"
    with pytest.raises(InputError, match="is not UTF-8"):
        bundle.text("e.md")


def test_a_document_is_one_json_or_yaml_document():
    assert packages.load("a.yaml", "a: 1\n") == {"a": 1}
    with pytest.raises(InputError, match="not JSON"):
        packages.load("a.json", "{")
    with pytest.raises(InputError, match="one YAML document"):
        packages.load("a.yaml", "a: 1\n---\nb: 2\n")


@pytest.mark.parametrize(
    ("member", "depth", "hidden"),
    [
        ("manifest.json", 0, False),
        ("skills/a/SKILL.md", 2, False),
        (".DS_Store", 0, True),
        ("__MACOSX/._color.png", 1, True),
        ("skills/.git/config", 2, True),
    ],
)
def test_depth_and_hidden_files(member, depth, hidden):
    assert (packages.depth(member), packages.hidden(member)) == (depth, hidden)
