"""Zips and folders that cannot be read, or not whole: each is an error or a finding."""

import json
import zipfile

import pytest

from fakes import copilot
from libre_devops_helpers.core.errors import InputError
from libre_devops_helpers.microsoft.copilot import packages, publishing, validation


def _zip(tmp_path):
    return copilot.write_zip(tmp_path / "app.zip", copilot.package_files())


def _changed(path, *, flags=None, method=None):
    """The zip at ``path`` with each member's header saying it is packed another way."""
    data = bytearray(path.read_bytes())
    for signature, at in ((b"PK\x03\x04", 6), (b"PK\x01\x02", 8)):
        start = data.find(signature)
        while start >= 0:
            if flags is not None:
                data[start + at] |= flags
            if method is not None:
                data[start + at + 2] = method
            start = data.find(signature, start + 4)
    path.write_bytes(data)
    return path


@pytest.mark.parametrize(
    ("change", "said"),
    [({"flags": 1}, "encrypted"), ({"method": 99}, "compression method")],
)
def test_a_zip_that_cannot_be_unpacked_is_an_error(tmp_path, change, said):
    path = _changed(_zip(tmp_path), **change)
    with pytest.raises(InputError, match=f"cannot be read as a zip: .*{said}"):
        validation.validate([path])
    with pytest.raises(InputError, match=f"cannot be read as a zip: .*{said}"):
        publishing.read_package(path)


def test_a_damaged_zip_is_an_error(tmp_path):
    path = _zip(tmp_path)
    data = bytearray(path.read_bytes())
    start = data.find(b"manifest.json") + len("manifest.json")
    data[start : start + 40] = b"\xff" * 40
    path.write_bytes(data)
    with pytest.raises(InputError, match="cannot be read as a zip"):
        validation.validate([path])
    with pytest.raises(InputError, match="cannot be read as a zip"):
        publishing.read_package(path)


@pytest.mark.parametrize("write", [copilot.write_folder, copilot.write_zip])
@pytest.mark.parametrize(
    ("member", "files"),
    [
        ("manifest.json", copilot.package_files()),
        ("PackageManifest.yaml", {"PackageManifest.yaml": copilot.STORE_PACKAGE_MANIFEST}),
    ],
)
def test_a_manifest_too_big_to_read_is_a_finding(tmp_path, monkeypatch, write, member, files):
    monkeypatch.setattr(packages, "MAX_FILE", 40)
    found = validation.validate([write(tmp_path / "app.zip", files)])
    first = next(finding for finding in found if finding.rule == "parse")
    assert (first.level, first.message.endswith(f"{member} is too big to check")) == ("FAIL", True)


def test_a_zip_that_unpacks_to_too_much_is_refused(tmp_path, monkeypatch):
    monkeypatch.setattr(packages, "MAX_UNPACKED", 1000)
    with pytest.raises(InputError, match="is too big to check"):
        validation.validate([_zip(tmp_path)])


def test_a_package_to_publish_that_is_too_big_is_refused(tmp_path, monkeypatch):
    manifest = json.dumps(copilot.manifest()) + " " * 200_000
    path = tmp_path / "app.zip"
    with zipfile.ZipFile(path, "w", zipfile.ZIP_DEFLATED) as archive:
        archive.writestr("manifest.json", manifest)
    monkeypatch.setattr(packages, "MAX_FILE", 100_000)
    with pytest.raises(InputError, match=r"manifest\.json is too big to read"):
        publishing.read_package(path)
    monkeypatch.setattr(packages, "MAX_FILE", 40)
    with pytest.raises(InputError, match=r"app\.zip is too big to publish: more than"):
        publishing.read_package(path)


def test_a_store_manifest_too_big_to_read_is_still_at_the_root(tmp_path, monkeypatch):
    files = {"PackageManifest.yaml": copilot.STORE_PACKAGE_MANIFEST}
    monkeypatch.setattr(packages, "MAX_FILE", 40)
    found = validation.validate([copilot.write_zip(tmp_path / "app.zip", files)])
    assert not [finding for finding in found if "at the root" in finding.message]


def test_a_zip_with_a_name_that_is_not_text_is_an_error(tmp_path):
    files = copilot.package_files(**{"\u00e9.txt": "x"})
    path = copilot.write_zip(tmp_path / "app.zip", files)
    path.write_bytes(path.read_bytes().replace("\u00e9".encode(), b"\xff\xff"))
    with pytest.raises(InputError, match="cannot be read as a zip"):
        validation.validate([path])
    with pytest.raises(InputError, match="cannot be read as a zip"):
        publishing.read_package(path)


def test_a_link_to_a_file_that_has_gone(tmp_path):
    copilot.write_folder(tmp_path / "agent", copilot.package_files())
    whole = validation.validate([tmp_path])
    for name in ("gone.json", "gone.yaml"):
        (tmp_path / name).symlink_to(tmp_path / "nowhere")
    assert validation.validate([tmp_path]) == whole
    (tmp_path / "gone.zip").symlink_to(tmp_path / "nowhere")
    with pytest.raises(InputError, match=r"cannot read .*gone\.zip: No such file"):
        validation.validate([tmp_path])


def test_json_nested_too_deep_is_said_to_be(tmp_path):
    deep = "[" * 200_000 + "]" * 200_000
    files = copilot.package_files(**{"manifest.json": deep})
    found = validation.validate([copilot.write_folder(tmp_path / "app", files)])
    assert [(f.level, f.rule) for f in found] == [("FAIL", "parse")]
    assert "nested too deep" in found[0].message
    manifest = json.dumps(copilot.manifest())[:-1] + f', "x": {deep}}}'
    path = copilot.write_zip(
        tmp_path / "app.zip", copilot.package_files(**{"manifest.json": manifest})
    )
    with pytest.raises(InputError, match="nested too deep"):
        publishing.read_package(path)
