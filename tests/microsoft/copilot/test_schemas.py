"""The schemas shipped for Microsoft 365 Copilot app packages: their versions, where each came
from, and each one read and checking a document."""

import pytest

from libre_devops_helpers.microsoft.copilot import schemas


def test_the_versions_shipped_run_oldest_first():
    assert schemas.versions(schemas.APP_MANIFEST) == tuple(f"1.{minor}" for minor in range(19, 32))
    assert schemas.versions(schemas.DECLARATIVE_AGENT) == ("1.6", "1.7", "1.8", "1.9")
    assert schemas.versions(schemas.API_PLUGIN) == ("2.1", "2.2", "2.3", "2.4")
    assert schemas.latest(schemas.DECLARATIVE_AGENT) == "1.9"


def test_each_schema_says_where_it_came_from():
    entry = schemas.entries(schemas.DECLARATIVE_AGENT)[-1]
    assert entry["url"] == schemas.url(schemas.DECLARATIVE_AGENT, "1.9")
    assert entry["url"].startswith("https://developer.microsoft.com/json-schemas/copilot/")
    assert len(entry["sha256"]) == 64
    with pytest.raises(ValueError, match=r"no api-plugin schema 9\.9"):
        schemas.url(schemas.API_PLUGIN, "9.9")


@pytest.mark.parametrize(
    ("kind", "version"),
    [(kind, version) for kind in schemas.KINDS for version in schemas.versions(kind)],
)
def test_every_schema_shipped_can_be_read(kind, version):
    schema = schemas.schema(kind, version)
    assert schema.check("not a map")


def test_a_version_not_shipped_is_refused():
    with pytest.raises(ValueError, match=r"no app-manifest schema 1\.18"):
        schemas.schema(schemas.APP_MANIFEST, "1.18")


def test_a_misspelt_key_in_an_agent_is_told_as_draft_7_reads_it():
    schema = schemas.schema(schemas.DECLARATIVE_AGENT, "1.9")
    found = schema.check({"version": "v1.7", "name": "x", "description": "y", "capabilitiez": []})
    rules = {problem.rule for problem in found}
    assert {"schema-const", "schema-unknown-key"} <= rules
