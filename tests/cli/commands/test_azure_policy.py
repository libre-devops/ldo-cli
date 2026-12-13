import json

from fakes.http import routes
from fakes.policy import PUBLIC_BLOBS, STORAGE, STORAGE_PROVIDER, TLS, catalogue, rule, storage
from fakes.tenant import run, usage_error
from libre_devops_helpers.microsoft.policy import aliases

PROVIDER = routes({"/providers/Microsoft.Storage": (200, STORAGE_PROVIDER)})
OFFLINE = routes({})
DEFINITION = {
    "properties": {
        "mode": "All",
        "parameters": {
            "effect": {
                "type": "String",
                "allowedValues": ["Audit", "Deny"],
                "defaultValue": "Audit",
            }
        },
        "policyRule": rule({"field": PUBLIC_BLOBS, "equals": True}, "[parameters('effect')]"),
    }
}


def files(tmp_path, *resources):
    definition = tmp_path / "no-public-blobs.json"
    definition.write_text(json.dumps(DEFINITION), "utf-8")
    resource = tmp_path / "resources.json"
    resource.write_text(
        json.dumps(list(resources) if len(resources) != 1 else resources[0]), "utf-8"
    )
    known = tmp_path / "aliases.json"
    aliases.write(known, catalogue())
    return definition, resource, known


def test_aliases_lists_each_alias_with_its_path(config_file):
    result = run(config_file, PROVIDER, ["azure", "policy", "aliases", STORAGE, "-o", "json"])
    assert result.exit_code == 0, result.output
    records = json.loads(result.stdout)
    assert records[0] == {
        "resource_type": STORAGE,
        "alias": TLS,
        "path": "properties.minimumTlsVersion",
        "modifiable": True,
    }


def test_aliases_saves_to_a_file_and_keeps_its_other_types(config_file, tmp_path):
    path = tmp_path / "aliases.json"
    aliases.write(path, catalogue())
    result = run(
        config_file,
        PROVIDER,
        ["azure", "policy", "aliases", "Microsoft.Storage", "--save", str(path)],
    )
    assert result.exit_code == 0, result.output
    assert result.stdout == ""
    assert "saved 2 resource type(s) and 3 alias(es)" in result.stderr
    saved = aliases.read(path)
    assert saved.resource_type("Microsoft.Network/networkSecurityGroups") is not None
    assert saved.alias(f"{STORAGE}/sku.name") is not None


def test_aliases_saves_a_new_file(config_file, tmp_path):
    path = tmp_path / "new.json"
    result = run(
        config_file, PROVIDER, ["azure", "policy", "aliases", STORAGE, "--save", str(path)]
    )
    assert result.exit_code == 0, result.output
    assert len(aliases.read(path)) == 1


def test_eval_exits_3_when_the_definition_would_act(config_file, tmp_path):
    definition, resource, known = files(tmp_path, storage(allowBlobPublicAccess=True))
    args = [
        "azure",
        "policy",
        "eval",
        str(definition),
        str(resource),
        "--aliases",
        str(known),
        "--param",
        "effect=Deny",
    ]
    result = run(config_file, OFFLINE, args)
    assert result.exit_code == 3, result.output
    assert "Deny" in result.stdout
    assert "the if is true, so Azure applies Deny" in result.stdout


def test_eval_of_resources_from_stdin_that_comply_exits_0(config_file, tmp_path):
    definition, _, known = files(tmp_path)
    listing = json.dumps(
        {"value": [storage(allowBlobPublicAccess=False), {**storage(), "name": "other"}]}
    )
    args = ["azure", "policy", "eval", str(definition), "-", "--aliases", str(known), "-o", "json"]
    result = run(config_file, OFFLINE, args, stdin=listing)
    assert result.exit_code == 0, result.output
    assert [record["outcome"] for record in json.loads(result.stdout)] == ["compliant", "compliant"]


def test_eval_explains_each_condition_and_the_resource_as_it_would_be(config_file, tmp_path):
    modify = {
        "mode": "All",
        "policyRule": rule(
            {"field": TLS, "notEquals": "TLS1_2"},
            "modify",
            details={
                "operations": [{"operation": "addOrReplace", "field": TLS, "value": "TLS1_2"}]
            },
        ),
    }
    definition = tmp_path / "tls.yaml"
    definition.write_text(json.dumps(modify), "utf-8")
    _, resource, known = files(tmp_path, storage(minimumTlsVersion="TLS1_0"))
    args = [
        "azure",
        "policy",
        "eval",
        str(definition),
        str(resource),
        "--aliases",
        str(known),
        "--explain",
    ]
    result = run(config_file, OFFLINE, args)
    assert result.exit_code == 3, result.output
    assert "if.allOf[1]" in result.stdout
    assert f"field {TLS} notEquals TLS1_2" in result.stdout
    assert "The resource as it would be:" in result.stdout
    assert '"minimumTlsVersion": "TLS1_2"' in result.stdout


def test_eval_takes_parameters_from_a_file_and_related_resources(config_file, tmp_path):
    definition, resource, known = files(tmp_path, storage(allowBlobPublicAccess=True))
    params = tmp_path / "params.json"
    params.write_text(json.dumps({"parameters": {"effect": {"value": "Deny"}}}), "utf-8")
    related = tmp_path / "related.yaml"
    related.write_text("- {type: Microsoft.KeyVault/vaults, name: kv}\n", "utf-8")
    args = [
        "azure",
        "policy",
        "eval",
        str(definition),
        str(resource),
        "--params",
        str(params),
        "--related",
        str(related),
        "--aliases",
        str(known),
        "--now",
        "2026-12-01T10:00:00Z",
        "-o",
        "json",
    ]
    result = run(config_file, OFFLINE, args)
    assert result.exit_code == 3, result.output
    assert json.loads(result.stdout)[0]["effect"] == "Deny"


def test_eval_refuses_what_it_cannot_read(config_file, tmp_path):
    definition, resource, _ = files(tmp_path, storage())
    base = ["azure", "policy", "eval", str(definition)]
    bad_param = run(config_file, OFFLINE, [*base, str(resource), "--param", "effect"])
    assert bad_param.exit_code == 1
    assert "--param takes NAME=VALUE" in str(bad_param.exception)
    bad_now = run(config_file, OFFLINE, [*base, str(resource), "--now", "soon"])
    assert "--now takes a date and time" in str(bad_now.exception)
    empty = tmp_path / "empty.json"
    empty.write_text("[]", "utf-8")
    nothing = run(config_file, OFFLINE, [*base, str(empty)])
    assert "holds no resources" in str(nothing.exception)


def test_eval_needs_its_arguments(config_file):
    result = run(config_file, OFFLINE, ["azure", "policy", "eval"])
    assert result.exit_code == 2
    assert "Missing argument" in usage_error(result)


TESTS = """\
cases:
  - name: Public blobs
    resource:
      type: Microsoft.Storage/storageAccounts
      name: st
      properties: {allowBlobPublicAccess: true}
    expect: Audit
  - name: Private blobs
    resource:
      type: Microsoft.Storage/storageAccounts
      name: st
      properties: {allowBlobPublicAccess: false}
    expect: EXPECTED
"""


def suite(tmp_path, expected="compliant"):
    definitions = tmp_path / "definitions"
    definitions.mkdir()
    (definitions / "no-public-blobs.json").write_text(json.dumps(DEFINITION), "utf-8")
    tests = tmp_path / "tests"
    tests.mkdir()
    (tests / "no-public-blobs.yaml").write_text(TESTS.replace("EXPECTED", expected), "utf-8")
    aliases.write(tests / "aliases.json", catalogue())
    return definitions, tests


def test_test_runs_every_case_with_the_aliases_beside_the_tests(config_file, tmp_path):
    definitions, tests = suite(tmp_path)
    result = run(
        config_file, OFFLINE, ["azure", "policy", "test", str(definitions), "--tests", str(tests)]
    )
    assert result.exit_code == 0, result.output
    assert "1 definition(s): 2 passed, 0 failed" in result.stderr


def test_test_exits_3_on_a_failed_case_and_gives_its_trace_in_json(config_file, tmp_path):
    definitions, tests = suite(tmp_path, expected="Deny")
    args = ["azure", "policy", "test", str(definitions), "--tests", str(tests), "-o", "json"]
    result = run(config_file, OFFLINE, args)
    assert result.exit_code == 3, result.output
    failed = [record for record in json.loads(result.stdout) if not record["passed"]]
    assert failed[0]["outcome"] == "compliant"
    assert failed[0]["trace"][0]["path"] == "if.allOf[0]"


def test_test_runs_only_the_case_named_with_aliases_given(config_file, tmp_path):
    definitions, tests = suite(tmp_path)
    known = tmp_path / "elsewhere.json"
    aliases.write(known, catalogue())
    (tests / "aliases.json").unlink()
    args = [
        "azure",
        "policy",
        "test",
        str(definitions),
        "--tests",
        str(tests),
        "--case",
        "Public blobs",
        "--aliases",
        str(known),
    ]
    result = run(config_file, OFFLINE, args)
    assert result.exit_code == 0, result.output
    assert "Private blobs" not in result.stdout
