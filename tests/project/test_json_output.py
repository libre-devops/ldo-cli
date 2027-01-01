"""The shape of every command's ``-o json``: a contract with the scripts that read it.

Each command runs against a tenant that answers everything (``fakes.everything``), and
the shape of what it writes (every key, and the kind of value under it) is compared with
the one recorded in ``json_output.json``. A key renamed, dropped or turned from a list
into a string fails here, before it breaks someone's script.

A change that is meant goes in the changelog, then into the record:

    LDO_RECORD_JSON_OUTPUT=1 just test tests/project/test_json_output.py
"""

import copy
import json
import os
from pathlib import Path
from typing import Any

import pytest

from fakes import copilot, tfpolicy
from fakes.analyzer import write_windows_zip
from fakes.commands import own_config
from fakes.everything import CATALOG_APP_ID, CONFIG, Everything, invoke
from fakes.ids import SUBSCRIPTION
from fakes.kusto import HUNT_TESTS, RULE, TESTS, write_hunts, write_queries, write_suite
from fakes.logicapps import (
    CODE_VIEW,
    CREATED_RESULT,
    HANDLER,
    READ_RESULT,
    REFERENCES,
    dispatcher,
    write,
)
from fakes.policy import write_policy_suite
from fakes.terraform import coverage_case, write_case, write_module
from fakes.tfpolicy import write_policies
from fakes.tokens import graph_claims, make_jwt
from libre_devops_helpers.core import probe as reach
from libre_devops_helpers.core.network import Route
from libre_devops_helpers.core.probe import Probe

RECORD = Path(__file__).with_name("json_output.json")
RECORDING = os.environ.get("LDO_RECORD_JSON_OUTPUT") == "1"
TOKEN = make_jwt(graph_claims())
_GROUP = f"/subscriptions/{SUBSCRIPTION}/resourceGroups/rg-net"

# Each command, with the arguments that make it write every part of its output.
COMMANDS: dict[str, list[str]] = {
    "aws whoami": ["aws", "whoami", "-p", "audit"],
    "aws regions": ["aws", "regions", "--all", "-p", "audit"],
    "aws resources": ["aws", "resources", "--all-regions", "-p", "audit"],
    "aws roles": ["aws", "roles", "-p", "audit"],
    "aws oidc": ["aws", "oidc", "-p", "audit"],
    "az whoami": ["az", "whoami"],
    "gcp projects": ["gcp", "projects", "-p", "audit"],
    "gcp whoami": ["gcp", "whoami", "-p", "audit"],
    "azure automation accounts": ["azure", "automation", "accounts"],
    "azure automation jobs": ["azure", "automation", "jobs", "aa-ops"],
    "azure automation logs": ["azure", "automation", "logs", "aa-ops", "job-3"],
    "azure defender-plans": ["azure", "defender-plans"],
    "azure parse-id": ["azure", "parse-id", "{subnet}", "{subnet}{lock}", "{policy}"],
    "azure policy aliases": ["azure", "policy", "aliases", "Microsoft.Storage/storageAccounts"],
    "azure policy eval": [
        "azure",
        "policy",
        "eval",
        "{policy_definition}",
        "{policy_resource}",
        "--aliases",
        "{policy_aliases}",
        "--explain",
    ],
    "azure policy test": [
        "azure",
        "policy",
        "test",
        "{policy_definitions}",
        "--tests",
        "{policy_tests}",
    ],
    "azure rbac": ["azure", "rbac", "ana@example.com"],
    "azure recommendations": ["azure", "recommendations"],
    "azure resource-graph": ["azure", "resource-graph", "resources | take 1"],
    "azure secure-score": ["azure", "secure-score", "--controls"],
    "azure subscriptions": ["azure", "subscriptions"],
    "devices av-signature": ["devices", "av-signature", "web01"],
    "devices check": ["devices", "check", "web01", "--intune", "--group", "Linux servers"],
    "devices show": ["devices", "show", "web01", "--intune"],
    "devices watch": ["devices", "watch", "web01", "--max-passes", "1"],
    "confluence page": ["confluence", "page", "101"],
    "copilot apps list": ["copilot", "apps", "list"],
    "copilot apps publish": ["copilot", "apps", "publish", "{copilot_package}"],
    "copilot apps show": ["copilot", "apps", "show", CATALOG_APP_ID],
    "copilot test": [
        "copilot",
        "test",
        "{copilot_queries}",
        "--tests",
        "{copilot_tests}",
        "--tables",
        "{copilot_tables}",
    ],
    "copilot validate": ["copilot", "validate", "{copilot_broken}", "--store"],
    "confluence pages": ["confluence", "pages", "--space", "OPS"],
    "confluence search": ["confluence", "search", "type = page"],
    "confluence spaces": ["confluence", "spaces"],
    "entra app-credentials": ["entra", "app-credentials"],
    "entra ca-policies": ["entra", "ca-policies"],
    "entra device-groups": ["entra", "device-groups", "web01"],
    "entra devices": ["entra", "devices", "web01", "--group", "Linux servers"],
    "entra group-devices": ["entra", "group-devices", "Linux servers"],
    "entra group-members": ["entra", "group-members", "Linux servers"],
    "entra inspect-token": ["entra", "inspect-token", "-"],
    "entra sign-ins": ["entra", "sign-ins"],
    "entra token": ["entra", "token", "graph"],
    "entra user-groups": ["entra", "user-groups", "ana@example.com"],
    "entra user-roles": ["entra", "user-roles", "ana@example.com"],
    "graph get": ["graph", "get", "me"],
    "graph get-app": ["graph", "get-app", "billing-api"],
    "graph get-device": ["graph", "get-device", "web01"],
    "graph get-group": ["graph", "get-group", "Linux servers"],
    "graph get-sp": ["graph", "get-sp", "billing-api"],
    "graph get-user": ["graph", "get-user", "ana@example.com"],
    "graph hunt": ["graph", "hunt", "DeviceInfo | take 1"],
    "graph token": ["graph", "token"],
    "graph whoami": ["graph", "whoami"],
    "intune devices": ["intune", "devices", "web01"],
    "json check": ["json", "check", "{messy}"],
    "json get": ["json", "get", "{messy}", "a", "--repair"],
    "json merge": ["json", "merge", "{messy}", "{overlay}", "--repair", "--changes"],
    "yaml get": ["yaml", "get", "{pipeline}", "jobs[].name"],
    "yaml check": ["yaml", "check", "{surprises}"],
    "jira assign": ["jira", "assign", "OPS-2", "--to", "ben@example.com"],
    "jira comment": ["jira", "comment", "OPS-2", "-m", "Seen it"],
    "jira issue": ["jira", "issue", "OPS-1"],
    "jira issues": ["jira", "issues", "--project", "OPS"],
    "jira label": ["jira", "label", "OPS-1", "--add", "vip", "--remove", "linux"],
    "jira projects": ["jira", "projects"],
    "jira transition": ["jira", "transition", "OPS-1", "--to", "In Progress"],
    "jira whoami": ["jira", "whoami"],
    "keyvault expiry": ["keyvault", "expiry", "kv-app"],
    "logicapp check": ["logicapp", "check", "{workflow}"],
    "logicapp connections": ["logicapp", "connections", "{references}"],
    "logicapp diff": ["logicapp", "diff", "{workflow}", "{changed}"],
    "logicapp eval": [
        "logicapp",
        "eval",
        "{handler}",
        "--trigger",
        "{trigger}",
        "--mock",
        "Read={read}",
        "--mock",
        "Create={created}",
    ],
    "logicapp export": ["logicapp", "export", "--resource-group", "rg-apps", "--out", "{out}"],
    "logicapp order": ["logicapp", "order", "{workflows}"],
    "logicapp params": ["logicapp", "params", "{workflow}"],
    "logicapp references": ["logicapp", "references", "{references}"],
    "logicapp validate": ["logicapp", "validate", "{workflow}", "--resource-group", "rg-apps"],
    "logs ingestion": ["logs", "ingestion"],
    "logs query": ["logs", "query", "Heartbeat | take 1"],
    "network test": ["network", "test"],
    "news message": ["news", "message", "MC1000003"],
    "news messages": ["news", "messages"],
    "pim activate": ["pim", "activate", "--group", "Cloud admins", "--reason", "On call"],
    "pim active": ["pim", "active"],
    "pim approvals": ["pim", "approvals"],
    "pim deactivate": ["pim", "deactivate", "Global Reader"],
    "pim eligible": ["pim", "eligible"],
    "pim requests": ["pim", "requests"],
    "planner add-news": ["planner", "add-news", "Operations", "--bucket", "To be discussed"],
    "planner add-rollup": [
        "planner",
        "add-rollup",
        "Operations",
        "--bucket",
        "To be discussed",
        "--date",
        "2026-09-20",
    ],
    "planner buckets": ["planner", "buckets", "Operations"],
    "planner plans": ["planner", "plans"],
    "planner tasks": ["planner", "tasks", "Operations"],
    "pim settings": ["pim", "settings", "Owner", "--scope", "/subscriptions/{subscription}"],
    "profiles": ["profiles"],
    "secret get": ["secret", "get", "soc-app"],
    "secret list": ["secret", "list"],
    "snow apps": ["snow", "apps"],
    "snow instance": ["snow", "instance"],
    "snow sir choices": ["snow", "sir", "choices"],
    "snow sir fields": ["snow", "sir", "fields"],
    "snow sir list": ["snow", "sir", "list", "--all"],
    "snow sir raise": ["snow", "sir", "raise", "Phishing email", "-s", "severity=High"],
    "snow token": ["snow", "token"],
    "snow whoami": ["snow", "whoami"],
    "xdr alerts": ["xdr", "alerts"],
    "xdr analyzer": ["xdr", "analyzer", "{analyzer}"],
    "terraform coverage": ["terraform", "coverage", "{coverage}"],
    "terraform docs": ["terraform", "docs", "{terraform}"],
    "terraform policy check": ["terraform", "policy", "check", "{tfpolicies}"],
    "terraform policy fmt": ["terraform", "policy", "fmt", "{tfpolicies}"],
    "terraform policy lint": ["terraform", "policy", "lint", "{tfpolicies}"],
    "terraform policy test": ["terraform", "policy", "test", "{tfpolicies}"],
    "terraform policy validate": ["terraform", "policy", "validate", "{tfpolicies_broken}"],
    "terraform sort": ["terraform", "sort", "{terraform}"],
    "xdr detections export": ["xdr", "detections", "export", "{out}"],
    "xdr detections list": ["xdr", "detections", "list"],
    "xdr detections show": ["xdr", "detections", "show", "7506"],
    "xdr detections check": ["xdr", "detections", "check", "{continuous_rules}"],
    "xdr detections test": ["xdr", "detections", "test", "{rules}", "--tests", "{detection_tests}"],
    "xdr hunt": ["xdr", "hunt", "DeviceInfo | take 1"],
    "xdr hunts test": ["xdr", "hunts", "test", "{hunts}", "--tests", "{hunt_tests}"],
    "xdr incidents assign": ["xdr", "incidents", "assign", "1", "--to", "ana@example.com"],
    "xdr incidents classify": [
        "xdr",
        "incidents",
        "classify",
        "1",
        "--as",
        "true-positive",
        "--determination",
        "phishing",
    ],
    "xdr incidents close": [
        "xdr",
        "incidents",
        "close",
        "1",
        "--as",
        "false-positive",
        "--determination",
        "not-malicious",
        "--comment",
        "A known scanner",
    ],
    "xdr incidents comment": ["xdr", "incidents", "comment", "1", "-m", "Seen it"],
    "xdr incidents latest": ["xdr", "incidents", "latest"],
    "xdr incidents list": ["xdr", "incidents", "list"],
    "xdr incidents show": ["xdr", "incidents", "show", "1"],
    "xdr incidents status": ["xdr", "incidents", "status", "1", "--to", "in-progress"],
    "xdr incidents summary": ["xdr", "incidents", "summary"],
    "xdr incidents tag": ["xdr", "incidents", "tag", "1", "--add", "vip", "--remove", "pci"],
    "xdr incidents top": ["xdr", "incidents", "top"],
    "xdr indicators": ["xdr", "indicators"],
    "xdr machines": ["xdr", "machines", "web01"],
    "xdr pivot": ["xdr", "pivot", "ip", "203.0.113.7"],
    "xdr stale": ["xdr", "stale"],
    "xdr timeline": ["xdr", "timeline", "web01"],
    "xdr vulns": ["xdr", "vulns", "web01"],
}
STDIN = {"entra inspect-token": TOKEN}


def shape(value: Any) -> Any:
    """What a script sees of ``value``: its keys, and the kind of each value, not the values.

    A list's shape is that of its items together, so a key that only some have still
    counts; an empty list is ``[]``.
    """
    if isinstance(value, dict):
        return {key: shape(item) for key, item in sorted(value.items())}
    if isinstance(value, list):
        return [_merge([shape(item) for item in value])] if value else []
    if value is None:
        return "null"
    if isinstance(value, bool):
        return "boolean"
    if isinstance(value, int | float):
        return "number"
    return "string"


def _merge(shapes: list[Any]) -> Any:
    """One shape for values found in the same place: objects' keys together, lists' items
    together (an empty list fits any), and otherwise each kind seen, such as ``null |
    string``."""
    if all(isinstance(item, dict) for item in shapes):
        merged: dict[str, Any] = {}
        for item in shapes:
            for key, value in item.items():
                merged[key] = _merge([merged[key], value]) if key in merged else value
        return dict(sorted(merged.items()))
    if all(isinstance(item, list) for item in shapes):
        items = [item[0] for item in shapes if item]
        return [_merge(items)] if items else []
    kinds: set[str] = set()
    for item in shapes:
        # A kind is a word ("string"), kinds already merged are words joined by " | ", and
        # an object or a list among them is written as JSON.
        kinds.update(item.split(" | ") if isinstance(item, str) else [json.dumps(item)])
    if len(kinds) == 1 and all(isinstance(item, str) for item in shapes):
        return kinds.pop()
    return " | ".join(sorted(kinds))


@pytest.fixture
def config_file(monkeypatch, tmp_path):
    # Your own, as only that one can name a command that prints a secret.
    return own_config(monkeypatch, tmp_path, CONFIG)


@pytest.fixture
def offline_network(monkeypatch):
    """``network test`` probes the real internet; here each probe is a pass, direct."""

    def probe(url, *, expect=range(200, 300), timeout=10.0, **_):
        return Probe(url, Route(None, "none"), True, 200, "HTTP 200", None, 0.1)

    monkeypatch.setattr(reach, "probe", probe)


def _workflow_files(folder: Path) -> dict[str, object]:
    """Logic App definitions for the offline commands: one, a changed copy, one wired to
    connections, and a folder of three that call each other."""
    changed = copy.deepcopy(CODE_VIEW)
    changed["definition"]["actions"]["Compose"]["inputs"] = "other"
    tiers = folder / "tiers"
    tiers.mkdir()
    for name, target in (("router", "dispatcher"), ("dispatcher", "handler"), ("handler", None)):
        write(tiers, f"{name}.json", dispatcher(target))
    return {
        "workflow": write(folder, "orders.json", CODE_VIEW),
        "changed": write(folder, "changed.json", changed),
        "references": write(folder, "wired.json", REFERENCES),
        "handler": write(folder, "handler.json", HANDLER),
        "trigger": write(folder, "trigger.json", {"id": 42}),
        "read": write(folder, "read.json", READ_RESULT),
        "created": write(folder, "created.json", CREATED_RESULT),
        "messy": _messy(folder / "messy.json"),
        "overlay": _overlay(folder / "overlay.json"),
        "pipeline": _pipeline(folder / "pipeline.yml"),
        "surprises": _surprises(folder / "surprises.yaml"),
        "workflows": tiers,
        "out": folder / "exported",
        "analyzer": write_windows_zip(folder),
        "terraform": write_module(folder / "module"),
        "coverage": _coverage(folder / "coverage"),
        **_terraform_policies(folder / "tfpolicy"),
        **_detection_suite(folder / "detections"),
        **_copilot_packages(folder / "copilot"),
        **write_policy_suite(folder / "policy"),
        "subscription": SUBSCRIPTION,
        "subnet": f"{_GROUP}/providers/Microsoft.Network/virtualNetworks/vnet1/subnets/snet-app",
        "lock": "/providers/Microsoft.Authorization/locks/no-delete",
        "policy": "/providers/Microsoft.Management/managementGroups/mg-corp"
        "/providers/Microsoft.Authorization/policyAssignments/pa-tags",
    }


def _coverage(folder: Path) -> Path:
    """A module with a problem in a resource, and one in its exclusions file, which has no
    line, resource or provider."""
    case = coverage_case("only what is missing can be excluded")
    folder.mkdir()
    return write_case(folder, case, initialised=True)


def _terraform_policies(folder: Path) -> dict[str, Path]:
    """Policies with findings that have a line and findings that have none, from each check
    that gives both, and policies that are not valid."""
    write_policies(
        folder,
        {
            "good/a.policy.hcl": tfpolicy.policy("Pinned").replace("{\n", "{ \n", 1),
            "good/a.policytest.hcl": tfpolicy.policytest(tfpolicy.GOOD, targets='"a.policy.hcl"'),
            "good/near.policies.hcl": "",
            "good/untested/b.policy.hcl": tfpolicy.policy(),
            "broken/a.policy.hcl": tfpolicy.policy(condition=tfpolicy.NONSENSE),
        },
    )
    return {"tfpolicies": folder / "good", "tfpolicies_broken": folder / "broken"}


def _detection_suite(folder: Path) -> dict[str, Path]:
    """A rule with tests that pass, and one case that cannot be read: every key, filled; the
    rule run continuously, which Defender would refuse; and a hunt with the same."""
    rules, tests = write_suite(folder, tests=TESTS + "  - name: broken\n    expect: maybe\n")
    continuous, _tests = write_suite(folder / "continuous", rule=RULE.replace("PT1H", "PT0S"))
    hunts, hunt_tests = write_hunts(folder / "hunting", tests=HUNT_TESTS + "  - expect: maybe\n")
    return {
        "rules": rules,
        "detection_tests": tests,
        "continuous_rules": continuous,
        "hunts": hunts,
        "hunt_tests": hunt_tests,
    }


def _copilot_packages(folder: Path) -> dict[str, Path]:
    """An app package that passes, and one with a FAIL, a WARN and an INFO."""
    broken = copilot.package_files(
        **{"manifest.json": copilot.manifest("1.18"), "notes.md": "not named"}
    )
    queries = write_queries(folder / "kql")
    return {
        "copilot_package": copilot.write_zip(folder / "app.zip", copilot.package_files()),
        "copilot_broken": copilot.write_zip(folder / "broken.zip", broken),
        "copilot_queries": queries["queries"],
        "copilot_tests": queries["tests"],
        "copilot_tables": queries["tables"],
    }


def _overlay(path: Path) -> Path:
    """Laid over messy.json: a value changed, and a key added (so from is null there)."""
    path.write_text('{"a": "changed", "b": true}\n', encoding="utf-8")
    return path


def _pipeline(path: Path) -> Path:
    """A YAML file with an anchor merged in, and two jobs to get the names of."""
    path.write_text(
        "base: &base {image: alpine}\njobs:\n  - name: build\n    <<: *base\n  - name: test\n",
        encoding="utf-8",
    )
    return path


def _surprises(path: Path) -> Path:
    """YAML Terraform reads differently (a warning), and then is not YAML (an error)."""
    path.write_text("status: on\nquery: [unclosed\n", encoding="utf-8")
    return path


def _messy(path: Path) -> Path:
    """Nearly JSON: a comment (an error) and a key given twice (a warning)."""
    path.write_text('{\n  // note\n  "a": 1, "a": 2\n}\n', encoding="utf-8")
    return path


@pytest.mark.parametrize("name", list(COMMANDS))
def test_json_output_keeps_its_shape(name, config_file, tmp_path, offline_network):
    files = _workflow_files(tmp_path)
    args = [part.format(**files) for part in COMMANDS[name]]
    result = invoke(config_file, Everything(), [*args, "-o", "json"], stdin=STDIN.get(name))
    assert result.exit_code in (0, 3), result.output + repr(result.exception)
    found = shape(json.loads(result.stdout))
    recorded = json.loads(RECORD.read_text(encoding="utf-8")) if RECORD.exists() else {}
    if RECORDING:
        recorded[name] = found
        RECORD.write_text(json.dumps(recorded, indent=2, sort_keys=True) + "\n", "utf-8")
        return
    assert name in recorded, f"no recorded shape for {name!r}: record it (see the docstring)"
    assert found == recorded[name]


def test_every_command_that_writes_json_is_covered():
    from typer.main import get_command

    from libre_devops_helpers.cli.app import app

    def commands(group, prefix=()):
        for name, command in group.commands.items():
            if hasattr(command, "commands"):
                yield from commands(command, (*prefix, name))
            elif not command.hidden and any(
                "--output" in getattr(param, "opts", []) for param in command.params
            ):
                yield " ".join((*prefix, name))

    everything = {name for name in commands(get_command(app)) if not name.startswith("device ")}
    assert sorted(everything - set(COMMANDS)) == []


def test_nothing_is_recorded_for_a_command_that_is_gone():
    recorded = json.loads(RECORD.read_text(encoding="utf-8"))
    assert sorted(set(recorded) - set(COMMANDS)) == []
