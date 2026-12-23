"""Check Microsoft 365 Copilot and Security Copilot agents offline.

Each path is a folder, a zip or a file, and is checked as what it turns out to be
(``packages``): an app package against Microsoft's schemas and rules (``m365``), with the
skills it carries (``skills``); a Security Copilot manifest (``security_copilot``); a
Security Store package's layout and the manifest in it; a skill on its own. ``store`` adds
the store rules (``store``). Nothing is sent anywhere.

Public API::

    from libre_devops_helpers.microsoft.copilot import validation

    findings = validation.validate([Path("appPackage.zip")], store=False)
    if any(finding.failed for finding in findings): ...
"""

from __future__ import annotations

import posixpath
from collections.abc import Sequence
from pathlib import Path as FilePath

from libre_devops_helpers.core.errors import InputError
from libre_devops_helpers.microsoft.copilot import m365, packages, schemas, security_copilot
from libre_devops_helpers.microsoft.copilot import skills as skill_rules
from libre_devops_helpers.microsoft.copilot.findings import FileReport, Finding, Path, Report
from libre_devops_helpers.microsoft.copilot.packages import Bundle, Target

# What a Security Store package's PackageManifest.yaml may list
# (learn.microsoft.com/en-us/azure/sentinel/isv/publish-agent-to-security-store).
STORE_TYPES = ("CopilotAgent", "SentinelLake", "AzureArmDeployment")
STORE_SCHEMA = "1.0.0"
AGENT_MANIFEST = "AgentManifest.yaml"
# Files checked on their own against a schema: its kind, and the key giving its version.
_SINGLE = {
    packages.APP_MANIFEST_FILE: (schemas.APP_MANIFEST, "manifestVersion"),
    packages.DECLARATIVE_AGENT: (schemas.DECLARATIVE_AGENT, "version"),
    packages.API_PLUGIN: (schemas.API_PLUGIN, "schema_version"),
}


def validate(paths: Sequence[FilePath], *, store: bool = False) -> list[Finding]:
    """Everything found in the agents ``paths`` name: folders, zips and files, each checked
    as what it turns out to be. ``store`` adds the store rules. An InputError for a path
    that is not there, or a folder that holds nothing this checks."""
    targets = [target for path in paths for target in packages.find(path)]
    report = Report()
    for target in targets:
        check(target, report, store=store)
    return report.findings


def validate_zip(path: FilePath, content: bytes) -> list[Finding]:
    """What ``validate`` finds, without the store rules, in the zip whose bytes are
    ``content``, whatever has become of the file at ``path`` since they were read."""
    report = Report()
    check(packages.read_zip(path, content), report, store=False)
    return report.findings


def check(target: Target, report: Report, *, store: bool) -> None:
    """Check one thing found, as its kind says."""
    bundle, kind = target.bundle, target.kind
    if kind == packages.APP_PACKAGE:
        m365.check_package(bundle, report, store_rules=store)
    elif kind == packages.SKILL:
        skill_rules.check_upload(bundle, report)
    elif kind == packages.SECURITY_COPILOT:
        security_copilot.check(bundle, target.member, report, store_rules=store)
    elif kind == packages.STORE_PACKAGE:
        _store_package(bundle, report, store=store)
    elif kind in _SINGLE:
        _single(target, report)
    else:
        _unknown(target, report)


def _unknown(target: Target, report: Report) -> None:
    """Say why something given is none of the things checked."""
    bundle = target.bundle
    if bundle.zipped and _in_a_folder(bundle):
        report.file(bundle.shown).fail(
            [], "package-layout", "its files are in a folder: zip what the folder holds"
        )
    elif not (target.member.endswith(packages.DATA_SUFFIXES) and _unreadable(target, report)):
        shown = bundle.name(target.member) if target.member else bundle.shown
        report.file(shown).fail(
            [],
            "unknown",
            "is not an app package, a Security Store package, a skill or a Security Copilot "
            "manifest",
        )


def _unreadable(target: Target, report: Report) -> bool:
    """Whether a JSON or YAML file cannot be read, said with why."""
    try:
        packages.load(target.member, target.bundle.text(target.member))
    except InputError as exc:
        report.file(target.bundle.name(target.member)).fail([], "parse", str(exc))
        return True
    return False


def _in_a_folder(bundle: Bundle) -> bool:
    """Whether a zip's manifest is one folder down, where it should be at the root."""
    markers = (packages.APP_MANIFEST, packages.STORE_MANIFEST, packages.SKILL_FILE)
    return any(
        packages.depth(member) == 1 and posixpath.basename(member) in markers
        for member in bundle.files
    )


def _single(target: Target, report: Report) -> None:
    """A declarative agent or a plugin file on its own: checked against its schema, with no
    package to look for the files it names in."""
    file = report.file(target.bundle.name(target.member))
    document = m365.json_object(target.bundle, target.member, file)
    if document is None:
        return
    kind, key = _SINGLE[target.kind]
    written = str(document.get(key, "")).removeprefix("v")
    if written in schemas.versions(kind):
        m365.schema_findings(kind, written, document, file)
    else:
        file.warn([key], "schema-version", f"{written!r} is not a version checked here")
    file.info([], "single-file", "checked alone: the package it belongs in was not given")


def _store_package(bundle: Bundle, report: Report, *, store: bool) -> None:
    """A Security Store package: ``PackageManifest.yaml`` listing what it holds, and one
    folder holding the agent's ``AgentManifest.yaml``, which is checked as a manifest."""
    file = report.file(bundle.name(packages.STORE_MANIFEST))
    _store_layout(bundle, report)
    try:
        document = packages.load(packages.STORE_MANIFEST, bundle.text(packages.STORE_MANIFEST))
    except InputError as exc:
        file.fail([], "parse", str(exc))
    else:
        if isinstance(document, dict):
            _store_manifest(document, file)
        else:
            file.fail([], "store-package", "PackageManifest.yaml is a map")
    agents = sorted(
        member for member in bundle.files if posixpath.basename(member) == AGENT_MANIFEST
    )
    if len(agents) != 1:
        report.file(bundle.shown).fail(
            [], "store-package", f"holds {len(agents)} {AGENT_MANIFEST} files, and needs one"
        )
    for member in agents:
        manifest = security_copilot.check(bundle, member, report, store_rules=store)
        if manifest is not None:
            _local_specs(bundle, member, manifest)


def _local_specs(bundle: Bundle, member: str, manifest: security_copilot.Manifest) -> None:
    """A store package carries each API skill group's OpenAPI description as a file next
    to the agent's manifest (``openapispec_1.yaml``), named by ``OpenApiSpecUrl``."""
    groups = manifest.document.get("SkillGroups")
    for number, group in enumerate(groups if isinstance(groups, list) else []):
        settings = group.get("Settings") if isinstance(group, dict) else None
        if not isinstance(settings, dict):
            continue
        for key in ("OpenApiSpecUrl", "OpenApiSpecURL"):
            spec = settings.get(key)
            if isinstance(spec, str):
                _local_spec(
                    bundle, member, spec, ["SkillGroups", number, "Settings", key], manifest.file
                )


def _local_spec(bundle: Bundle, member: str, spec: str, where: Path, file: FileReport) -> None:
    if "://" in spec:
        file.warn(
            where,
            "store-package",
            "a store package carries the OpenAPI description as a local file, such as "
            "openapispec_1.yaml beside the manifest",
        )
        return
    found = m365.resolve(member, spec)
    if found is None or not bundle.has(found):
        file.fail(where, "store-package", f"{spec} is not in the package")


def _store_manifest(document: dict[str, object], file: FileReport) -> None:
    listed = document.get("manifest")
    if not isinstance(listed, list) or not listed:
        file.fail(["manifest"], "store-package", "needs a manifest list of what it holds")
        listed = []
    for number, entry in enumerate(listed):
        where: Path = ["manifest", number]
        if not isinstance(entry, dict):
            file.fail(where, "store-package", "an entry is a map with id, description, type")
            continue
        for key in ("id", "description", "type"):
            if not entry.get(key):
                file.fail([*where, key], "store-package", f"an entry needs {key}")
        if entry.get("type") and entry.get("type") not in STORE_TYPES:
            file.fail([*where, "type"], "store-package", f"is not one of {', '.join(STORE_TYPES)}")
    schema = document.get("schema")
    version = schema.get("version") if isinstance(schema, dict) else None
    if version != STORE_SCHEMA:
        file.fail(["schema", "version"], "store-package", f"is {STORE_SCHEMA}")


def _store_layout(bundle: Bundle, report: Report) -> None:
    """No macOS leftovers or other hidden files, and the package's files at the zip's root
    (not in a parent folder)."""
    for member in bundle.files:
        if packages.hidden(member):
            report.file(bundle.name(member)).fail(
                [], "store-package", "a hidden or macOS file has no place in the package"
            )
    if packages.STORE_MANIFEST not in bundle.files | bundle.skipped:
        report.file(bundle.shown).fail(
            [], "store-package", "PackageManifest.yaml is at the root, not in a parent folder"
        )
