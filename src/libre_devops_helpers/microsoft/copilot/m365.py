"""Microsoft 365 Copilot app packages, checked offline: the app manifest, the declarative
agent and API plugins it names, and the skills they carry.

Each file is checked against Microsoft's schema of the version it declares
(``copilot.schemas``), read as draft 7. Then the rules the schemas do not hold, from
Microsoft's references (read on 2026-12-20):

- the app manifest is 1.19 or later: 1.18 has no published schema, and ``copilotAgents``
  came in 1.19 (learn.microsoft.com/en-us/microsoft-365/extensibility/schema/);
- its ``version`` does not start with 0, which the organisation catalog refuses
  (``VersionHasMajorLessThan1``), and its developer pages are HTTPS
  (learn.microsoft.com/en-us/graph/api/teamsapp-publish);
- the colour icon is a 192 x 192 PNG and the outline icon a 32 x 32 PNG with transparency;
- every file the manifests name is in the package, and nothing else is (a zip's hidden
  files fail, its other extra files warn);
- a declarative agent's skills are folders inside the package, relative, with forward
  slashes and no ``..``, each a skill (``copilot.skills``), 8 at most and 350 files between
  them; WebSearch sites have at most two path segments and no query string; embedded files
  are not usable from a package yet (declarative agent 1.9 reference, updated 2026-11-30).
"""

from __future__ import annotations

import posixpath
import re
import struct
from collections.abc import Iterator
from dataclasses import dataclass, field
from typing import Any
from urllib.parse import SplitResult, urlsplit

from libre_devops_helpers.core.errors import InputError
from libre_devops_helpers.core.json_schema import Problem
from libre_devops_helpers.microsoft.copilot import packages, schemas, skills, store
from libre_devops_helpers.microsoft.copilot.findings import FileReport, Path, Report
from libre_devops_helpers.microsoft.copilot.packages import Bundle

FIRST_COPILOT_MANIFEST = (1, 19)
ICONS = {"color": (192, 192), "outline": (32, 32)}
# The whole app package, through Agents Toolkit.
MAX_PACKAGE = 10 * 1024 * 1024
_PNG = b"\x89PNG\r\n\x1a\n"
_SEMVER = re.compile(r"(0|[1-9]\d*)\.(0|[1-9]\d*)\.(0|[1-9]\d*)(?:[-+][0-9A-Za-z.+-]+)?")
_VERSION = re.compile(r"v?(\d+)\.(\d+)")
# What each capability needs of a user (learn.microsoft.com/en-us/plugins/prerequisites,
# updated 2026-12-17): nothing, pay-as-you-go or a licence, or a Microsoft 365 Copilot
# licence. One capability that needs a licence shuts unlicensed users out of the agent.
TIERS = {
    "WebSearch": 0,
    "CodeInterpreter": 0,
    "GraphicArt": 0,
    "OneDriveAndSharePoint": 1,
    "GraphConnectors": 1,
    "Dataverse": 1,
    "EmbeddedKnowledge": 1,
    "Email": 2,
    "People": 2,
    "TeamsMessages": 2,
    "Meetings": 2,
}
TIER_NAMES = ("none (Copilot Chat without a licence)", "pay-as-you-go or a licence", "licence")


@dataclass
class _Package:
    """An app package being checked: its files, where findings go, whether the store's
    rules apply, which files the manifests name, and the agent's names as each file
    gives it."""

    bundle: Bundle
    report: Report
    store: bool
    referenced: set[str] = field(default_factory=set)
    names: dict[str, str] = field(default_factory=dict)


def check_package(bundle: Bundle, report: Report, *, store_rules: bool) -> None:
    """Check the app package ``bundle``: its manifest and everything that names."""
    package = _Package(bundle, report, store_rules, {packages.APP_MANIFEST})
    file = report.file(bundle.name(packages.APP_MANIFEST))
    manifest = json_object(bundle, packages.APP_MANIFEST, file)
    if manifest is None:
        return
    _manifest_schema(manifest, file)
    _manifest_rules(manifest, file)
    _icons(package, manifest, file)
    _agents(package, manifest, file)
    _package_skills(package, manifest)
    _other_files(package, manifest)
    _layout(package)
    if store_rules:
        store.app_manifest_rules(manifest, file)
        name = manifest.get("name")
        if isinstance(name, dict) and isinstance(name.get("short"), str):
            package.names = {"manifest.json name.short": name["short"], **package.names}
        store.names_rule(package.names, file)


def json_object(bundle: Bundle, member: str, file: FileReport) -> dict[str, Any] | None:
    """A JSON file of the package that holds an object: None, with a FAIL, when it cannot be
    read or holds anything else."""
    try:
        found = packages.load(member, bundle.text(member))
    except InputError as exc:
        file.fail([], "parse", str(exc))
        return None
    if isinstance(found, dict):
        return found
    file.fail([], "parse", "it does not hold a JSON object")
    return None


def schema_findings(kind: str, version: str, value: Any, file: FileReport) -> None:
    """Check ``value`` against ``kind``'s schema at ``version``, noting what it breaks."""
    schema = schemas.schema(kind, version)
    for problem in schema.check(value):
        _schema_finding(problem, file)


def _schema_finding(problem: Problem, file: FileReport) -> None:
    level = "FAIL" if problem.severity == "error" else "WARN"
    file.note(level, list(problem.path), "schema", problem.message)


def _manifest_schema(manifest: dict[str, Any], file: FileReport) -> None:
    written = manifest.get("manifestVersion")
    if not isinstance(written, str):
        file.fail(["manifestVersion"], "manifest-version", "needs a manifestVersion")
        return
    version = _numbers(written)
    shipped = schemas.versions(schemas.APP_MANIFEST)
    if written in shipped:
        schema_findings(schemas.APP_MANIFEST, written, manifest, file)
        _schema_url(manifest, written, file)
        return
    if version is not None and version < FIRST_COPILOT_MANIFEST:
        level = "FAIL" if "copilotAgents" in manifest else "WARN"
        file.note(
            level,
            ["manifestVersion"],
            "manifest-version",
            f"{written} has no published schema, and copilotAgents needs 1.19 or later: use "
            f"{shipped[-1]}",
        )
        return
    file.warn(
        ["manifestVersion"],
        "manifest-version",
        f"{written} is not one of the versions checked here ({shipped[0]} to {shipped[-1]}), "
        "so it is not checked against a schema",
    )


def _schema_url(manifest: dict[str, Any], version: str, file: FileReport) -> None:
    written = manifest.get("$schema")
    if isinstance(written, str) and f"/v{version}/" not in written:
        file.warn(["$schema"], "manifest-version", f"names another version than {version}")


def _manifest_rules(manifest: dict[str, Any], file: FileReport) -> None:
    version = manifest.get("version")
    if isinstance(version, str):
        if not _SEMVER.fullmatch(version):
            file.fail(["version"], "app-version", f"{version!r} is not a version such as 1.0.0")
        elif version.startswith("0"):
            file.fail(
                ["version"],
                "app-version",
                "starts with 0, which the organisation catalog refuses (VersionHasMajorLessThan1)",
            )
    developer = manifest.get("developer")
    if isinstance(developer, dict):
        for key in ("websiteUrl", "privacyUrl", "termsOfUseUrl"):
            url = developer.get(key)
            if isinstance(url, str) and not url.lower().startswith("https://"):
                file.fail(["developer", key], "app-https", "is not an HTTPS address")
    description = manifest.get("description")
    if isinstance(description, dict) and description.get("short") == description.get("full"):
        file.warn(["description"], "app-description", "the short and full descriptions differ")


def _icons(package: _Package, manifest: dict[str, Any], file: FileReport) -> None:
    icons = manifest.get("icons")
    if not isinstance(icons, dict):
        return
    for key, size in ICONS.items():
        member = icons.get(key)
        if not isinstance(member, str):
            continue
        found = resolve(packages.APP_MANIFEST, member)
        if found is None or not package.bundle.has(found):
            file.fail(["icons", key], "missing-file", f"{member} is not in the package")
            continue
        package.referenced.add(found)
        _icon(package.bundle.files[found], key, size, file)


def _icon(data: bytes, key: str, size: tuple[int, int], file: FileReport) -> None:
    header = png_header(data)
    if header is None:
        file.fail(["icons", key], "icon", "is not a PNG")
        return
    width, height, alpha = header
    if (width, height) != size:
        file.fail(
            ["icons", key],
            "icon",
            f"is {width} x {height}; the {key} icon is {size[0]} x {size[1]}",
        )
    if key == "outline" and not alpha:
        file.warn(["icons", key], "icon", "has no transparency: it is white on transparent")


def png_header(data: bytes) -> tuple[int, int, bool] | None:
    """A PNG's width, height and whether it can be transparent (an alpha channel, or a
    tRNS chunk); None for a file that is not a PNG."""
    if not data.startswith(_PNG) or data[12:16] != b"IHDR" or len(data) < 26:
        return None
    width, height = struct.unpack(">II", data[16:24])
    alpha = data[25] in (4, 6) or b"tRNS" in data[: data.find(b"IDAT")]
    return width, height, alpha


def resolve(base: str, reference: str) -> str | None:
    """The path inside the package of a file that the file ``base`` names: None for an
    address, an absolute path, or one that leaves the package."""
    address = _address(reference)
    if address is None or address.scheme or reference.startswith("/") or "\\" in reference:
        return None
    joined = posixpath.normpath(posixpath.join(posixpath.dirname(base), reference))
    if joined.startswith("../") or joined == "..":
        return None
    return joined


def _address(text: str) -> SplitResult | None:
    """``text`` split as an address, or None for one that cannot be, such as
    ``https://[example``."""
    try:
        return urlsplit(text)
    except ValueError:
        return None


def _agents(package: _Package, manifest: dict[str, Any], file: FileReport) -> None:
    agents = manifest.get("copilotAgents")
    listed = agents.get("declarativeAgents") if isinstance(agents, dict) else None
    for number, entry in enumerate(listed if isinstance(listed, list) else []):
        member = entry.get("file") if isinstance(entry, dict) else None
        if not isinstance(member, str):
            continue
        where: Path = ["copilotAgents", "declarativeAgents", number, "file"]
        found = resolve(packages.APP_MANIFEST, member)
        if found is None or not package.bundle.has(found):
            file.fail(where, "missing-file", f"{member} is not in the package")
            continue
        package.referenced.add(found)
        check_agent(package, found)


def check_agent(package: _Package, member: str) -> None:
    """Check the declarative agent ``member`` of the package, and what it names."""
    file = package.report.file(package.bundle.name(member))
    agent = json_object(package.bundle, member, file)
    if agent is None:
        return
    _versioned(schemas.DECLARATIVE_AGENT, agent.get("version"), agent, file)
    if isinstance(agent.get("name"), str):
        package.names[f"{member} name"] = agent["name"]
    _agent_rules(agent, file)
    _web_search(agent, file)
    _tier(agent, file)
    _actions(package, member, agent, file)
    _agent_skills(package, member, agent, file)
    if package.store:
        store.agent_rules(agent, file)


def _versioned(kind: str, written: Any, value: dict[str, Any], file: FileReport) -> None:
    """Check a declarative agent or a plugin against the schema of the version it gives."""
    key = "version" if kind == schemas.DECLARATIVE_AGENT else "schema_version"
    match = _VERSION.fullmatch(written) if isinstance(written, str) else None
    if match is None:
        file.fail([key], "schema-version", f"{written!r} is not a version such as v1.9")
        return
    version = f"{match.group(1)}.{match.group(2)}"
    shipped = schemas.versions(kind)
    if version not in shipped:
        file.warn(
            [key],
            "schema-version",
            f"{written} is not one of the {schemas.NAMES[kind]} versions checked here "
            f"(v{shipped[0]} to v{shipped[-1]}), so it is not checked against a schema",
        )
        return
    schema_findings(kind, version, value, file)


def _agent_rules(agent: dict[str, Any], file: FileReport) -> None:
    instructions = agent.get("instructions")
    if not isinstance(instructions, str) or not instructions.strip():
        file.warn(
            ["instructions"],
            "agent-instructions",
            "has no instructions: the 1.9 schema lets it go, its reference says they are "
            "required, and an agent without them has no behaviour of its own",
        )
    if not agent.get("conversation_starters"):
        file.warn(["conversation_starters"], "agent-starters", "has no conversation starters")
    for number, capability in _capabilities(agent):
        if capability.get("name") == "EmbeddedKnowledge":
            file.warn(
                ["capabilities", number],
                "agent-capability",
                "EmbeddedKnowledge is not usable from an app package yet: Microsoft's "
                "reference says embedded files are not enabled",
            )


def _capabilities(agent: dict[str, Any]) -> Iterator[tuple[int, dict[str, Any]]]:
    """Each capability with its place in the list, which counts the items that are not maps."""
    capabilities = agent.get("capabilities")
    for number, item in enumerate(capabilities if isinstance(capabilities, list) else []):
        if isinstance(item, dict):
            yield number, item


def _web_search(agent: dict[str, Any], file: FileReport) -> None:
    for number, capability in _capabilities(agent):
        sites = capability.get("sites") if capability.get("name") == "WebSearch" else None
        for site_number, site in enumerate(sites if isinstance(sites, list) else []):
            url = site.get("url") if isinstance(site, dict) else None
            if not isinstance(url, str):
                continue
            where: Path = ["capabilities", number, "sites", site_number, "url"]
            parts = _address(url)
            if parts is None:
                file.fail(where, "agent-web-search", "is not a web address")
                continue
            if parts.query:
                file.fail(where, "agent-web-search", "a site has no query string")
            if len([part for part in parts.path.split("/") if part]) > 2:
                file.fail(where, "agent-web-search", "a site has at most two path segments")


def _tier(agent: dict[str, Any], file: FileReport) -> None:
    tier, why = 0, ""
    for _number, capability in _capabilities(agent):
        name = str(capability.get("name"))
        if TIERS.get(name, 0) > tier:
            tier, why = TIERS[name], name
    reason = f", because of {why}" if why else ""
    file.info(["capabilities"], "agent-licence", f"a user needs: {TIER_NAMES[tier]}{reason}")


def _actions(package: _Package, member: str, agent: dict[str, Any], file: FileReport) -> None:
    actions = agent.get("actions")
    for number, action in enumerate(actions if isinstance(actions, list) else []):
        reference = action.get("file") if isinstance(action, dict) else None
        if not isinstance(reference, str):
            continue
        found = resolve(member, reference)
        if found is None or not package.bundle.has(found):
            file.fail(["actions", number, "file"], "missing-file", f"{reference} is not there")
            continue
        package.referenced.add(found)
        check_plugin(package, found)


def check_plugin(package: _Package, member: str) -> None:
    """Check the API plugin ``member`` of the package, and the files it names."""
    file = package.report.file(package.bundle.name(member))
    plugin = json_object(package.bundle, member, file)
    if plugin is None:
        return
    _versioned(schemas.API_PLUGIN, plugin.get("schema_version"), plugin, file)
    if isinstance(plugin.get("name_for_human"), str):
        package.names[f"{member} name_for_human"] = plugin["name_for_human"]
    for path, reference in _plugin_files(plugin):
        _named_file(package, member, reference, file, path)


def _plugin_files(plugin: dict[str, Any]) -> list[tuple[Path, str]]:
    """The files a plugin names: each runtime's OpenAPI description or MCP tool list, and
    each function's card template."""
    found: list[tuple[Path, str]] = []
    runtimes = plugin.get("runtimes")
    for number, runtime in enumerate(runtimes if isinstance(runtimes, list) else []):
        spec = runtime.get("spec") if isinstance(runtime, dict) else None
        if not isinstance(spec, dict):
            continue
        if isinstance(spec.get("url"), str):
            found.append((["runtimes", number, "spec", "url"], spec["url"]))
        tools = spec.get("mcp_tool_description")
        if isinstance(tools, dict) and isinstance(tools.get("file"), str):
            path: Path = ["runtimes", number, "spec", "mcp_tool_description", "file"]
            found.append((path, tools["file"]))
    functions = plugin.get("functions")
    for number, function in enumerate(functions if isinstance(functions, list) else []):
        template = _dig(function, "capabilities", "response_semantics", "static_template")
        if isinstance(template, dict) and isinstance(template.get("file"), str):
            path = ["functions", number, "capabilities", "response_semantics", "static_template"]
            found.append(([*path, "file"], template["file"]))
    return found


def _dig(value: Any, *keys: str) -> Any:
    for key in keys:
        value = value.get(key) if isinstance(value, dict) else None
    return value


def _agent_skills(package: _Package, member: str, agent: dict[str, Any], file: FileReport) -> None:
    listed = agent.get("agent_skills")
    found: list[skills.Skill] = []
    for number, entry in enumerate(listed if isinstance(listed, list) else []):
        folder = entry.get("folder") if isinstance(entry, dict) else None
        if not isinstance(folder, str):
            continue
        skill = _skill_folder(package, member, folder, file, ["agent_skills", number, "folder"])
        if skill is not None:
            found.append(skill)
    if found:
        skills.check_agent_total(found, file)


def _skill_folder(
    package: _Package, base: str, folder: str, file: FileReport, where: Path
) -> skills.Skill | None:
    """Check the skill folder ``folder`` that the file ``base`` names: None when it is not
    a folder of the package."""
    if "\\" in folder or ".." in folder.split("/") or folder.startswith("/"):
        file.fail(where, "skill-folder", "is relative, with forward slashes and no ..")
        return None
    found = resolve(base, folder)
    files = package.bundle.under(found) if found else {}
    if found is None or not files:
        file.fail(where, "skill-folder", f"{folder} is not a folder in the package")
        return None
    package.referenced.update(f"{found}/{member}" for member in files)
    return skills.check(
        package.bundle, found, package.report, named=posixpath.basename(found.rstrip("/"))
    )


def _package_skills(package: _Package, manifest: dict[str, Any]) -> None:
    """The app manifest's own skills (``agentSkills``, for Copilot Chat), checked as skills."""
    file = package.report.file(package.bundle.name(packages.APP_MANIFEST))
    listed = manifest.get("agentSkills")
    for number, entry in enumerate(listed if isinstance(listed, list) else []):
        folder = entry.get("folder") if isinstance(entry, dict) else None
        if isinstance(folder, str):
            where: Path = ["agentSkills", number, "folder"]
            _skill_folder(package, packages.APP_MANIFEST, folder, file, where)


def _other_files(package: _Package, manifest: dict[str, Any]) -> None:
    """The files an app manifest names besides its icons and agents: connectors' tool
    descriptions and localisation files."""
    connectors = manifest.get("agentConnectors")
    for connector in connectors if isinstance(connectors, list) else []:
        tools = _dig(connector, "toolSource", "remoteMcpServer", "mcpToolDescription")
        if isinstance(tools, dict) and isinstance(tools.get("file"), str):
            _app_file(package, tools["file"])
    localisation = manifest.get("localizationInfo")
    if isinstance(localisation, dict):
        if isinstance(localisation.get("defaultLanguageFile"), str):
            _app_file(package, localisation["defaultLanguageFile"])
        languages = localisation.get("additionalLanguages")
        for language in languages if isinstance(languages, list) else []:
            if isinstance(language, dict) and isinstance(language.get("file"), str):
                _app_file(package, language["file"])


def _app_file(package: _Package, reference: str) -> None:
    """A file the app manifest names, wherever in it."""
    file = package.report.file(package.bundle.name(packages.APP_MANIFEST))
    _named_file(package, packages.APP_MANIFEST, reference, file, [], "is named and ")


def _named_file(
    package: _Package, base: str, reference: str, file: FileReport, path: Path, said: str = ""
) -> None:
    """Note that the file ``base`` names another: a FAIL when it is not in the package, or
    is an address that cannot be, and nothing for any other address or a path that leaves
    the package."""
    found = resolve(base, reference)
    if found is None and _address(reference) is not None:
        return
    if found is not None and package.bundle.has(found):
        package.referenced.add(found)
        return
    file.fail(path, "missing-file", f"{reference} {said}is not in the package")


def _layout(package: _Package) -> None:
    """A zip holds only what its manifests name, and no hidden files; a folder's other
    files are only said, since a packager may leave them out."""
    bundle = package.bundle
    whole = package.report.file(bundle.shown)
    extra = sorted(set(bundle.files) | set(bundle.skipped))
    extra = [member for member in extra if member not in package.referenced]
    hidden = [member for member in extra if packages.hidden(member)]
    others = [member for member in extra if member not in hidden]
    if bundle.zipped:
        for member in hidden:
            package.report.file(bundle.name(member)).fail(
                [], "package-layout", "a hidden file has no place in a package"
            )
        if others:
            whole.warn([], "package-layout", f"holds files nothing names: {_listed(others)}")
        if bundle.size > MAX_PACKAGE:
            whole.warn([], "package-size", "is over 10 MB, the most Agents Toolkit packages")
    elif extra:
        whole.info(
            [], "package-layout", f"files nothing names, left out of a package: {_listed(extra)}"
        )


def _listed(members: list[str]) -> str:
    shown = ", ".join(members[:5])
    return shown if len(members) <= 5 else f"{shown} and {len(members) - 5} more"


def _numbers(version: str) -> tuple[int, int] | None:
    match = _VERSION.fullmatch(version)
    return (int(match.group(1)), int(match.group(2))) if match else None
