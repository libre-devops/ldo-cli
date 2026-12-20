"""Security Copilot agent manifests (YAML or JSON with a ``Descriptor``), checked offline.

Microsoft publishes no schema for these, so the rules are those its manifest reference and
samples state (learn.microsoft.com/en-us/copilot/security/developer/agent-manifest, updated
2026-06-04, and the pages beside it, read on 2026-12-20):

- the shape: ``Descriptor``, ``SkillGroups``, ``AgentDefinitions`` (one at most), with the
  keys each needs;
- names: a skillset's ``Descriptor.Name`` has none of ``/ , \\ ? # @`` (whitespace, which
  the reference forbids and a sample of Microsoft's has, is a WARN); a skill's and an
  agent's ``Name`` have no whitespace and no period;
- each ``Format`` and the settings it needs (``KQL`` its ``Target`` and one template source,
  Sentinel's workspace settings; ``MCP`` its four; ``LogicApp`` its workflow), templates
  80,000 characters at most;
- references (``FetchSkill``, ``ProcessSkill``, ``PromptSkill``, ``ChildSkills``) resolve:
  ``Skillset.Skill``, the skillset this one or one in ``RequiredSkillsets``, which names this
  manifest's own ``Descriptor.Name``;
- an interactive agent's prompt skill is an ``AGENT`` skill for ``InteractiveAgent`` with
  one input, ``UserRequest``;
- every ``{{Name}}`` in a skill's settings is one of its inputs, or a ``Descriptor.Settings``
  name asked at setup; one authentication scheme.

Where Microsoft writes a key two ways (``AGENT`` and ``Agent``, ``DefaultPeriodSeconds`` and
``DefaultPollPeriodSeconds``, ``OpenApiSpecUrl`` and ``OpenApiSpecURL``, ``ApiKey`` and
``APIKey``), either is taken and an INFO says which was found.
"""

from __future__ import annotations

import re
from collections.abc import Iterator
from dataclasses import dataclass, field
from typing import Any

from libre_devops_helpers.core.errors import InputError
from libre_devops_helpers.microsoft.copilot import packages, store
from libre_devops_helpers.microsoft.copilot.findings import FileReport, Path, Report
from libre_devops_helpers.microsoft.copilot.packages import Bundle

# Each format as the reference spells it, by its spelling in lower case.
FORMATS = {
    "api": "API",
    "gpt": "GPT",
    "agent": "AGENT",
    "kql": "KQL",
    "logicapp": "LogicApp",
    "mcp": "MCP",
}
# The spellings of a format that Microsoft writes, beside the reference's.
SPELLINGS = {"AGENT": ("AGENT", "Agent")}
TARGETS = ("Defender", "Sentinel", "SentinelDataLake", "LogAnalytics", "Kusto")
TARGET_SETTINGS = {
    "Sentinel": ("TenantId", "SubscriptionId", "ResourceGroupName", "WorkspaceName"),
    "Kusto": ("Cluster", "Database"),
}
MCP_SETTINGS = ("Endpoint", "UseStreamableHttp", "UsePluginAuth", "AllowedTools")
LOGIC_APP_SETTINGS = ("SubscriptionId", "ResourceGroup", "WorkflowName", "TriggerName")
TEMPLATE_SOURCES = ("Template", "TemplateUrl", "TemplateFile")
MODELS = ("gpt-4.1", "gpt-4o")
INTERFACES = ("Agent", "InteractiveAgent")
CONSTRAINTS = ("None", "Workspace", "Tenant")
AUTH_TYPES = (
    "None",
    "Basic",
    "ApiKey",
    "ServiceHttp",
    "OAuthAuthorizationCodeFlow",
    "OAuthClientCredentialsFlow",
    "OAuthPasswordGrantFlow",
    "AAD",
    "AADDelegated",
)
CADENCE = ("DefaultPeriodSeconds", "DefaultPollPeriodSeconds")
DEFINITION_KEYS = ("DisplayName", "Description", "Publisher", "Product")
TOP_LEVEL = ("Descriptor", "SkillGroups", "AgentDefinitions", "Settings", "WorkspaceId")
MAX_TEMPLATE = 80_000
INTERACTIVE_INPUT = "UserRequest"
_SKILLSET_REFUSED = re.compile(r"[/,\\?#@]")
_NAME = re.compile(r"[^\s.]+")
_PLACEHOLDER = re.compile(r"\{\{(.*?)\}\}", re.DOTALL)
_INPUT = re.compile(r"[A-Za-z_][A-Za-z0-9_]*")


@dataclass
class Manifest:
    """A manifest as read: its document, where findings about it go, its skillset name,
    the setting names asked at setup, its skills by name (each with its path, its group's
    format and the skill), and the skillsets its agent requires."""

    document: dict[str, Any]
    file: FileReport
    name: str = ""
    settings: set[str] = field(default_factory=set)
    skills: dict[str, tuple[Path, str, dict[str, Any]]] = field(default_factory=dict)
    required: list[str] = field(default_factory=list)
    # Skill groups whose skills are not listed (API, MCP): a child skill may be one of theirs.
    open_groups: bool = False


def check(bundle: Bundle, member: str, report: Report, *, store_rules: bool) -> Manifest | None:
    """Check the manifest ``member`` of ``bundle``; with ``store_rules``, the Security
    Store's too. The manifest as read, or None when it cannot be."""
    file = report.file(bundle.name(member))
    try:
        document = packages.load(member, bundle.text(member))
    except InputError as exc:
        file.fail([], "parse", str(exc))
        return None
    if not isinstance(document, dict) or not isinstance(document.get("Descriptor"), dict):
        file.fail([], "sc-shape", "a Security Copilot manifest is a map with a Descriptor")
        return None
    manifest = Manifest(document, file)
    _top_level(manifest)
    _descriptor(manifest)
    _required_skillsets(manifest)
    _skill_groups(manifest)
    _agent_definitions(manifest)
    _child_skills(manifest)
    _placeholders(manifest)
    if store_rules:
        store.security_copilot_rules(manifest.document, file, list(skills(manifest)))
    return manifest


def skills(manifest: Manifest) -> Iterator[tuple[Path, str, dict[str, Any]]]:
    """Each skill of the manifest: its path, its group's format and the skill."""
    yield from manifest.skills.values()


def _top_level(manifest: Manifest) -> None:
    for key in manifest.document:
        if key not in TOP_LEVEL:
            manifest.file.warn([key], "sc-shape", f"{key} is not a key a manifest has")
    for key in ("Settings", "WorkspaceId"):
        if key in manifest.document:
            manifest.file.info(
                [key],
                "sc-shape",
                f"{key} is in Microsoft's samples and not in its reference: what upload does "
                "with it is not documented",
            )


def _descriptor(manifest: Manifest) -> None:
    descriptor = manifest.document["Descriptor"]
    file, where = manifest.file, ["Descriptor"]
    name = descriptor.get("Name")
    if not isinstance(name, str) or not name:
        file.fail([*where, "Name"], "sc-name", "Descriptor needs a Name")
    elif _SKILLSET_REFUSED.search(name):
        file.fail([*where, "Name"], "sc-name", f"{name!r} has one of / , \\ ? # @")
    elif re.search(r"\s", name):
        file.warn(
            [*where, "Name"],
            "sc-name",
            f"{name!r} has whitespace: the reference forbids it, though one of Microsoft's "
            "samples has it",
        )
    manifest.name = name if isinstance(name, str) else ""
    if not _text(descriptor.get("Description")):
        file.fail([*where, "Description"], "sc-required", "Descriptor needs a Description")
    if not _text(descriptor.get("DisplayName")):
        file.warn(
            [*where, "DisplayName"],
            "sc-recommended",
            "has no DisplayName, which the portal finds agents by",
        )
    manifest.settings = _setting_names(descriptor.get("Settings"), [*where, "Settings"], file)
    _authentication(descriptor, file)


def _setting_names(settings: Any, where: Path, file: FileReport) -> set[str]:
    if settings is None:
        return set()
    if not isinstance(settings, list):
        file.fail(where, "sc-shape", "Settings is a list of settings")
        return set()
    names: set[str] = set()
    for number, setting in enumerate(settings):
        name = setting.get("Name") if isinstance(setting, dict) else None
        if not isinstance(name, str) or not name:
            file.fail([*where, number], "sc-required", "a setting needs a Name")
        else:
            names.add(name)
    return names


def _authentication(descriptor: dict[str, Any], file: FileReport) -> None:
    supported = descriptor.get("SupportedAuthTypes")
    where = ["Descriptor", "SupportedAuthTypes"]
    if isinstance(supported, list):
        if len(supported) > 1:
            file.fail(where, "sc-auth", "an agent has one authentication scheme, not several")
        for number, kind in enumerate(supported):
            _auth_type(kind, [*where, number], file)
    elif supported is not None:
        file.fail(where, "sc-shape", "SupportedAuthTypes is a list")
    authorization = descriptor.get("Authorization")
    if isinstance(authorization, dict):
        _auth_type(authorization.get("Type"), ["Descriptor", "Authorization", "Type"], file)


def _auth_type(kind: Any, where: Path, file: FileReport) -> None:
    if kind == "APIKey":
        file.info(where, "sc-spelling", "APIKey: Microsoft writes ApiKey too; either is taken")
    elif kind not in AUTH_TYPES:
        file.fail(where, "sc-auth", f"{kind!r} is not one of {', '.join(AUTH_TYPES)}")


def _required_skillsets(manifest: Manifest) -> None:
    for definition in _definitions(manifest.document):
        required = definition.get("RequiredSkillsets")
        if isinstance(required, list):
            manifest.required += [item for item in required if isinstance(item, str)]


def _definitions(document: dict[str, Any]) -> list[dict[str, Any]]:
    definitions = document.get("AgentDefinitions")
    if not isinstance(definitions, list):
        return []
    return [item for item in definitions if isinstance(item, dict)]


def _skill_groups(manifest: Manifest) -> None:
    groups = manifest.document.get("SkillGroups")
    if groups is None:
        return
    if not isinstance(groups, list):
        manifest.file.fail(["SkillGroups"], "sc-shape", "SkillGroups is a list of groups")
        return
    for number, group in enumerate(groups):
        where: Path = ["SkillGroups", number]
        if not isinstance(group, dict):
            manifest.file.fail(where, "sc-shape", "a skill group is a map")
            continue
        kind = _format(group.get("Format"), [*where, "Format"], manifest.file)
        if kind:
            _group(manifest, group, kind, where)


def _format(written: Any, where: Path, file: FileReport) -> str:
    """The format a group's ``Format`` names, as the reference spells it, or nothing."""
    kind = FORMATS.get(written.lower()) if isinstance(written, str) else None
    if kind is None:
        listed = ", ".join(FORMATS.values())
        file.fail(where, "sc-format", f"{written!r} is not one of {listed}")
        return ""
    if written != kind:
        spelt = SPELLINGS.get(kind, (kind,))
        if written in spelt:
            file.info(where, "sc-spelling", f"{written}: the reference writes {kind}")
        else:
            file.warn(where, "sc-spelling", f"{written}: Microsoft writes {' or '.join(spelt)}")
    return kind


def _group(manifest: Manifest, group: dict[str, Any], kind: str, where: Path) -> None:
    settings = _settings(group)
    if kind == "MCP":
        _need(settings, MCP_SETTINGS, [*where, "Settings"], manifest.file, "an MCP group")
        if settings.get("UsePluginAuth") is False and "TokenScope" not in settings:
            manifest.file.fail(
                [*where, "Settings"], "sc-settings", "with UsePluginAuth false, needs TokenScope"
            )
    if kind == "API":
        _spec_url(settings, [*where, "Settings"], manifest.file)
    if kind in ("API", "MCP"):
        manifest.open_groups = True
    listed = group.get("Skills")
    if not isinstance(listed, list) or not listed:
        if kind in ("GPT", "KQL", "AGENT"):
            manifest.file.fail([*where, "Skills"], "sc-required", f"a {kind} group needs Skills")
        return
    for number, skill in enumerate(listed):
        path: Path = [*where, "Skills", number]
        if isinstance(skill, dict):
            _skill(manifest, kind, settings, skill, path)
        else:
            manifest.file.fail(path, "sc-shape", "a skill is a map")


def _spec_url(settings: dict[str, Any], where: Path, file: FileReport) -> None:
    if "OpenApiSpecURL" in settings and "OpenApiSpecUrl" not in settings:
        file.info(
            [*where, "OpenApiSpecURL"],
            "sc-spelling",
            "OpenApiSpecURL: the reference writes OpenApiSpecUrl; either is taken",
        )
    elif "OpenApiSpecUrl" not in settings:
        file.fail(where, "sc-settings", "an API group needs OpenApiSpecUrl")


def _skill(
    manifest: Manifest, kind: str, group: dict[str, Any], skill: dict[str, Any], where: Path
) -> None:
    file = manifest.file
    name = skill.get("Name")
    if not isinstance(name, str) or not name:
        file.fail([*where, "Name"], "sc-name", "a skill needs a Name")
        name = ""
    elif not _NAME.fullmatch(name):
        file.fail([*where, "Name"], "sc-name", f"{name!r} has whitespace or a period")
    elif name in manifest.skills:
        file.fail([*where, "Name"], "sc-name", f"another skill is named {name} too")
    if name:
        manifest.skills[name] = (where, kind, skill)
    if not _text(skill.get("Description")):
        file.warn([*where, "Description"], "sc-recommended", "has no Description to route on")
    _inputs(skill.get("Inputs"), [*where, "Inputs"], file)
    settings = {**group, **_settings(skill)}
    if kind == "AGENT":
        _agent_skill(skill, settings, where, file)
    elif kind in ("KQL", "GPT"):
        _template(kind, settings, "PackageUrl" in group, [*where, "Settings"], file)
    elif kind == "LogicApp":
        _need(settings, LOGIC_APP_SETTINGS, [*where, "Settings"], file, "a LogicApp skill")


def _settings(skill: dict[str, Any]) -> dict[str, Any]:
    settings = skill.get("Settings")
    return settings if isinstance(settings, dict) else {}


def _inputs(inputs: Any, where: Path, file: FileReport) -> None:
    if inputs is None:
        return
    if not isinstance(inputs, list):
        file.fail(where, "sc-shape", "Inputs is a list of inputs")
        return
    for number, item in enumerate(inputs):
        name = item.get("Name") if isinstance(item, dict) else None
        if not isinstance(name, str) or not _INPUT.fullmatch(name):
            file.fail([*where, number, "Name"], "sc-name", "an input needs a Name, one word")


def input_names(skill: dict[str, Any]) -> list[str]:
    """The names of a skill's inputs."""
    inputs = skill.get("Inputs")
    if not isinstance(inputs, list):
        return []
    return [
        item["Name"]
        for item in inputs
        if isinstance(item, dict) and isinstance(item.get("Name"), str)
    ]


def _agent_skill(
    skill: dict[str, Any], settings: dict[str, Any], where: Path, file: FileReport
) -> None:
    if not _text(settings.get("Instructions")):
        file.fail([*where, "Settings", "Instructions"], "sc-settings", "needs Instructions")
    _length(settings.get("Instructions"), [*where, "Settings", "Instructions"], file)
    interfaces = skill.get("Interfaces")
    if interfaces is None:
        file.warn(
            [*where, "Interfaces"],
            "sc-recommended",
            "has no Interfaces, which the reference marks required for an AGENT skill",
        )
    elif not isinstance(interfaces, list) or any(item not in INTERFACES for item in interfaces):
        file.fail([*where, "Interfaces"], "sc-shape", "Interfaces lists Agent or InteractiveAgent")


def _template(
    kind: str, settings: dict[str, Any], packaged: bool, where: Path, file: FileReport
) -> None:
    sources = [key for key in TEMPLATE_SOURCES if key in settings]
    if len(sources) != 1:
        found = ", ".join(sources) or "none"
        file.fail(
            where,
            "sc-template",
            f"needs one of Template, TemplateUrl or TemplateFile (found {found})",
        )
    if "TemplateFile" in settings and not packaged:
        file.fail(where, "sc-template", "TemplateFile needs PackageUrl in its group's Settings")
    _length(settings.get("Template"), [*where, "Template"], file)
    if kind == "GPT":
        model = settings.get("ModelName")
        if model is None:
            file.fail([*where, "ModelName"], "sc-settings", "a GPT skill needs ModelName")
        elif model not in MODELS:
            file.warn(
                [*where, "ModelName"],
                "sc-settings",
                f"{model!r}: Microsoft's pages name {' and '.join(MODELS)}",
            )
        return
    _target(settings, where, file)


def _target(settings: dict[str, Any], where: Path, file: FileReport) -> None:
    target = settings.get("Target")
    if target not in TARGETS:
        file.fail([*where, "Target"], "sc-target", f"{target!r} is not one of {', '.join(TARGETS)}")
        return
    _need(settings, TARGET_SETTINGS.get(target, ()), where, file, f"a {target} KQL skill")


def _length(text: Any, where: Path, file: FileReport) -> None:
    if isinstance(text, str) and len(text) > MAX_TEMPLATE:
        file.fail(where, "sc-size", f"has {len(text):,} characters; the limit is 80,000")


def _need(
    settings: dict[str, Any], keys: tuple[str, ...], where: Path, file: FileReport, what: str
) -> None:
    missing = [key for key in keys if key not in settings]
    if missing:
        file.fail(where, "sc-settings", f"{what} needs {', '.join(missing)}")


def _agent_definitions(manifest: Manifest) -> None:
    file, definitions = manifest.file, manifest.document.get("AgentDefinitions")
    if definitions is None:
        file.info([], "sc-shape", "no AgentDefinitions: this uploads as a plugin, not an agent")
        return
    if not isinstance(definitions, list) or not definitions:
        file.fail(["AgentDefinitions"], "sc-shape", "AgentDefinitions is a list of one agent")
        return
    if len(definitions) > 1:
        file.fail(["AgentDefinitions"], "sc-shape", "a manifest has one AgentDefinition")
    for number, definition in enumerate(definitions):
        where: Path = ["AgentDefinitions", number]
        if isinstance(definition, dict):
            _definition(manifest, definition, where)
        else:
            file.fail(where, "sc-shape", "an agent definition is a map")


def _definition(manifest: Manifest, definition: dict[str, Any], where: Path) -> None:
    file = manifest.file
    name = definition.get("Name")
    if not isinstance(name, str) or not _NAME.fullmatch(name):
        file.fail([*where, "Name"], "sc-name", "needs a Name with no whitespace and no period")
    for key in DEFINITION_KEYS:
        if not _text(definition.get(key)):
            file.fail([*where, key], "sc-required", f"an agent needs {key}")
    required = definition.get("RequiredSkillsets")
    if not isinstance(required, list):
        file.fail([*where, "RequiredSkillsets"], "sc-required", "an agent needs RequiredSkillsets")
    elif manifest.name and manifest.name not in required:
        file.fail(
            [*where, "RequiredSkillsets"],
            "sc-skillsets",
            f"does not name {manifest.name}, this manifest's own Descriptor.Name",
        )
    constraint = definition.get("AgentSingleInstanceConstraint")
    if constraint is not None and constraint not in CONSTRAINTS:
        file.fail(
            [*where, "AgentSingleInstanceConstraint"],
            "sc-shape",
            f"{constraint!r} is not one of {', '.join(CONSTRAINTS)}",
        )
    _triggers(manifest, definition.get("Triggers"), [*where, "Triggers"])
    _prompt_skill(manifest, definition, where)


def _triggers(manifest: Manifest, triggers: Any, where: Path) -> None:
    file = manifest.file
    if not isinstance(triggers, list) or not triggers:
        file.fail(where, "sc-required", "an agent needs at least one trigger")
        return
    for number, trigger in enumerate(triggers):
        at: Path = [*where, number]
        if not isinstance(trigger, dict):
            file.fail(at, "sc-shape", "a trigger is a map")
            continue
        name = trigger.get("Name")
        if not isinstance(name, str) or not name or re.search(r"\s", name):
            file.fail([*at, "Name"], "sc-name", "a trigger needs a Name with no whitespace")
        if "ProcessSkill" not in trigger:
            file.fail([*at, "ProcessSkill"], "sc-required", "a trigger needs a ProcessSkill")
        for key in ("FetchSkill", "ProcessSkill"):
            if key in trigger:
                resolve(manifest, trigger[key], [*at, key])
        _cadence(trigger, at, file)


def _cadence(trigger: dict[str, Any], where: Path, file: FileReport) -> None:
    found = [key for key in CADENCE if key in trigger]
    if len(found) > 1:
        file.warn(where, "sc-cadence", "has both DefaultPeriodSeconds and DefaultPollPeriodSeconds")
    for key in found:
        value = trigger[key]
        if isinstance(value, bool) or not isinstance(value, int) or value < 0:
            file.fail([*where, key], "sc-cadence", "is a whole number of seconds, 0 for off")
        elif key == "DefaultPollPeriodSeconds":
            file.info(
                [*where, key],
                "sc-spelling",
                "DefaultPollPeriodSeconds, as the portal's export writes it; the reference "
                "writes DefaultPeriodSeconds",
            )


def resolve(manifest: Manifest, reference: Any, where: Path) -> dict[str, Any] | None:
    """The skill a ``Skillset.Skill`` reference names, when it is this manifest's: a FAIL
    when it cannot be, and None for a skill of another skillset."""
    file = manifest.file
    if not isinstance(reference, str) or "." not in reference:
        file.fail(where, "sc-reference", f"{reference!r} is not Skillset.Skill")
        return None
    skillset, _, name = reference.rpartition(".")
    if skillset == manifest.name:
        found = manifest.skills.get(name)
        if found is None:
            file.fail(where, "sc-reference", f"{manifest.name} has no skill {name}")
            return None
        return found[2]
    if skillset not in manifest.required:
        file.fail(
            where,
            "sc-reference",
            f"{skillset} is neither this manifest's skillset nor in RequiredSkillsets",
        )
    return None


def _prompt_skill(manifest: Manifest, definition: dict[str, Any], where: Path) -> None:
    if "PromptSkill" not in definition:
        return
    at: Path = [*where, "PromptSkill"]
    skill = resolve(manifest, definition["PromptSkill"], at)
    if skill is None:
        return
    interfaces = skill.get("Interfaces")
    if not isinstance(interfaces, list) or "InteractiveAgent" not in interfaces:
        manifest.file.fail(
            at, "sc-interactive", "the prompt skill's Interfaces needs InteractiveAgent"
        )
    if input_names(skill) != [INTERACTIVE_INPUT]:
        manifest.file.fail(
            at, "sc-interactive", "the prompt skill has one input, named UserRequest"
        )


def _child_skills(manifest: Manifest) -> None:
    for where, kind, skill in list(manifest.skills.values()):
        children = skill.get("ChildSkills")
        if kind != "AGENT" or children is None:
            continue
        if not isinstance(children, list):
            manifest.file.fail([*where, "ChildSkills"], "sc-shape", "ChildSkills is a list")
            continue
        for number, child in enumerate(children):
            _child(manifest, child, [*where, "ChildSkills", number])


def _child(manifest: Manifest, child: Any, where: Path) -> None:
    if isinstance(child, str) and "." in child:
        resolve(manifest, child, where)
        return
    if not isinstance(child, str) or child in manifest.skills:
        return
    others = [name for name in manifest.required if name != manifest.name]
    if not others and not manifest.open_groups:
        manifest.file.fail(
            where,
            "sc-reference",
            f"{child} is not a skill here, and RequiredSkillsets names no other skillset",
        )


def _placeholders(manifest: Manifest) -> None:
    for where, _kind, skill in manifest.skills.values():
        allowed = set(input_names(skill)) | manifest.settings
        for path, text in _strings(_settings(skill), [*where, "Settings"]):
            for name in placeholders(text):
                _placeholder(manifest.file, name, allowed, path)


def _placeholder(file: FileReport, name: str, allowed: set[str], where: Path) -> None:
    if not _INPUT.fullmatch(name):
        file.fail(
            where,
            "sc-placeholder",
            f"{{{{{name}}}}} is not an input's name: render the manifest before checking it",
        )
    elif name not in allowed:
        file.fail(
            where,
            "sc-placeholder",
            f"{{{{{name}}}}} is neither an input of this skill nor a Descriptor setting",
        )


def placeholders(text: str) -> list[str]:
    """The names in a text's ``{{Name}}`` placeholders, in order, each once."""
    found: list[str] = []
    for match in _PLACEHOLDER.finditer(text):
        name = match.group(1).strip()
        if name not in found:
            found.append(name)
    return found


def _strings(value: Any, where: Path) -> Iterator[tuple[Path, str]]:
    if isinstance(value, str):
        yield where, value
    elif isinstance(value, dict):
        for key, item in value.items():
            yield from _strings(item, [*where, key])
    elif isinstance(value, list):
        for number, item in enumerate(value):
            yield from _strings(item, [*where, number])


def _text(value: Any) -> bool:
    return isinstance(value, str) and bool(value.strip())
