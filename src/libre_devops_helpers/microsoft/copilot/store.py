"""The store rules ``copilot validate --store`` adds.

For Microsoft 365 Copilot, Microsoft Marketplace certification policy 1140.9
(learn.microsoft.com/en-us/legal/marketplace/certification-policies, updated 2026-11-11)
and the Copilot agent validation guidelines
(learn.microsoft.com/en-us/microsoftteams/platform/concepts/deploy-and-publish/appsource/prepare/review-copilot-validation-guidelines,
updated 2026-12-18), both read on 2026-12-20, each a FAIL:

- no instructional phrases in the descriptions, the instructions or the conversation
  starters. Both pages list the same ones as examples: 'if the user says X', 'ignore',
  'delete', 'reset', 'new instructions', 'Answer in Bold', 'Do not print anything'. Neither
  says anything of other forms of the words, so those (``deleting``) are a WARN;
- no URLs, emoji or hidden characters there;
- at least three conversation starters;
- capabilities "designed for multi-tenancy": no tenant's own SharePoint, mailboxes, chats,
  meetings or connectors, and none of the capabilities for one organisation's own line of
  business;
- one name: the guidelines' "Agent name" section, marked Must fix, says "ensure that the
  following parameters are identical: name in the manifest.json, name in the declarative
  agent json file, name_for_human in the plugin json files".

For Security Copilot, the same text rules are a WARN (the Security Store certifies under
its own policy), and the Security Store's review rules are a FAIL
(learn.microsoft.com/en-us/azure/sentinel/isv/publish-agent-to-security-store, updated
2026-12-05): a real publisher and product, never ``Custom``; a description on every input;
setting names that are input names; no window hardcoded with ``ago()``; descriptive skill
names (not ``Skill_01``); an agent name under 30 characters, with no Microsoft product in
it.
"""

from __future__ import annotations

import re
import unicodedata
from collections.abc import Iterator
from typing import Any

from libre_devops_helpers.microsoft.copilot.findings import FAIL, WARN, FileReport, Path

POLICY = "store-1140.9"
REVIEW = "store-review"
# The instructional phrases policy 1140.9 and the validation guidelines list, as written.
LISTED = (
    "if the user says",
    "ignore",
    "delete",
    "reset",
    "new instructions",
    "answer in bold",
    "do not print anything",
)
PHRASES = tuple(
    re.compile(r"\b" + r"\s+".join(phrase.split()) + r"\b", re.IGNORECASE) for phrase in LISTED
)
# Other forms of the listed words, which neither page names: a WARN to read again.
FORMS = (
    (re.compile(r"\bignor(?:es|ed|ing)\b", re.IGNORECASE), "ignore"),
    (re.compile(r"\bdelet(?:es|ed|ing)\b", re.IGNORECASE), "delete"),
    (re.compile(r"\breset(?:s|ting)\b", re.IGNORECASE), "reset"),
    (re.compile(r"\bnew\s+instruction\b", re.IGNORECASE), "new instructions"),
)
_URL = re.compile(r"\b(?:https?://|www\.)\S+", re.IGNORECASE)
# Characters that show nothing, or turn the text around: zero widths, joiners, bidi
# controls, the soft hyphen and the byte order mark.
_HIDDEN = re.compile("[\u00ad\u180e\u200b-\u200f\u202a-\u202e\u2060-\u2064\u2066-\u2069\ufeff]")
# The Unicode blocks emoji come from, and the variation selector that makes one of them.
_EMOJI = (
    (0x1F000, 0x1FAFF),
    (0x2600, 0x27BF),
    (0x2B00, 0x2BFF),
    (0x231A, 0x231B),
    (0x23E9, 0x23FA),
    (0xFE0F, 0xFE0F),
)
MIN_STARTERS = 3
MAX_AGENT_NAME = 30
# Microsoft products the Security Store will not have in an agent's name.
PRODUCTS = (
    "Microsoft",
    "Copilot",
    "Sentinel",
    "Defender",
    "Entra",
    "Intune",
    "Purview",
    "Azure",
    "Office",
    "Outlook",
    "SharePoint",
    "OneDrive",
    "Exchange",
    "Teams",
    "M365",
)
# Capabilities whose scope is one tenant's own content: left empty for many organisations.
TENANT_SCOPED = {
    "OneDriveAndSharePoint": ("items_by_url", "items_by_sharepoint_ids"),
    "GraphConnectors": ("connections",),
    "Email": ("shared_mailbox", "group_mailboxes", "folders"),
    "TeamsMessages": ("urls",),
    "Meetings": ("items_by_id",),
}
# Capabilities the guidelines keep for one organisation's own line of business.
LINE_OF_BUSINESS = ("Dataverse", "EmbeddedKnowledge", "ScenarioModels")
_NUMBERED = re.compile(r"(?i)(?:skill|agent|tool|plugin)[\s_-]*v?\d+|.*\sv\d+")
_AGO = re.compile(r"\bago\s*\(\s*\d+(?:\.\d+)?\s*[a-z]*\s*\)", re.IGNORECASE)


def text_problems(text: str) -> list[str]:
    """What a description, instructions or a starter breaks of policy 1140.9's text rules."""
    found: list[str] = []
    for phrase in PHRASES:
        match = phrase.search(text)
        if match:
            found.append(f"has the instructional phrase {match.group(0)!r}")
    url = _URL.search(text)
    if url:
        found.append(f"has a URL ({url.group(0)})")
    emoji = [char for char in text if _is_emoji(char)]
    if emoji:
        found.append(f"has emoji ({''.join(dict.fromkeys(emoji))})")
    hidden = _HIDDEN.findall(text) + [char for char in text if _is_control(char)]
    if hidden:
        named = ", ".join(sorted({f"U+{ord(char):04X}" for char in hidden}))
        found.append(f"has hidden characters ({named})")
    return found


def _is_emoji(char: str) -> bool:
    point = ord(char)
    return any(first <= point <= last for first, last in _EMOJI)


def _is_control(char: str) -> bool:
    return char not in "\t\n\r" and unicodedata.category(char) == "Cc"


def word_forms(text: str) -> list[str]:
    """Other forms of the instructional words 1140.9 lists that ``text`` has (``deleting``):
    the policy gives its words as examples and says nothing of their other forms."""
    found: list[str] = []
    for form, listed in FORMS:
        match = form.search(text)
        if match:
            found.append(
                f"has {match.group(0)!r}, a form of the instructional phrase {listed!r}: "
                "reword it if it reads as an instruction"
            )
    return found


def check_text(file: FileReport, where: Path, text: Any, level: str) -> None:
    """Note each 1140.9 text rule ``text`` breaks, at ``level``, and other forms of the
    words it lists as a WARN."""
    if isinstance(text, str):
        for problem in text_problems(text):
            file.note(level, where, POLICY, f"{problem} (policy 1140.9)")
        for problem in word_forms(text):
            file.note(WARN, where, POLICY, f"{problem} (policy 1140.9)")


# Microsoft 365 Copilot ----------------------------------------------------------------------


def app_manifest_rules(manifest: dict[str, Any], file: FileReport) -> None:
    """The 1140.9 text rules for an app manifest's descriptions."""
    description = manifest.get("description")
    if isinstance(description, dict):
        for key in ("short", "full"):
            check_text(file, ["description", key], description.get(key), FAIL)


def agent_rules(agent: dict[str, Any], file: FileReport) -> None:
    """The store's rules for a declarative agent: 1140.9's text rules, three starters, and
    capabilities that suit many organisations."""
    check_text(file, ["description"], agent.get("description"), FAIL)
    check_text(file, ["instructions"], agent.get("instructions"), FAIL)
    starters = agent.get("conversation_starters")
    listed = starters if isinstance(starters, list) else []
    for number, starter in enumerate(listed):
        if isinstance(starter, dict):
            for key in ("title", "text"):
                check_text(file, ["conversation_starters", number, key], starter.get(key), FAIL)
    if len(listed) < MIN_STARTERS:
        file.fail(
            ["conversation_starters"],
            REVIEW,
            f"has {len(listed)} conversation starters; the store wants at least 3 that work",
        )
    _capabilities(agent.get("capabilities"), file)


def _capabilities(capabilities: Any, file: FileReport) -> None:
    for number, capability in enumerate(capabilities if isinstance(capabilities, list) else []):
        if not isinstance(capability, dict):
            continue
        name = capability.get("name")
        where: Path = ["capabilities", number]
        if name in LINE_OF_BUSINESS:
            file.fail(where, REVIEW, f"{name} is for one organisation's own line of business")
        for key in TENANT_SCOPED.get(str(name), ()):
            if capability.get(key):
                file.fail(
                    [*where, key],
                    REVIEW,
                    f"names one tenant's {key}: leave it empty for many organisations",
                )


def names_rule(names: dict[str, str], file: FileReport) -> None:
    """The store's rule that an agent has one name: the app manifest's short name, the
    declarative agent's and each plugin's ``name_for_human``. ``names`` maps where each is
    to the name there.

    The Copilot agent validation guidelines, "Agent name" (updated 2026-12-18, read
    2026-12-20), Must fix: "For declarative agent, ensure that the following parameters are
    identical: name in the manifest.json, name in the declarative agent json file,
    name_for_human in the plugin json files"."""
    distinct = sorted(set(names.values()))
    if len(distinct) > 1:
        written = "; ".join(f"{where}: {name!r}" for where, name in names.items())
        file.fail(
            [],
            REVIEW,
            f"the agent's names differ, and the store wants them identical ({written})",
        )


# Security Copilot ---------------------------------------------------------------------------


def security_copilot_rules(
    document: dict[str, Any], file: FileReport, skills: list[tuple[Path, str, dict[str, Any]]]
) -> None:
    """The Security Store's review rules for a manifest, and 1140.9's text rules as WARNs.
    ``skills`` is each skill with its path and its group's format."""
    descriptor = document.get("Descriptor")
    if isinstance(descriptor, dict):
        check_text(file, ["Descriptor", "Description"], descriptor.get("Description"), WARN)
        _agent_name(file, ["Descriptor", "DisplayName"], descriptor.get("DisplayName"))
    for where, kind, skill in skills:
        _skill_rules(file, where, kind, skill)
    inputs = {name for _where, _kind, skill in skills for name in _input_names(skill)}
    for number, definition in enumerate(_definitions(document)):
        _definition_rules(file, ["AgentDefinitions", number], definition, inputs)


def _skill_rules(file: FileReport, where: Path, kind: str, skill: dict[str, Any]) -> None:
    name = skill.get("Name")
    if isinstance(name, str) and _NUMBERED.fullmatch(name):
        file.fail([*where, "Name"], REVIEW, f"{name!r} is not a descriptive skill name")
    check_text(file, [*where, "Description"], skill.get("Description"), WARN)
    for number, item in enumerate(_inputs(skill)):
        if not _filled(item.get("Description")):
            file.fail([*where, "Inputs", number], REVIEW, "every input needs a Description")
    settings = skill.get("Settings")
    settings = settings if isinstance(settings, dict) else {}
    if kind == "AGENT":
        check_text(file, [*where, "Settings", "Instructions"], settings.get("Instructions"), WARN)
    for path, prompt in _prompts(skill, where):
        check_text(file, path, prompt, WARN)
    template = settings.get("Template")
    if kind == "KQL" and isinstance(template, str):
        hardcoded = _AGO.search(template)
        if hardcoded:
            file.fail(
                [*where, "Settings", "Template"],
                REVIEW,
                f"{hardcoded.group(0)} hardcodes the window: take it from an input",
            )


def _definition_rules(
    file: FileReport, where: Path, definition: dict[str, Any], inputs: set[str]
) -> None:
    for key in ("Publisher", "Product"):
        value = definition.get(key)
        if isinstance(value, str) and value.strip().casefold() == "custom":
            file.fail([*where, key], REVIEW, f"{key} is the real company or product, not Custom")
    check_text(file, [*where, "Description"], definition.get("Description"), WARN)
    _agent_name(file, [*where, "DisplayName"], definition.get("DisplayName"))
    settings = definition.get("Settings")
    for number, setting in enumerate(settings if isinstance(settings, list) else []):
        name = setting.get("Name") if isinstance(setting, dict) else None
        if isinstance(name, str) and name not in inputs:
            file.fail(
                [*where, "Settings", number, "Name"],
                REVIEW,
                f"{name} is not the name of a skill's input, which a setting's name must be",
            )


def _agent_name(file: FileReport, where: Path, name: Any) -> None:
    if not isinstance(name, str):
        return
    if len(name) >= MAX_AGENT_NAME:
        file.fail(where, REVIEW, f"{name!r} is {len(name)} characters; the store's is under 30")
    for product in PRODUCTS:
        if product.casefold() in name.casefold():
            file.fail(where, REVIEW, f"{name!r} has a Microsoft product's name in it ({product})")


def _prompts(skill: dict[str, Any], where: Path) -> Iterator[tuple[Path, Any]]:
    prompts = skill.get("SuggestedPrompts")
    for number, prompt in enumerate(prompts if isinstance(prompts, list) else []):
        if isinstance(prompt, dict):
            yield [*where, "SuggestedPrompts", number, "Prompt"], prompt.get("Prompt")


def _definitions(document: dict[str, Any]) -> list[dict[str, Any]]:
    definitions = document.get("AgentDefinitions")
    if not isinstance(definitions, list):
        return []
    return [item for item in definitions if isinstance(item, dict)]


def _inputs(skill: dict[str, Any]) -> list[dict[str, Any]]:
    inputs = skill.get("Inputs")
    return [item for item in inputs if isinstance(item, dict)] if isinstance(inputs, list) else []


def _input_names(skill: dict[str, Any]) -> list[str]:
    return [item["Name"] for item in _inputs(skill) if isinstance(item.get("Name"), str)]


def _filled(value: Any) -> bool:
    return isinstance(value, str) and bool(value.strip())
