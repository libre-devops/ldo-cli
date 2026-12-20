"""Copilot agents to check: a Microsoft 365 Copilot app package that passes, the parts it is
made of, skill folders and Security Copilot manifests, written to a folder or a zip."""

import copy
import json
import struct
import zipfile
import zlib
from pathlib import Path

import yaml

APP_ID = "bbbbbbbb-0000-0000-0000-00000000000a"


def png(width: int, height: int, *, alpha: bool = True) -> bytes:
    """A PNG of ``width`` by ``height``: RGBA with ``alpha``, else RGB."""

    def chunk(kind: bytes, data: bytes) -> bytes:
        body = kind + data
        return struct.pack(">I", len(data)) + body + struct.pack(">I", zlib.crc32(body))

    colour_type = 6 if alpha else 2
    header = struct.pack(">IIBBBBB", width, height, 8, colour_type, 0, 0, 0)
    pixels = zlib.compress(b"\x00" * (width * (4 if alpha else 3) + 1) * height)
    return (
        b"\x89PNG\r\n\x1a\n" + chunk(b"IHDR", header) + chunk(b"IDAT", pixels) + chunk(b"IEND", b"")
    )


def manifest(manifest_version: str = "1.25", **extra) -> dict:
    """An app manifest of ``manifest_version`` that its schema takes, with one declarative
    agent."""
    document = {
        "$schema": f"https://developer.microsoft.com/json-schemas/teams/v{manifest_version}/"
        "MicrosoftTeams.schema.json",
        "manifestVersion": manifest_version,
        "version": "1.0.0",
        "id": APP_ID,
        "developer": {
            "name": "Libre DevOps",
            "websiteUrl": "https://example.com",
            "privacyUrl": "https://example.com/privacy",
            "termsOfUseUrl": "https://example.com/terms",
        },
        "icons": {"color": "color.png", "outline": "outline.png"},
        "name": {"short": "Hunt Author", "full": "Hunt Author for Defender XDR"},
        "description": {
            "short": "Writes hunting queries",
            "full": "Writes and explains advanced hunting queries for Defender XDR.",
        },
        "accentColor": "#FFFFFF",
        "copilotAgents": {"declarativeAgents": [{"id": "hunt", "file": "declarativeAgent.json"}]},
    }
    document.update(extra)
    return document


def agent(version: str = "v1.9", **extra) -> dict:
    """A declarative agent of ``version`` that its schema takes."""
    document = {
        "$schema": "https://developer.microsoft.com/json-schemas/copilot/declarative-agent/"
        f"{version}/schema.json",
        "version": version,
        "name": "Hunt Author",
        "description": "Writes hunting queries for Defender XDR.",
        "instructions": "Write KQL for Defender XDR advanced hunting. Explain each step.",
        "conversation_starters": [
            {"title": "Failed sign-ins", "text": "Write a hunt for failed sign-ins"},
            {"title": "New services", "text": "Write a hunt for new services"},
            {"title": "Explain", "text": "Explain this query"},
        ],
        "capabilities": [{"name": "WebSearch", "sites": [{"url": "https://learn.microsoft.com"}]}],
    }
    document.update(extra)
    return document


def plugin(**extra) -> dict:
    """An API plugin 2.4 with one function, its OpenAPI description beside it."""
    document = {
        "$schema": "https://developer.microsoft.com/json-schemas/copilot/plugin/v2.4/schema.json",
        "schema_version": "v2.4",
        "name_for_human": "Hunt Author",
        "namespace": "hunts",
        "description_for_human": "Reads saved hunts.",
        "functions": [{"name": "listHunts", "description": "Lists the saved hunts."}],
        "runtimes": [
            {
                "type": "OpenApi",
                "auth": {"type": "None"},
                "spec": {"url": "openapi.yaml"},
                "run_for_functions": ["listHunts"],
            }
        ],
    }
    document.update(extra)
    return document


def skill_md(name: str = "write-hunts", description: str = "Writes hunts.", **extra) -> str:
    """A SKILL.md with front matter ``name``, ``description`` and ``extra``."""
    matter = {"name": name, "description": description, **extra}
    return f"---\n{yaml.safe_dump(matter, sort_keys=False)}---\n\n# Writing hunts\n\nStart here.\n"


def package_files(**changes) -> dict[str, bytes | str | dict]:
    """The files of an app package that passes, by path: ``changes`` replaces or adds a
    file (by its path with ``/`` written ``__``), and None leaves one out."""
    files: dict[str, bytes | str | dict] = {
        "manifest.json": manifest(),
        "declarativeAgent.json": agent(),
        "color.png": png(192, 192),
        "outline.png": png(32, 32),
    }
    for name, content in changes.items():
        path = name.replace("__", "/")
        if content is None:
            files.pop(path, None)
        else:
            files[path] = content
    return files


def _bytes(content: bytes | str | dict) -> bytes:
    if isinstance(content, bytes):
        return content
    if isinstance(content, dict):
        return json.dumps(content, indent=2).encode()
    return content.encode()


def write_folder(folder: Path, files: dict[str, bytes | str | dict]) -> Path:
    """``files`` written under ``folder``, made if need be."""
    for name, content in files.items():
        path = folder / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(_bytes(content))
    return folder


def write_zip(path: Path, files: dict[str, bytes | str | dict]) -> Path:
    """``files`` zipped at ``path``."""
    path.parent.mkdir(parents=True, exist_ok=True)
    with zipfile.ZipFile(path, "w") as archive:
        for name, content in files.items():
            archive.writestr(name, _bytes(content))
    return path


SECURITY_COPILOT = {
    "Descriptor": {
        "Name": "LDO.TriageAgent",
        "DisplayName": "Triage Agent",
        "Description": "Triages incidents from the incident queue.",
        "Settings": [
            {"Name": "TenantId", "Label": "Tenant"},
            {"Name": "SubscriptionId", "Label": "Subscription"},
            {"Name": "ResourceGroupName", "Label": "Resource group"},
            {"Name": "WorkspaceName", "Label": "Workspace"},
        ],
    },
    "SkillGroups": [
        {
            "Format": "AGENT",
            "Skills": [
                {
                    "Name": "TriageAgent",
                    "Description": "Triages one incident.",
                    "Interfaces": ["Agent"],
                    "Inputs": [{"Name": "IncidentId", "Description": "The incident to triage."}],
                    "Settings": {"Instructions": "Read the incident, then say what it is."},
                    "ChildSkills": ["RecentSignIns"],
                }
            ],
        },
        {
            "Format": "KQL",
            "Skills": [
                {
                    "Name": "RecentSignIns",
                    "Description": "Sign-ins for an account in a window.",
                    "Inputs": [
                        {"Name": "Account", "Description": "The account's UPN."},
                        {"Name": "Lookback", "Description": "How far back, such as 1d."},
                    ],
                    "Settings": {
                        "Target": "Sentinel",
                        "TenantId": "{{TenantId}}",
                        "SubscriptionId": "{{SubscriptionId}}",
                        "ResourceGroupName": "{{ResourceGroupName}}",
                        "WorkspaceName": "{{WorkspaceName}}",
                        "Template": "SigninLogs\n"
                        "| where TimeGenerated > ago({{Lookback}})\n"
                        "| where UserPrincipalName =~ '{{Account}}'\n"
                        "| project TimeGenerated, UserPrincipalName, ResultType",
                    },
                }
            ],
        },
    ],
    "AgentDefinitions": [
        {
            "Name": "TriageAgent",
            "DisplayName": "Triage Agent",
            "Description": "Triages incidents from the incident queue.",
            "Publisher": "Libre DevOps",
            "Product": "Triage",
            "RequiredSkillsets": ["LDO.TriageAgent"],
            "AgentSingleInstanceConstraint": "Workspace",
            "Triggers": [
                {
                    "Name": "Default",
                    "DefaultPeriodSeconds": 0,
                    "ProcessSkill": "LDO.TriageAgent.TriageAgent",
                }
            ],
        }
    ],
}


def security_copilot(**top) -> dict:
    """A Security Copilot manifest that passes, with ``top`` replacing top-level keys."""
    document = copy.deepcopy(SECURITY_COPILOT)
    document.update(top)
    return document


def write_yaml(path: Path, document: dict) -> Path:
    """``document`` written as YAML at ``path``."""
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(yaml.safe_dump(document, sort_keys=False), "utf-8")
    return path


STORE_PACKAGE_MANIFEST = (
    "manifest:\n"
    "  - id: triage-agent\n"
    "    description: Triages incidents.\n"
    "    type: CopilotAgent\n"
    "schema:\n"
    '  version: "1.0.0"\n'
)
