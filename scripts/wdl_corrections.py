"""Write Logic Apps' workflow definition schema, corrected, for the package to ship.

    python scripts/wdl_corrections.py            # write it
    python scripts/wdl_corrections.py --check    # exit 1 if the schema shipped is not this

Microsoft's schema is in third_party/logic-apps, as Microsoft publishes it under the MIT
licence, with that licence beside it. Each correction is written here, saying why, as a
JSON Patch; the corrected schema is written beside microsoft/logicapps/wdl.py, with
Microsoft's notice in its $comment, so the notice goes wherever the file does. The
LibreDevOpsHelpers PowerShell module ships the same file.
"""

from __future__ import annotations

import argparse
import json
import sys
from collections.abc import Iterator
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "src"))

from libre_devops_helpers.core import json_patch, json_schema  # noqa: E402
from libre_devops_helpers.microsoft.logicapps import wdl  # noqa: E402

ORIGINAL = ROOT / "third_party" / "logic-apps" / "workflowDefinitionSchema.json"
NOTICE = ROOT / "third_party" / "logic-apps" / "LICENSE"
SHIPPED = Path(wdl.__file__).parent / wdl.FILE
SOURCE = (
    "https://github.com/Azure/logicapps-migration-agent/blob/"
    "9138077cc6b104178aeab388aec2ba6ebadd1aa3/src/workflowSchema/workflowDefinitionSchema.json"
)
PUBLISHED = "https://schema.management.azure.com/providers/Microsoft.Logic/schemas/2016-06-01/workflowdefinition.json"

ACTION = "/properties/actions/additionalProperties"
FORMS = f"{ACTION}/allOf/2/oneOf"  # one for each type of action, in Microsoft's order
ACTIONS = {"$ref": "#/properties/actions"}
# The sign-in forms an HTTP call may take; every other action's sign-in refers to these.
SIGN_IN = f"{ACTION}/allOf/2/oneOf/0/properties/inputs/allOf/1/properties/authentication/oneOf"

MANAGED_IDENTITY = {
    "type": "object",
    "properties": {
        "type": {
            "type": "string",
            "enum": ["ManagedServiceIdentity"],
            "description": "The HTTP authentication type.",
        },
        "audience": {
            "type": "string",
            "description": "The resource the token is for, exactly as Entra ID knows it.",
        },
        "identity": {
            "type": "string",
            "description": "The resource ID of the user-assigned identity to sign in as; "
            "without it, the workflow's system-assigned identity.",
        },
    },
    "description": "The HTTP managed identity authentication.",
}

JAVASCRIPT = {
    "type": "object",
    "properties": {
        "type": {"enum": ["JavaScriptCode"]},
        "inputs": {
            "type": "object",
            "properties": {
                "code": {"type": "string", "description": "The JavaScript to run."},
                "explicitDependencies": {
                    "type": "object",
                    "properties": {
                        "actions": {
                            "type": "array",
                            "items": {"type": "string"},
                            "description": "The actions before it whose results it reads.",
                        },
                        "includeTrigger": {
                            "type": "boolean",
                            "description": "Whether it reads the trigger's results.",
                        },
                    },
                    "description": "What the code reads of the workflow.",
                },
            },
            "required": ["code"],
            "description": "The Execute JavaScript Code action input.",
        },
    },
}


def corrections(original: Any, notice: str) -> list[dict[str, Any]]:
    """The patch: the corrections written out, then each listed value in lower case too.
    ``notice`` is Microsoft's licence, which goes into the schema's $comment."""
    patch: list[dict[str, Any]] = [
        # Not Microsoft's file as published: say so, with Microsoft's notice, and drop the
        # $id that names Microsoft's.
        {"op": "remove", "path": "/$id"},
        {"op": "add", "path": "/$comment", "value": _comment(notice)},
        # Newer than the schema, and documented: a managed identity signs in, and an
        # action runs JavaScript.
        {"op": "add", "path": f"{SIGN_IN}/-", "value": MANAGED_IDENTITY},
        {"op": "add", "path": f"{FORMS}/-", "value": JAVASCRIPT},
        # Every action form names its own type (and the Expression forms their kind), so
        # the lists of every type and kind beside them only say a misspelt one twice, the
        # second time with types and kinds no action takes.
        {"op": "remove", "path": f"{ACTION}/allOf/1/properties/type/enum"},
        {"op": "remove", "path": f"{ACTION}/allOf/1/properties/kind/enum"},
        # The actions inside a Foreach (form 22), an If (23) and its else, a Switch's
        # cases and default (25) and an Until (26) point at the Switch's default branch, a
        # map holding actions, not a map of actions, so not one of them was checked; and a
        # Scope's (24) were looked for in inputs, where a Scope has none.
        {"op": "replace", "path": f"{FORMS}/22/properties/actions", "value": ACTIONS},
        {"op": "replace", "path": f"{FORMS}/23/properties/actions", "value": ACTIONS},
        {
            "op": "replace",
            "path": f"{FORMS}/23/definitions/IfElseProperty/properties/actions",
            "value": ACTIONS,
        },
        {"op": "remove", "path": f"{FORMS}/24/properties/inputs"},
        {"op": "add", "path": f"{FORMS}/24/properties/actions", "value": ACTIONS},
        {
            "op": "replace",
            "path": f"{FORMS}/25/properties/default/properties/actions",
            "value": ACTIONS,
        },
        {
            "op": "replace",
            "path": f"{FORMS}/25/definitions/FlowTemplateActionCaseBranch/properties/actions",
            "value": ACTIONS,
        },
        {"op": "replace", "path": f"{FORMS}/26/properties/actions", "value": ACTIONS},
        # Misspelt, so the batch trigger's input had no description.
        {
            "op": "move",
            "from": "/properties/triggers/additionalProperties/allOf/2/oneOf/3/properties/"
            "inputs/descripton",
            "path": "/properties/triggers/additionalProperties/allOf/2/oneOf/3/properties/"
            "inputs/description",
        },
    ]
    written = json_patch.apply(original, patch)
    return patch + list(_expressions(written, "", None)) + list(_lower_case(written, ""))


def _comment(notice: str) -> str:
    return (
        f"{wdl.NAME} (2016-06-01), the schema of {PUBLISHED}, as Microsoft publishes it "
        f"under the MIT licence ({SOURCE}), corrected: values in lower case too, expressions "
        "for numbers and true or false, managed identity sign-in, JavaScriptCode actions, "
        "and the actions inside loops, conditions, switches and scopes checked. The "
        "corrections are under the MIT licence too. Microsoft's notice:\n\n" + notice.strip()
    )


def _expressions(node: Any, pointer: str, holder: str | None) -> Iterator[dict[str, Any]]:
    """A change for each value that may only be a number or true or false: it may be an
    expression too (@parameters('retries')), which is text, as the schema already says of
    some (an Until's count). A form of a choice (anyOf) is left: it has text beside it."""
    if isinstance(node, list):
        for number, item in enumerate(node):
            yield from _expressions(item, f"{pointer}/{number}", holder)
        return
    if not isinstance(node, dict):
        return
    if holder not in _CHOICES and node.get("type") in ("integer", "number", "boolean"):
        yield {"op": "replace", "path": f"{pointer}/type", "value": [node["type"], "string"]}
    for key, value in node.items():
        place = f"{pointer}/{key.replace('~', '~0').replace('/', '~1')}"
        yield from _expressions(value, place, key)


_CHOICES = ("anyOf", "oneOf", "allOf", "not")


def _lower_case(node: Any, pointer: str) -> Iterator[dict[str, Any]]:
    """A change for each list of values in text (an enum) that some value is not lower
    case in: the runtime reads them in any case, and Microsoft's own examples write some
    in lower case (a retry policy's type none, a variable's type array)."""
    if isinstance(node, list):
        for number, item in enumerate(node):
            yield from _lower_case(item, f"{pointer}/{number}")
        return
    if not isinstance(node, dict):
        return
    for key, value in node.items():
        place = f"{pointer}/{key.replace('~', '~0').replace('/', '~1')}"
        if key == "enum" and isinstance(value, list) and all(isinstance(v, str) for v in value):
            lower = [v.lower() for v in value if v.lower() not in value]
            if lower:
                yield {"op": "replace", "path": place, "value": value + _unique(lower)}
        else:
            yield from _lower_case(value, place)


def _unique(values: list[str]) -> list[str]:
    seen: list[str] = []
    for value in values:
        if value not in seen:
            seen.append(value)
    return seen


def corrected(original: Any, notice: str) -> dict[str, Any]:
    """Microsoft's schema, corrected, with $schema and the $comment saying what it is
    first, so a person opening the file reads them before anything else."""
    document: dict[str, Any] = json_patch.apply(original, corrections(original, notice))
    first = {key: document.pop(key) for key in ("$schema", "$comment")}
    return first | document


def main() -> int:
    """Write the corrected schema, or with --check say whether the one shipped is current."""
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--check", action="store_true", help="only check the schema shipped")
    args = parser.parse_args()
    original = json.loads(ORIGINAL.read_text("utf-8"))
    notice = NOTICE.read_text("utf-8")
    document = corrected(original, notice)
    json_schema.Schema(document, wdl.NAME)  # it must be usable
    text = json.dumps(document, indent=2, ensure_ascii=False) + "\n"
    if args.check:
        current = SHIPPED.read_text("utf-8") if SHIPPED.exists() else ""
        if current != text:
            print(f"{SHIPPED.name} is not current: run just wdl", file=sys.stderr)
            return 1
        return 0
    SHIPPED.write_text(text, "utf-8")
    print(f"wrote {SHIPPED.name}: {len(corrections(original, notice))} corrections")
    return 0


if __name__ == "__main__":
    sys.exit(main())
