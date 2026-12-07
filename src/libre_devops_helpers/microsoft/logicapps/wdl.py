"""Logic Apps' own JSON Schema of a workflow definition, corrected for what the runtime
takes, to check definitions against.

Microsoft publishes the schema of the Workflow Definition Language (2016-06-01) under the
MIT licence, in Azure/logicapps-migration-agent. This package carries it corrected
(``workflow-definition.schema.json``, written by ``scripts/wdl_corrections.py`` from
Microsoft's file in ``third_party/logic-apps``), with Microsoft's notice in its
``$comment``. The corrections:

- a value the schema lists (an action's type, a retry policy's, a variable's ...) is taken
  in lower case too, as Microsoft's own examples write some of them;
- a number, or true or false, may be an expression (``@parameters('retries')``), as the
  schema already allows of some;
- an HTTP sign-in may be a managed identity (``ManagedServiceIdentity``), and an action may
  run JavaScript (``JavaScriptCode``), both newer than the schema;
- the actions inside a loop, a condition, a switch and a scope are checked as actions,
  where the schema checked none of them;
- an action's type is checked by the form for it alone, so a misspelt type is named once,
  with the type meant;
- a key the schema misspells (``descripton``) is put right.

Public API::

    from libre_devops_helpers.microsoft.logicapps import wdl

    problems = wdl.schema().check(definition)
    text = wdl.text()  # the file, to give an editor
"""

from __future__ import annotations

import functools
import json
from importlib import resources
from typing import Any

from libre_devops_helpers.core import json_schema

NAME = "Logic Apps' workflow definition schema"
FILE = "workflow-definition.schema.json"


def text() -> str:
    """The corrected schema, as the package carries it."""
    return resources.files(__package__).joinpath(FILE).read_text("utf-8")


def document() -> Any:
    """The corrected schema, as JSON reads it."""
    return json.loads(text())


@functools.cache
def schema() -> json_schema.Schema:
    """The corrected schema, to check definitions with; read once."""
    return json_schema.Schema(document(), NAME)
