"""A made-up Terraform module on disk, and stand-ins for the tools run on it: terraform fmt
and its provider schema, terraform-docs and tfpolicy, found on a fake PATH only when a test
says they are there."""

import json
import re
import subprocess
from pathlib import Path
from typing import Any

from fakes import tfpolicy
from fakes.shared_cases import document

VARIABLES = """\
# The region, as Azure names it.
variable "location" {
  type        = string
  description = <<-EOT
  Where it goes.
}
  EOT
}

variable "name" {
  type = string
}

variable "Environment" {
  type    = string
  default = "${upper("dev")}"
}
"""

OUTPUTS = """\
output "id" {
  value = azurerm_resource_group.this.id
}

output "fqdn" {
  value = { for name, host in var.hosts : name => "${host}.example.test" }
}
"""

HEADER = "# A module\n\nWhat it makes.\n"
README = "# Old title\n\n<!-- BEGIN_TF_DOCS -->\nold tables\n<!-- END_TF_DOCS -->\n"
GENERATED = "<!-- BEGIN_TF_DOCS -->\n## Inputs\n<!-- END_TF_DOCS -->\n"
# What the terraform fmt here cannot read, though it splits into attributes and blocks.
REFUSED = "= ="
# What terraform says, in a box, when asked for the schema of a folder it has not initialised.
NOT_INITIALISED = (
    "\x1b[31m╷\x1b[0m\n"
    "\x1b[31m│\x1b[0m \x1b[1m\x1b[31mError: \x1b[0m"
    "\x1b[1mInconsistent dependency lock file\x1b[0m\n"
    "\x1b[31m│\x1b[0m To make the initial dependency selections, run:\n"
    "\x1b[31m│\x1b[0m   terraform init\n"
    "\x1b[31m╵\x1b[0m\n"
)


# The shared cases of the coverage check: a provider schema, and modules held against it.
COVERAGE = document("terraform-coverage")
COVERAGE_SCHEMA = json.dumps(COVERAGE["schema"])
EXAMPLE = "registry.terraform.io/hashicorp/example"
PAUSE = "registry.terraform.io/hashicorp/pause"
# What terraform init writes beside a module: the version of each provider it chose.
LOCK = f"""\
# This file is maintained automatically by "terraform init".
# Manual edits may be lost in future updates.

provider "{EXAMPLE}" {{
  version     = "1.2.3"
  constraints = ">= 1.0.0"
  hashes = [
    "h1:6hxW2mbiFxqoI6MyMn0vIDqFXpYHoIsA4UjS0pDe3Ko=",
  ]
}}

provider "{PAUSE}" {{
  version = "0.4.0"
  hashes = [
    "h1:Vb0nOYXoXo3zTHgzHXLkVUGTU6qZPhEDQ1rkJzZJt7c=",
  ]
}}
"""
# Where the terraform here keeps the schema of a folder it has initialised.
_SCHEMA_STORE = Path(".terraform") / "schema.json"


def coverage_case(name: str) -> dict[str, Any]:
    """The shared coverage case of this name."""
    (found,) = [case for case in COVERAGE["cases"] if case["name"] == name]
    return found


def write_case(folder: Path, case: dict[str, Any], *, initialised: bool = False) -> Path:
    """The module of a shared coverage ``case`` in ``folder``: its files, and its exclusions
    when it has them. With ``initialised``, as terraform init leaves it too: a lock file,
    and the schema of its providers where the terraform here finds it."""
    for name, text in case["files"].items():
        target = folder / name
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(text, encoding="utf-8")
    if case["exclusions"] is not None:
        (folder / ".schema-coverage.yaml").write_text(case["exclusions"], encoding="utf-8")
    if initialised:
        (folder / ".terraform.lock.hcl").write_text(LOCK, encoding="utf-8")
        (folder / _SCHEMA_STORE).parent.mkdir(exist_ok=True)
        (folder / _SCHEMA_STORE).write_text(COVERAGE_SCHEMA, encoding="utf-8")
    return folder


def write_module(folder: Path) -> Path:
    """A module in ``folder``, its variables and outputs out of order, with an example."""
    folder.mkdir(parents=True, exist_ok=True)
    (folder / "variables.tf").write_text(VARIABLES, encoding="utf-8")
    (folder / "outputs.tf").write_text(OUTPUTS, encoding="utf-8")
    (folder / "HEADER.md").write_text(HEADER, encoding="utf-8")
    (folder / "README.md").write_text(README, encoding="utf-8")
    example = folder / "examples" / "minimal"
    example.mkdir(parents=True)
    (example / "variables.tf").write_text('variable "b" {}\nvariable "a" {}\n', encoding="utf-8")
    (example / "HEADER.md").write_text("# The minimal example\n", encoding="utf-8")
    hidden = folder / ".terraform" / "modules" / "other"
    hidden.mkdir(parents=True)
    (hidden / "variables.tf").write_text('variable "z" {}\nvariable "y" {}\n', encoding="utf-8")
    return folder


class FakeTools:
    """``find`` stands in for find_program and ``run`` for subprocess.run: terraform fmt
    formats nothing, or with -list=false drops the blanks that end a line in the .tf files of
    the folder it is given; terraform-docs writes GENERATED between a README's markers, or with
    --output-check fails as the real one does when the README differs; terraform providers
    schema writes the schema of a folder ``write_case`` initialised, and fails as the real one
    does in any other; and tfpolicy is ``fakes.tfpolicy``."""

    def __init__(self, *present: str) -> None:
        self.present = set(present)
        self.calls: list[list[str]] = []
        self.formatted: list[str] = []

    def find(self, name: str) -> str | None:
        return f"/usr/bin/{name}" if name in self.present else None

    def run(self, cmd: list[str], **_) -> subprocess.CompletedProcess[str]:
        self.calls.append(list(cmd))
        tool, *args = cmd
        if tool.endswith("terraform-docs"):
            return self._docs(cmd, args)
        if tool.endswith("tfpolicy"):
            return tfpolicy.run(cmd)
        if "providers" in args:
            return self._schema(cmd, Path(args[0].removeprefix("-chdir=")))
        if "-list=false" in args:
            return self._fmt(cmd, Path(args[-1]))
        return subprocess.CompletedProcess(cmd, 0, "".join(f"{f}\n" for f in self.formatted), "")

    def _schema(self, cmd: list[str], folder: Path) -> subprocess.CompletedProcess[str]:
        store = folder / _SCHEMA_STORE
        if not store.is_file():
            return subprocess.CompletedProcess(cmd, 1, "", NOT_INITIALISED)
        return subprocess.CompletedProcess(cmd, 0, store.read_text(encoding="utf-8"), "")

    def _docs(self, cmd: list[str], args: list[str]) -> subprocess.CompletedProcess[str]:
        folder = Path(args[-1])
        name = args[args.index("--output-file") + 1] if "--output-file" in args else "README.md"
        readme = folder / name
        text = readme.read_text(encoding="utf-8")
        start = text.index("<!-- BEGIN_TF_DOCS -->")
        wanted = text[:start] + GENERATED
        if "--output-check" in args:
            if text != wanted:
                return subprocess.CompletedProcess(cmd, 1, "", f"Error: {readme} is out of date\n")
            return subprocess.CompletedProcess(cmd, 0, "", "")
        readme.write_text(wanted, encoding="utf-8")
        return subprocess.CompletedProcess(cmd, 0, f"{readme} updated successfully\n", "")

    def _fmt(self, cmd: list[str], folder: Path) -> subprocess.CompletedProcess[str]:
        """Fails, once it has formatted the rest, when a file holds what terraform cannot
        read (REFUSED), and passes over hidden files, as the real one does."""
        said = ""
        for file in sorted(folder.glob("**/*.tf" if "-recursive" in cmd else "*.tf")):
            text = file.read_bytes().decode("utf-8")
            if file.name.startswith("."):
                continue
            if REFUSED in text:
                said += f"\x1b[31mError: Invalid expression\x1b[0m on {file}\n"
                continue
            file.write_bytes(re.sub(r"[ \t]+(?=\r?\n)", "", text).encode("utf-8"))
        return subprocess.CompletedProcess(cmd, 2 if said else 0, "", said)
