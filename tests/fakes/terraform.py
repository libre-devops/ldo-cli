"""A made-up Terraform module on disk, and stand-ins for the tools run on it: terraform fmt,
terraform-docs and tfpolicy, found on a fake PATH only when a test says they are there."""

import re
import subprocess
from pathlib import Path

from fakes import tfpolicy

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
    """``find`` stands in for shutil.which and ``run`` for subprocess.run: terraform fmt
    formats nothing, or with -list=false drops the blanks that end a line in the .tf files of
    the folder it is given; terraform-docs writes GENERATED between a README's markers, or with
    --output-check fails as the real one does when the README differs; and tfpolicy is
    ``fakes.tfpolicy``."""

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
        if "-list=false" in args:
            return self._fmt(cmd, Path(args[-1]))
        return subprocess.CompletedProcess(cmd, 0, "".join(f"{f}\n" for f in self.formatted), "")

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
