"""Terraform (and OpenTofu) modules, as files: their configuration read as far as sorting it
needs (``hcl``), and the command line tools run on them (``tools``): terraform or tofu to
format a module, terraform-docs for its README, and tfpolicy for its policies. Nothing here
signs in anywhere, plans or applies. Depends only on ``core``."""

from libre_devops_helpers.terraform.hcl import Piece, split
from libre_devops_helpers.terraform.tools import (
    FORMATTERS,
    TERRAFORM_DOCS_HINT,
    TERRAFORM_HINT,
    TFPOLICY_HINT,
    format_code,
    formatter,
    require_formatter,
    terraform_docs,
    tfpolicy,
)

__all__ = [
    "FORMATTERS",
    "TERRAFORM_DOCS_HINT",
    "TERRAFORM_HINT",
    "TFPOLICY_HINT",
    "Piece",
    "format_code",
    "formatter",
    "require_formatter",
    "split",
    "terraform_docs",
    "tfpolicy",
]
