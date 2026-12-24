"""Terraform policies about a made-up module and their tests, and a stand-in for tfpolicy that
judges them the way the real one does, with no provider and no network."""

import re
import subprocess
from pathlib import Path

from libre_devops_helpers.terraform.policy.reader import Block, Body, read

MODULE = "example.test/storage"
# What validate refuses, as the real one does an attribute no provider has.
NONSENSE = "meta.nonsense"


def policy(
    name="pinned",
    condition="meta.version != null",
    *,
    filter="",
    enforce=True,
    message='"Give the module a version."',
) -> str:
    """A policy on the module: at line 5 its condition, or at line 6 after a filter at 3."""
    lines = [f'module_policy "{MODULE}" "{name}" {{', '  enforcement_level = "advisory"']
    if filter:
        lines.append(f"  filter            = {filter}")
    if enforce:
        lines += ["", "  enforce {", f"    condition     = {condition}"]
        lines += [f"    error_message = {message}", "  }"]
    return "\n".join([*lines, "}", ""])


def mock(name: str, *settings: str, module: str = MODULE, **meta: str) -> str:
    """A module as the tests make it up: its ``settings`` as written, such as
    "expect_failure = true", and what ``meta`` holds, each value as written."""
    held = ", ".join(f"{key} = {value}" for key, value in meta.items())
    lines = [f'module "{module}" "{name}" {{', *(f"  {setting}" for setting in settings)]
    return "\n".join([*lines, f"  meta = {{ {held} }}", "}", ""])


def policytest(*mocks: str, targets: str = '"modules.policy.hcl"') -> str:
    """A test file of ``mocks``."""
    return "\n".join([f"policytest {{\n  targets = [{targets}]\n}}\n", *mocks])


GOOD = mock("versioned", version='"5.2.0"')
BAD = mock("unversioned", "expect_failure = true", version="null")


def write_policies(folder: Path, files: dict[str, str] | None = None) -> Path:
    """``files`` by their paths below ``folder``: when None, a policy whose tests prove it, in
    policies/ and tests/. Gives the folder."""
    if files is None:
        files = {
            "policies/modules.policy.hcl": policy(),
            "tests/modules.policytest.hcl": policytest(GOOD, BAD),
        }
    for name, text in files.items():
        path = folder / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(text.encode("utf-8"))
    return folder


def run(cmd: list[str], **_) -> subprocess.CompletedProcess[str]:
    """tfpolicy, for ``cmd``: 0 when the policies are valid, or every mock is judged as it
    expects, else 1. What came of it goes to stdout, a test's on the line after its name, and
    what is wrong to stderr, all of it in colour."""
    options = dict(option.split("=", 1) for option in cmd[2:])
    policies = _read(options["--policies"], ".policy.hcl")
    if cmd[1] == "validate":
        wrong = [f"{name} is not valid" for name, _body, text in policies if NONSENSE in text]
        return _done(cmd, ["Failure!" if wrong else "Success!"], wrong)
    judges = [block for _name, body, _text in policies for block in body.of("module_policy")]
    results: list[str] = []
    wrong = []
    for name, body, _text in _read(options["--tests"], ".policytest.hcl"):
        results.append(f" # {name}... running")
        before = len(wrong)
        for made_up in body.of("module"):
            as_expected = _as_expected(made_up, judges)
            results += [f"   # module.{made_up.labels[0]}...", _word(as_expected)]
            wrong += [] if as_expected else [f"{made_up.name} is not as expected"]
        results.append(f" # {name}... {_word(len(wrong) == before)}")
    return _done(cmd, results, wrong)


def _word(passed: bool) -> str:
    return "\x1b[32mpass\x1b[0m" if passed else "\x1b[31mfail\x1b[0m"


def _done(cmd: list[str], said: list[str], wrong: list[str]) -> subprocess.CompletedProcess[str]:
    out = "".join(f"{line}\n" for line in said)
    err = "".join(f"\x1b[31mError: {line}\x1b[0m\n" for line in wrong)
    return subprocess.CompletedProcess(cmd, int(bool(wrong)), out, err)


def _read(folder: str, ending: str) -> list[tuple[str, Body, str]]:
    texts = {
        path.name: path.read_text("utf-8-sig")
        for path in sorted(Path(folder).iterdir())
        if path.name.endswith(ending)
    }
    return [(name, read(text), text) for name, text in texts.items()]


def _as_expected(made_up: Block, judges: list[Block]) -> bool:
    """Whether a mock is judged as it says. When a policy fails it with a message that reads
    what the mock leaves out, that is an error of its own, whatever the mock expects."""
    held = dict(re.findall(r'(\w+)\s*=\s*("[^"]*"|\w+)', made_up.attributes["meta"].bare))
    failed = [
        judge for judge in judges if judge.labels[0] == made_up.labels[0] and _breaks(held, judge)
    ]
    messages = [
        enforce.attributes["error_message"].text
        for judge in failed
        for enforce in judge.of("enforce")
    ]
    if not set(re.findall(r"\$\{meta\.(\w+)", "".join(messages))) <= held.keys():
        return False
    expected = made_up.attributes.get("expect_failure")
    return bool(failed) == (expected is not None and expected.bare == "true")


def _breaks(held: dict[str, str], judge: Block) -> bool:
    """Whether a policy fails what a mock holds: one of its conditions does not hold, and its
    filter, if it has one, does."""
    if "filter" in judge.attributes and not _holds(judge.attributes["filter"].bare, held):
        return False
    conditions = [enforce.attributes["condition"].bare for enforce in judge.of("enforce")]
    return not all(_holds(condition, held) for condition in conditions)


def _holds(expression: str, held: dict[str, str]) -> bool:
    expression = expression.strip("( )")
    if expression in {"true", "false"}:
        return expression == "true"
    name, operator, value = expression.removeprefix("meta.").split(" ", 2)
    return (held.get(name, "null") == value) == (operator == "==")
