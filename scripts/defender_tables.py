"""Write Defender XDR's table schemas, as advanced hunting has them, for the package to ship.

    python scripts/defender_tables.py            # write them
    python scripts/defender_tables.py --check    # exit 1 if the tables shipped are not these
    python scripts/defender_tables.py --read     # read Microsoft's reference again, then write

Microsoft's reference for advanced hunting gives each table a page that lists its columns and
their types. ``--read`` takes those names and types, and nothing else of the pages, into
third_party/microsoft-learn/advanced-hunting-tables.json, as the pages write them: it is the
one step that needs the network. Each change made to what the pages say is written here,
saying why, and the result is written beside microsoft/detections/tables.py.
"""

from __future__ import annotations

import argparse
import json
import re
import sys
import time
from collections.abc import Callable, Iterator, Mapping
from datetime import UTC, date, datetime
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "src"))

from libre_devops_helpers.core.http import ApiClient  # noqa: E402
from libre_devops_helpers.microsoft.detections import tables  # noqa: E402

LISTED = ROOT / "third_party" / "microsoft-learn" / "advanced-hunting-tables.json"
SHIPPED = Path(tables.__file__).parent / tables.FILE
HOST = "https://learn.microsoft.com"
FOLDER = "/en-us/defender-xdr/"
INDEX = "advanced-hunting-schema-tables"
SOURCE = HOST + FOLDER + INDEX
# Microsoft Learn answers with a page's markdown when asked for it.
MARKDOWN = {"Accept": "text/markdown"}
# Seconds between pages: one reader has no need to hurry Microsoft's servers.
PAUSE = 0.3

# The pages are written by hand, and name a type in more ways than Kusto does.
TYPES = {
    "bool": "bool",
    "boolean": "bool",
    "datetime": "datetime",
    "decimal": "decimal",
    "double": "real",
    "dynamic": "dynamic",
    # Kusto has no such type: a value that is one of a set of names is read as text.
    "enum": "string",
    "guid": "guid",
    "int": "int",
    "integer": "int",
    "long": "long",
    # Any Kusto column can be empty, so this says no more than bool does.
    "nullable bool": "bool",
    "object": "dynamic",
    "real": "real",
    "string": "string",
    "timespan": "timespan",
}

# Columns Microsoft spells two ways: its advanced hunting reference one way, and its
# reference for the copy of the table a Log Analytics workspace keeps
# (learn.microsoft.com/azure/azure-monitor/reference/tables) the other. Kusto tells the two
# apart and only a tenant can say which Defender has, so a table is given both: a rule
# written with either is not refused here for something Microsoft itself writes. The key is
# the advanced hunting reference's spelling. IdentityInfo's AccountUpn is not here: the
# workspace's IdentityInfo, with its AccountUPN, is Sentinel's own table and not a copy.
ALSO_SPELT: dict[str, dict[str, str]] = {
    "AgentsInfo": {
        "EntraAgentId": "EntraAgentID",
        "EntraBlueprintId": "EntraBlueprintID",
        "ObservabilityId": "ObservabilityID",
    },
    "CampaignInfo": {"CampaignSubtype": "CampaignSubType"},
    "CloudAppEvents": {"Isp": "ISP"},
    "CloudAuditEvents": {"Isp": "ISP"},
    "CloudStorageAggregatedEvents": {"IpAddress": "IPAddress"},
    "FileMaliciousContentInfo": {"DocumentId": "DocumentID"},
    "IdentityLogonEvents": {"Isp": "ISP"},
    "MessageEvents": {"ThreadSubtype": "ThreadSubType"},
}

# Two columns of one table whose names differ only in their capitals. A page that lists such
# a pair has usually slipped, so each is looked at before it is let through: these are the
# pairs the page gives two meanings, which makes them two columns.
TWO_COLUMNS: dict[str, frozenset[str]] = {
    # LogonId is the logon session; LogonID is the person behind the process.
    "DeviceProcessEvents": frozenset({"LogonId", "LogonID"}),
}

_HEADED = ["Column name", "Data type"]
_LINK = re.compile(r"\[(?P<name>[A-Za-z]\w*)\]\((?P<page>advanced-hunting-[a-z0-9-]+-table)\)")
_HEADING = re.compile(r"^# (?P<name>\w+) ", re.MULTILINE)
_RULE = re.compile(r"\|\s*:?-{3,}")
# A column's name is in backticks, sometimes in bold, with spaces inside the backticks on a
# few pages and a mark after them on others (a star for a footnote, or Preview).
_COLUMN = re.compile(r"\**`\s*(?P<name>[A-Za-z_]\w*)\s*`\**(?:\s|\\?\*|\(Preview\))*")
_KIND = re.compile(r"`\s*(?P<kind>[A-Za-z][A-Za-z ]*?)\s*`")


def indexed(text: str) -> dict[str, str]:
    """The tables the reference's index names, each with the page that describes it."""
    found: dict[str, str] = {}
    for line in text.splitlines():
        link = _LINK.search(line) if line.startswith("|") else None
        if link is None:
            continue
        name, page = link.group("name"), link.group("page")
        if found.setdefault(name, page) != page:
            raise SystemExit(f"{name}: the index names two pages, {found[name]} and {page}")
    if not found:
        raise SystemExit("the index names no tables: has Microsoft changed how it is written?")
    return found


def columns(name: str, text: str) -> dict[str, str]:
    """The columns a table's page lists, in the page's order, each with its type as the page
    writes it. A row that cannot be read stops the script: none is passed over."""
    heading = _HEADING.search(text)
    if heading is None or heading.group("name") != name:
        raise SystemExit(f"{name}: its page is not headed with its name")
    found: dict[str, str] = {}
    for cells in _rows(text):
        column, kind = _listed(name, cells)
        if found.setdefault(column, kind) != kind:
            raise SystemExit(f"{name}: {column} is listed as {found[column]} and as {kind}")
    if not found:
        raise SystemExit(f"{name}: its page lists no columns")
    return found


def _rows(text: str) -> Iterator[list[str]]:
    """The cells of each row of the tables headed Column name and Data type. A page has
    other tables too (the values a column takes, say), which are not columns."""
    wanted = False
    for line in text.splitlines():
        if not line.startswith("|"):
            wanted = False
            continue
        cells = [cell.strip() for cell in line.strip().strip("|").split("|")]
        if cells[:2] == _HEADED:
            wanted = True
        elif wanted and not _RULE.match(line):
            yield cells


def _listed(table_name: str, cells: list[str]) -> tuple[str, str]:
    column = _COLUMN.fullmatch(cells[0])
    kind = _KIND.fullmatch(cells[1]) if len(cells) > 1 else None
    if column is None or kind is None:
        raise SystemExit(f"{table_name}: cannot read the row {' | '.join(cells[:2])!r}")
    return column.group("name"), kind.group("kind").lower()


def read(
    api: ApiClient, today: date, pause: Callable[[float], None] = time.sleep
) -> dict[str, Any]:
    """Microsoft's reference as it is now: every table its index names, with the columns
    that table's page lists and the day they were read."""
    found: dict[str, Any] = {}
    for name, page in sorted(indexed(_page(api, INDEX)).items()):
        pause(PAUSE)
        found[name] = {"page": page, "columns": columns(name, _page(api, page))}
    return {"source": SOURCE, "read": today.isoformat(), "tables": found}


def _page(api: ApiClient, page: str) -> str:
    text = api.get_text(FOLDER + page, headers=MARKDOWN)
    if text.lstrip().startswith("<"):
        raise SystemExit(f"{page}: Microsoft Learn sent a web page, not the page's markdown")
    return text


def table(name: str, listed: Mapping[str, str]) -> dict[str, str]:
    """A table as the package ships it: the columns its page lists, in the page's order,
    each with its Kusto type, and the second spelling of a column Microsoft writes two ways
    beside the first."""
    _no_slips(name, listed)
    also = _second_spellings(name, listed)
    found: dict[str, str] = {}
    for column, kind in listed.items():
        if kind not in TYPES:
            raise SystemExit(f"{name}.{column}: the type {kind!r} is not one this knows")
        found[column] = TYPES[kind]
        if column in also:
            found[also[column]] = TYPES[kind]
    return found


def _no_slips(name: str, listed: Mapping[str, str]) -> None:
    """Stop at two columns that differ only in their capitals, unless TWO_COLUMNS says the
    page means two."""
    meant = TWO_COLUMNS.get(name, frozenset())
    seen: dict[str, str] = {}
    for column in listed:
        first = seen.setdefault(column.lower(), column)
        if first != column and not {first, column} <= meant:
            raise SystemExit(
                f"{name}: {first} and {column} are both listed; if the page means two "
                "columns, say so in TWO_COLUMNS"
            )


def _second_spellings(name: str, listed: Mapping[str, str]) -> dict[str, str]:
    """ALSO_SPELT's entries for a table, each checked against its page, so that one the page
    has since settled is taken out and not left to rot."""
    also = ALSO_SPELT.get(name, {})
    for column, second in also.items():
        if column not in listed:
            raise SystemExit(f"{name}: {column} is in ALSO_SPELT, and its page does not list it")
        if second in listed:
            raise SystemExit(f"{name}: {second} is in ALSO_SPELT, and its page lists it now")
    return also


def document(listing: Mapping[str, Any]) -> dict[str, Any]:
    """The file to ship: what it is and where it is from first, then the tables by name."""
    listed = listing["tables"]
    unknown = sorted((set(ALSO_SPELT) | set(TWO_COLUMNS)) - set(listed))
    if unknown:
        raise SystemExit(f"{', '.join(unknown)}: named in this script, and not a table listed")
    found = {name: table(name, listed[name]["columns"]) for name in sorted(listed)}
    comment = (
        "Defender XDR's advanced hunting tables: the columns and types that Microsoft's "
        f"reference lists for each ({listing['source']}), as read on {listing['read']}, with "
        "each type spelt as Kusto spells it, and with the second spelling beside the first "
        "for the few columns that Microsoft's reference for a Log Analytics workspace's copy "
        "of the table spells another way. Made by scripts/defender_tables.py, which says why "
        "for each."
    )
    return {"$comment": comment, "source": listing["source"], "tables": found}


def main() -> int:
    """Write the tables, after reading Microsoft's reference again with --read, or with
    --check say whether the ones shipped are current."""
    parser = argparse.ArgumentParser(description=(__doc__ or "").splitlines()[0])
    how = parser.add_mutually_exclusive_group()
    how.add_argument("--check", action="store_true", help="only check the tables shipped")
    how.add_argument("--read", action="store_true", help="read Microsoft's reference first")
    args = parser.parse_args()
    if args.read:
        with ApiClient(HOST, None, name="Microsoft Learn") as api:
            listing = read(api, datetime.now(UTC).date())
        LISTED.write_text(json.dumps(listing, indent=2, ensure_ascii=False) + "\n", "utf-8")
        print(f"read {len(listing['tables'])} tables into {LISTED.name}")
    shipped = document(json.loads(LISTED.read_text("utf-8")))
    tables.parse_tables(shipped, tables.FILE)  # it must be usable
    text = json.dumps(shipped, indent=2, ensure_ascii=False) + "\n"
    if args.check:
        current = SHIPPED.read_text("utf-8") if SHIPPED.exists() else ""
        if current != text:
            print(f"{SHIPPED.name} is not current: run just defender-tables", file=sys.stderr)
            return 1
        return 0
    SHIPPED.write_text(text, "utf-8")
    print(f"wrote {SHIPPED.name}: {len(shipped['tables'])} tables")
    return 0


if __name__ == "__main__":
    sys.exit(main())
