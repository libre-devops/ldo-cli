"""Write the schemas of Microsoft Sentinel's tables, as a Log Analytics workspace has them, for
the package to ship.

    python scripts/sentinel_tables.py            # write them
    python scripts/sentinel_tables.py --check    # exit 1 if the tables shipped are not these
    python scripts/sentinel_tables.py --read     # read Microsoft's reference again, then write

Microsoft's Azure Monitor Logs reference gives each table a page that lists its columns and
their types. ``--read`` takes those names and types, and nothing else of the pages, for the
tables named in TABLES into third_party/microsoft-learn/sentinel-tables.json, as the pages
write them: it is the one step that needs the network. The result is written beside
microsoft/detections/tables.py.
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

LISTED = ROOT / "third_party" / "microsoft-learn" / "sentinel-tables.json"
SHIPPED = Path(tables.__file__).parent / tables.SENTINEL_FILE
HOST = "https://learn.microsoft.com"
FOLDER = "/en-us/azure/azure-monitor/reference/tables/"
SOURCE = HOST + "/en-us/azure/azure-monitor/reference/tables-index"
# Microsoft Learn answers with a page's markdown when asked for it.
MARKDOWN = {"Accept": "text/markdown"}
# Seconds between pages: one reader has no need to hurry Microsoft's servers.
PAUSE = 0.3
# What the reference's pages are, and may be used as: what was found when they were read.
LICENCE = (
    "Column names and types only, none of the pages' text. Each page names its source as "
    "github.com/MicrosoftDocs/azure-monitor-docs, which answered 404 on 2026-12-20, so its "
    "licence could not be read; Microsoft's public documentation repositories, such as "
    "MicrosoftDocs/azure-docs, are CC BY 4.0. Microsoft Learn's terms of use: "
    "https://learn.microsoft.com/en-us/legal/termsofuse"
)

# The tables the package ships: Microsoft Sentinel's own, and the Entra ID, Microsoft 365
# and Azure logs that Sentinel's analytics and agents read most. Each page is the table's
# name in lower case.
TABLES = (
    "AADNonInteractiveUserSignInLogs",
    "AADServicePrincipalSignInLogs",
    "AuditLogs",
    "AzureActivity",
    "BehaviorAnalytics",
    "IdentityInfo",
    "OfficeActivity",
    "SecurityAlert",
    "SecurityIncident",
    "SentinelHealth",
    "SigninLogs",
    "ThreatIntelIndicators",
    "Usage",
    "Watchlist",
    # Defender XDR's tables as its connector writes them into a workspace.
    "AlertEvidence",
    "AlertInfo",
    "CloudAppEvents",
    "DeviceEvents",
    "DeviceFileCertificateInfo",
    "DeviceFileEvents",
    "DeviceImageLoadEvents",
    "DeviceInfo",
    "DeviceLogonEvents",
    "DeviceNetworkEvents",
    "DeviceNetworkInfo",
    "DeviceProcessEvents",
    "DeviceRegistryEvents",
    "EmailAttachmentInfo",
    "EmailEvents",
    "EmailPostDeliveryEvents",
    "EmailUrlInfo",
    "IdentityDirectoryEvents",
    "IdentityLogonEvents",
    "IdentityQueryEvents",
    "UrlClickEvents",
)

# Two columns of one table whose names differ only in their capitals. A page that lists such
# a pair has usually slipped, so each is looked at before it is let through: these are the
# pairs the page gives two meanings, which makes them two columns.
TWO_COLUMNS: dict[str, frozenset[str]] = {}

_HEADED = ["Column", "Type"]
_HEADING = re.compile(
    r"^# Azure Monitor Logs reference - (?P<name>\w+)(?: - Azure Monitor)?\s*$", re.MULTILINE
)
_RULE = re.compile(r"\|\s*:?-{3,}")
# A column's name is plain, with each underscore escaped for markdown (\_BilledSize), and in
# backticks or bold on a few pages.
_COLUMN = re.compile(r"\**`?\s*(?P<name>[A-Za-z_][A-Za-z0-9_]*)\s*`?\**")
_KIND = re.compile(r"`?\s*(?P<kind>[A-Za-z]+)\s*`?")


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
    """The cells of each row of the tables headed Column and Type. A page has other tables
    too (the table's attributes), which are not columns."""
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
    column = _COLUMN.fullmatch(cells[0].replace("\\_", "_"))
    kind = _KIND.fullmatch(cells[1]) if len(cells) > 1 else None
    if column is None or kind is None:
        raise SystemExit(f"{table_name}: cannot read the row {' | '.join(cells[:2])!r}")
    return column.group("name"), kind.group("kind").lower()


def updated(text: str) -> str:
    """The day a page says it was last changed, from its front matter, or nothing."""
    found = re.search(r"^updated_at:\s*(\d{4}-\d{2}-\d{2})", text, re.MULTILINE)
    return found.group(1) if found else ""


def read(
    api: ApiClient, today: date, pause: Callable[[float], None] = time.sleep
) -> dict[str, Any]:
    """Microsoft's reference as it is now: every table in TABLES, with the columns its page
    lists, the day the page was last changed, and the day they were read."""
    found: dict[str, Any] = {}
    for number, name in enumerate(TABLES):
        if number:
            pause(PAUSE)
        page = name.lower()
        text = _page(api, page)
        found[name] = {"page": page, "updated": updated(text), "columns": columns(name, text)}
    return {"source": SOURCE, "read": today.isoformat(), "licence": LICENCE, "tables": found}


def _page(api: ApiClient, page: str) -> str:
    text = api.get_text(FOLDER + page, headers=MARKDOWN)
    if text.lstrip().startswith("<"):
        raise SystemExit(f"{page}: Microsoft Learn sent a web page, not the page's markdown")
    return text


def table(name: str, listed: Mapping[str, str]) -> dict[str, str]:
    """A table as the package ships it: the columns its page lists, in the page's order,
    each with its type. The reference writes types as Kusto spells them, so a type Kusto
    does not have stops the script rather than being guessed at."""
    _no_slips(name, listed)
    found: dict[str, str] = {}
    for column, kind in listed.items():
        if kind not in tables.TYPES:
            raise SystemExit(f"{name}.{column}: the type {kind!r} is not one Kusto has")
        found[column] = kind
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


def document(listing: Mapping[str, Any]) -> dict[str, Any]:
    """The file to ship: what it is and where it is from first, then the tables by name."""
    listed = listing["tables"]
    unknown = sorted(set(TWO_COLUMNS) - set(listed))
    if unknown:
        raise SystemExit(f"{', '.join(unknown)}: named in this script, and not a table listed")
    found = {name: table(name, listed[name]["columns"]) for name in sorted(listed)}
    comment = (
        "Microsoft Sentinel's tables, as a Log Analytics workspace has them: the columns and "
        "types that Microsoft's Azure Monitor Logs reference lists for each "
        f"({listing['source']}), as read on {listing['read']}, names and types only. Made by "
        "scripts/sentinel_tables.py."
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
    tables.parse_tables(shipped, tables.SENTINEL_FILE)  # it must be usable
    text = json.dumps(shipped, indent=2, ensure_ascii=False) + "\n"
    if args.check:
        current = SHIPPED.read_text("utf-8") if SHIPPED.exists() else ""
        if current != text:
            print(f"{SHIPPED.name} is not current: run just sentinel-tables", file=sys.stderr)
            return 1
        return 0
    SHIPPED.write_text(text, "utf-8")
    print(f"wrote {SHIPPED.name}: {len(shipped['tables'])} tables")
    return 0


if __name__ == "__main__":
    sys.exit(main())
