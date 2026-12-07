"""Write Defender XDR's table schemas, as advanced hunting has them, for the package to ship.

    python scripts/defender_tables.py            # write them
    python scripts/defender_tables.py --check    # exit 1 if the tables shipped are not these

Microsoft's schemas are in third_party/azure-sentinel/tables, as Microsoft publishes them under
the MIT licence, with that licence beside them. They describe the tables as a Log Analytics
workspace holds them; each change made to them is written here, saying why. The result is
written beside microsoft/detections/tables.py, with Microsoft's notice in its $comment, so the
notice goes wherever the file does.
"""

from __future__ import annotations

import argparse
import json
import sys
import textwrap
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "src"))

from libre_devops_helpers.microsoft.detections import tables  # noqa: E402

ORIGINALS = ROOT / "third_party" / "azure-sentinel" / "tables"
NOTICE = ROOT / "third_party" / "azure-sentinel" / "LICENSE"
SHIPPED = Path(tables.__file__).parent / tables.FILE
COMMIT = "ff2c079ec4c52c451db7b8bdb15f0066f7e4663a"
SOURCE = (
    f"https://github.com/Azure/Azure-Sentinel/tree/{COMMIT}"
    "/.script/tests/KqlvalidationsTests/CustomTables"
)

# The columns a Log Analytics workspace adds to every table it holds. Defender XDR's own
# tables do not have them: a row's time there is Timestamp, and a rule reading TimeGenerated
# runs only where Sentinel keeps a copy of the table.
LOG_ANALYTICS = frozenset(
    {
        "TenantId",
        "Type",
        "SourceSystem",
        "TimeGenerated",
        "_BilledSize",
        "_IsBillable",
        "_ResourceId",
        "_SubscriptionId",
    }
)
# Columns given twice, in two spellings: the one Defender's documentation does not use goes.
SPELLINGS = {"IdentityInfo": frozenset({"AccountUPN"})}
# The files name types as Log Analytics and .NET spell them, in any case.
TYPES = {
    "bool": "bool",
    "boolean": "bool",
    "datetime": "datetime",
    "decimal": "decimal",
    "double": "real",
    "dynamic": "dynamic",
    "guid": "guid",
    "int": "int",
    "long": "long",
    "object": "dynamic",
    "real": "real",
    "string": "string",
    "timespan": "timespan",
}


def table(original: dict[str, Any]) -> tuple[str, dict[str, str]]:
    """One of Microsoft's files as advanced hunting has the table: its name, and its columns
    in Microsoft's order with their Kusto types."""
    name = original["Name"]
    dropped = LOG_ANALYTICS | SPELLINGS.get(name, frozenset())
    columns: dict[str, str] = {}
    for column in original["Properties"]:
        # Most files write Name and Type; a few write name and type.
        column_name = column.get("Name", column.get("name"))
        kind = column.get("Type", column.get("type"))
        if column_name in dropped:
            continue
        if kind.lower() not in TYPES:
            raise SystemExit(f"{name}.{column_name}: the type {kind!r} is not one this knows")
        if column_name.lower() in {known.lower() for known in columns}:
            raise SystemExit(f"{name}: {column_name} is given twice; settle it in SPELLINGS")
        columns[column_name] = TYPES[kind.lower()]
    return name, columns


def document(originals: list[dict[str, Any]], notice: str) -> dict[str, Any]:
    """The file to ship: what it is and Microsoft's notice first, then the tables by name."""
    found = dict(sorted(table(original) for original in originals))
    comment = (
        "Defender XDR's advanced hunting tables, from the table schemas Microsoft publishes "
        f"under the MIT licence for testing Sentinel's KQL ({SOURCE}), without the columns a "
        "Log Analytics workspace adds to every table or IdentityInfo's AccountUPN, which "
        "repeats its AccountUpn, and with each type spelt as Kusto spells it. The changes are "
        "under the MIT licence too. Microsoft's notice:\n\n" + textwrap.dedent(notice).strip()
    )
    return {"$comment": comment, "source": SOURCE, "tables": found}


def main() -> int:
    """Write the tables, or with --check say whether the ones shipped are current."""
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--check", action="store_true", help="only check the tables shipped")
    args = parser.parse_args()
    originals = [
        json.loads(path.read_text("utf-8-sig")) for path in sorted(ORIGINALS.glob("*.json"))
    ]
    shipped = document(originals, NOTICE.read_text("utf-8"))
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
