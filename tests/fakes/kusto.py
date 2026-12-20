"""A fake Kusto emulator, and a small set of rules with their tests to run in it.

No KQL runs here: the fake keeps the rows loaded into it, and answers each query with a
function a test gives it, of the query and those rows. ``office_powershell`` stands in for
the rule ``write_suite`` writes, and ``rare_parents`` for the hunt ``write_hunts`` writes.
"""

import json
from collections.abc import Callable
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

from fakes.http import Reply, json_body

ENGINE = "http://localhost:8080"
VERSION = "2026.12.07.1625"
OFFICE = ("winword.exe", "excel.exe", "powerpnt.exe", "outlook.exe")
COLUMNS = ["Timestamp", "ReportId", "DeviceId", "DeviceName", "FileName", "ProcessCommandLine"]

Tables = dict[str, list[dict[str, Any]]]
Answer = Callable[[str, Tables], "tuple[list[str], list[list[Any]]] | Reply"]


def result(columns: list[str], rows: list[list[Any]]) -> Reply:
    """A v1 REST answer holding one table."""
    listed = [{"ColumnName": column, "DataType": "String"} for column in columns]
    return (200, {"Tables": [{"TableName": "Table_0", "Columns": listed, "Rows": rows}]})


def kusto_error(code: str, message: str, place: tuple[int, int] | None = None) -> Reply:
    """A 400 as Kusto sends one: the reason in the innermost innererror, and a syntax
    error's line and position only in its @message."""
    full = f"Semantic error: {code}: {message}"
    if place:
        full += f" [line:position={place[0]}:{place[1]}]"
    inner = {"code": code, "message": message, "@message": full, "@errorCode": code}
    outer = {
        "code": "General_BadRequest",
        "message": "Request is invalid and cannot be executed.",
        "@message": f"Request is invalid and cannot be processed: {full}",
        "innererror": inner,
    }
    return (400, {"error": outer})


def office_powershell(query: str, tables: Tables) -> tuple[list[str], list[list[Any]]]:
    """What the rule ``write_suite`` writes returns: PowerShell an Office application started."""
    rows = []
    for row in tables.get("DeviceProcessEvents", []):
        parent = str(row.get("InitiatingProcessFileName", "")).lower()
        if parent in OFFICE and row.get("FileName") == "powershell.exe":
            rows.append([row.get(column) for column in COLUMNS])
    return COLUMNS, rows


class FakeKusto:
    """Answers the emulator's REST API: management commands, which it records (and the rows
    ``.ingest inline`` loads, which it keeps), and queries, by ``answer``."""

    def __init__(self, answer: Answer = office_powershell) -> None:
        self.answer = answer
        self.commands: list[tuple[str, str]] = []
        self.queries: list[tuple[str, str]] = []
        self.tables: Tables = {}
        # A reply to give a command that starts with a key, instead of answering it.
        self.refuse: dict[str, Reply] = {}

    def __call__(self, request) -> Reply:
        path = urlsplit(request.url).path
        body = json_body(request)
        database, text = body["db"], body["csl"]
        if path == "/v1/rest/mgmt":
            return self._command(database, text)
        if path == "/v1/rest/query":
            self.queries.append((database, text))
            found = self.answer(text, self.tables)
            if isinstance(found, Exception) or not isinstance(found[0], list):
                return found  # an error, or a reply of the test's own
            return result(*found)
        raise AssertionError(f"unexpected request {request.url}")

    def _command(self, database: str, text: str) -> Reply:
        self.commands.append((database, text))
        for start, reply in self.refuse.items():
            if text.startswith(start):
                return reply
        if text == ".show version":
            return result(["BuildVersion", "ProductVersion"], [["1.0.9837", VERSION]])
        if text.startswith(".ingest inline into table "):
            head, _, data = text.partition(" <| ")
            table = head.split()[4]
            loaded = [json.loads(line) for line in data.splitlines()]
            self.tables.setdefault(table, []).extend(loaded)
        elif text.startswith(".clear table "):
            self.tables.pop(text.split()[2], None)
        return result(["Result"], [])


RULE = """\
# yaml-language-server: $schema=../../schema/custom-detection.schema.json
display_name: Office application spawns encoded PowerShell
frequency: PT1H
query: |
  DeviceProcessEvents
  | where InitiatingProcessFileName in~ ("winword.exe", "excel.exe")
  | where FileName == "powershell.exe"
  | project Timestamp, ReportId, DeviceId, DeviceName, FileName, ProcessCommandLine
alert:
  severity: high
  custom_details:
    CommandLine: ProcessCommandLine
  entity_mappings:
    hosts:
      - device_id_column: DeviceId
        name_column: DeviceName
"""

TESTS = """\
cases:
  - name: Word launches PowerShell
    description: The phishing pattern the rule is for.
    expect: alert
    count: 1
    rows:
      DeviceProcessEvents:
        - Timestamp: -10m
          ReportId: 101
          DeviceId: device-1
          DeviceName: finance-pc-07
          InitiatingProcessFileName: WINWORD.EXE
          FileName: powershell.exe
          ProcessCommandLine: powershell.exe -enc SQBFAFgA
  - name: An admin runs PowerShell from a terminal
    expect: no_alert
    rows:
      DeviceProcessEvents:
        - Timestamp: -5m
          ReportId: 102
          DeviceId: device-2
          InitiatingProcessFileName: WindowsTerminal.exe
          FileName: powershell.exe
"""


def write_suite(folder: Path, *, rule: str = RULE, tests: str = TESTS) -> tuple[Path, Path]:
    """A rules folder and a tests folder under ``folder``, holding one rule and its tests,
    each in an endpoint folder: (rules, tests)."""
    rules, cases = folder / "rules", folder / "tests"
    for root, text in ((rules, rule), (cases, tests)):
        (root / "endpoint").mkdir(parents=True)
        (root / "endpoint" / "office-powershell.yaml").write_text(text, encoding="utf-8")
    return rules, cases


HUNT = """\
title: Shells started by rare parents
question: Which processes start a shell that almost nothing else in the estate does?
query: |
  DeviceProcessEvents
  | where FileName in~ ("cmd.exe", "powershell.exe")
  | summarize Devices = dcount(DeviceId) by InitiatingProcessFileName
  | where Devices <= 2
"""

HUNT_TESTS = """\
cases:
  - name: A parent seen on one device
    expect: rows
    count: 1
    columns: [InitiatingProcessFileName, Devices]
    rows:
      DeviceProcessEvents:
        - Timestamp: -1h
          DeviceId: device-1
          InitiatingProcessFileName: updater.exe
          FileName: cmd.exe
  - name: Nothing starts a shell
    expect: no_rows
    rows:
      DeviceProcessEvents:
        - Timestamp: -1h
          DeviceId: device-1
          InitiatingProcessFileName: explorer.exe
          FileName: notepad.exe
"""


def rare_parents(query: str, tables: Tables) -> tuple[list[str], list[list[Any]]]:
    """What the hunt ``write_hunts`` writes returns: each process that started a shell on
    two devices or fewer, with on how many."""
    devices: dict[str, set[str]] = {}
    for row in tables.get("DeviceProcessEvents", []):
        if str(row.get("FileName", "")).lower() in ("cmd.exe", "powershell.exe"):
            parent = str(row.get("InitiatingProcessFileName"))
            devices.setdefault(parent, set()).add(str(row.get("DeviceId")))
    rows: list[list[Any]] = [
        [parent, len(seen)] for parent, seen in devices.items() if len(seen) <= 2
    ]
    return ["InitiatingProcessFileName", "Devices"], rows


def write_hunts(folder: Path, *, hunt: str = HUNT, tests: str = HUNT_TESTS) -> tuple[Path, Path]:
    """A hunts folder and a tests folder under ``folder``, holding one hunt and its tests,
    each in an endpoint folder: (hunts, tests)."""
    hunts, cases = folder / "hunts", folder / "tests" / "hunts"
    for root, text in ((hunts, hunt), (cases, tests)):
        (root / "endpoint").mkdir(parents=True)
        (root / "endpoint" / "rare-parent-of-shell.yaml").write_text(text, encoding="utf-8")
    return hunts, folder / "tests"


QUERY = """\
incidents
| where Status != "Closed"
| where CreatedTime > ago({{LookbackHours}}h)
| summarize Open = count() by Severity
"""

QUERY_TABLES = {
    "incidents": [
        {"name": "IncidentId", "type": "string"},
        {"name": "Severity", "type": "string"},
        {"name": "Status", "type": "string"},
        {"name": "CreatedTime", "type": "datetime"},
    ]
}

QUERY_TESTS = """\
cases:
  - name: Open incidents by severity
    inputs: {LookbackHours: 24}
    expect: rows
    count: 1
    columns: [Severity, Open]
    output:
      - {Severity: High, Open: 2}
    rows:
      incidents:
        - {IncidentId: "1", Severity: High, Status: New, CreatedTime: -6h}
        - {IncidentId: "2", Severity: High, Status: Active, CreatedTime: -3h}
        - {IncidentId: "3", Severity: High, Status: Closed, CreatedTime: -9h}
  - name: Closed incidents alone make an empty queue
    inputs: {LookbackHours: 24}
    expect: no_rows
    rows:
      incidents:
        - {IncidentId: "3", Severity: High, Status: Closed, CreatedTime: -9h}
"""


def open_incidents(query: str, tables: Tables) -> tuple[list[str], list[list[Any]]]:
    """What the query ``write_queries`` writes returns: open incidents counted by severity
    (the look-back is not applied)."""
    counts: dict[str, int] = {}
    for row in tables.get("incidents", []):
        if row.get("Status") != "Closed":
            counts[str(row.get("Severity"))] = counts.get(str(row.get("Severity")), 0) + 1
    return ["Severity", "Open"], [[severity, count] for severity, count in counts.items()]


def write_queries(folder: Path, *, tests: str = QUERY_TESTS) -> dict[str, Path]:
    """A Copilot agent's query as a .kql file, its tests and its tables under ``folder``:
    the paths, by ``queries``, ``tests`` and ``tables``."""
    queries, cases = folder / "queries", folder / "tests"
    queries.mkdir(parents=True)
    cases.mkdir(parents=True)
    (queries / "open-incidents.kql").write_text(QUERY, encoding="utf-8")
    (cases / "open-incidents.yaml").write_text(tests, encoding="utf-8")
    tables = folder / "tables.json"
    tables.write_text(json.dumps(QUERY_TABLES), encoding="utf-8")
    return {"queries": queries, "tests": cases, "tables": tables}
