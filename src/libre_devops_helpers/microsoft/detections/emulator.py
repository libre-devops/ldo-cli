"""The Kusto emulator: Microsoft's Kusto engine in a container, for running KQL offline.

ldo reads and never changes a tenant. The emulator is the one engine it writes to, and only
one on this machine: each run makes a scratch database there and drops it at the end, so
whatever else the emulator holds is left alone. Start it with Docker or Podman, which
accepts Microsoft's licence for it (``ACCEPT_EULA=Y``)::

    docker run -d -e ACCEPT_EULA=Y -p 8080:8080 \
        mcr.microsoft.com/azuredataexplorer/kustainer-linux:latest

Public API::

    from libre_devops_helpers.microsoft.detections.emulator import KustoEmulator

    with KustoEmulator.create("http://localhost:8080") as emulator:
        with emulator.scratch_database() as database:
            emulator.command(".create table T (Timestamp: datetime)", database)
            result = emulator.query("T | count", database)
"""

from __future__ import annotations

import ipaddress
import logging
import secrets
from collections.abc import Iterator
from contextlib import contextmanager
from dataclasses import dataclass, field
from typing import Any, Self
from urllib.parse import urlsplit

import requests

from libre_devops_helpers.core import brand, fields
from libre_devops_helpers.core.errors import ApiError, InputError
from libre_devops_helpers.core.http import ApiClient, ServiceClient

log = logging.getLogger(__name__)

IMAGE = "mcr.microsoft.com/azuredataexplorer/kustainer-linux:latest"
DEFAULT_ENGINE = "http://localhost:8080"
# The database every Kusto engine has, where databases are made and dropped.
SYSTEM_DATABASE = "NetDefaultDB"
START_HINT = (
    "start the Kusto emulator on this machine, which accepts Microsoft's licence for it: "
    f"docker run -d -e ACCEPT_EULA=Y -p 8080:8080 {IMAGE}"
)


@dataclass(frozen=True)
class Result:
    """What a query or command answered: its first table's column names and rows, and the
    Kusto type of each column (``long``, ``datetime`` ...) when the engine gives it."""

    columns: list[str]
    rows: list[list[Any]]
    types: list[str] = field(default_factory=list)


class KustoEmulator(ServiceClient):
    """A Kusto emulator on this machine, reached over its REST API, which needs no sign-in."""

    @classmethod
    def create(
        cls, engine: str = DEFAULT_ENGINE, *, session: requests.Session | None = None
    ) -> Self:
        """A client for the emulator at ``engine``: an InputError for an address that is not
        this machine's, since the tests make and drop a database there."""
        host = urlsplit(engine).hostname or ""
        if not _is_loopback(host):
            raise InputError(
                f"{engine} is not on this machine: the tests run only in a Kusto emulator here",
                hint=START_HINT,
            )
        # One attempt: a command that loads rows is not safe to send twice, and an emulator
        # on this machine that does not answer will not answer a moment later either.
        api = ApiClient(
            engine,
            None,
            name="Kusto emulator",
            session=session,
            allow_http=True,
            max_attempts=1,
            timeout=120.0,
        )
        return cls(api)

    def version(self) -> str:
        """The engine's version: the first call of a run, so that an emulator which is not
        running is said to be, with how to start it."""
        try:
            result = self.command(".show version")
        except ApiError as exc:
            if exc.status is None:
                raise ApiError(f"{exc}: is the Kusto emulator running?", hint=START_HINT) from None
            raise
        row = dict(zip(result.columns, result.rows[0], strict=False)) if result.rows else {}
        return fields.text(row, "ProductVersion")

    def command(self, text: str, database: str = SYSTEM_DATABASE) -> Result:
        """Run a management command (one starting with a dot) in ``database``."""
        return _result(self.api.post("/v1/rest/mgmt", {"db": database, "csl": text}))

    def query(self, text: str, database: str) -> Result:
        """Run a query in ``database`` and return its first table."""
        return _result(self.api.post("/v1/rest/query", {"db": database, "csl": text}))

    @contextmanager
    def scratch_database(self) -> Iterator[str]:
        """A database of this run's own, held in memory and dropped when the block ends."""
        name = f"{brand.COMMAND}_{secrets.token_hex(6)}"
        self.command(f".create database {name} volatile")
        try:
            yield name
        finally:
            try:
                self.command(f".drop database {name}")
            except ApiError as exc:
                # The run's own outcome matters more; the emulator forgets it on restart.
                log.warning("could not drop the scratch database %s: %s", name, exc)


def _is_loopback(host: str) -> bool:
    if host == "localhost":
        return True
    try:
        return ipaddress.ip_address(host).is_loopback
    except ValueError:
        return False


def _result(body: dict[str, Any]) -> Result:
    first = fields.mapping(fields.items(body.get("Tables"))[0] if body.get("Tables") else None)
    listed = [fields.mapping(column) for column in fields.items(first.get("Columns"))]
    columns = [fields.text(column, "ColumnName") for column in listed]
    types = [fields.text(column, "ColumnType") for column in listed]
    rows = [row for row in fields.items(first.get("Rows")) if isinstance(row, list)]
    return Result(columns, rows, types if all(types) else [])
