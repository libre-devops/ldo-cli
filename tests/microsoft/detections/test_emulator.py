import logging

import pytest
import requests

from fakes.http import fake_session, json_body
from fakes.kusto import ENGINE, VERSION, FakeKusto, kusto_error, result
from libre_devops_helpers.core import brand
from libre_devops_helpers.core.errors import ApiError, InputError
from libre_devops_helpers.microsoft.detections.emulator import (
    START_HINT,
    SYSTEM_DATABASE,
    KustoEmulator,
)


def emulator(handler):
    session, adapter = fake_session(handler)
    return KustoEmulator.create(ENGINE, session=session), adapter


@pytest.mark.parametrize(
    "engine",
    [
        "https://kusto.example.com",
        "http://10.0.0.4:8080",
        "http://169.254.169.254",
        "http://localhost.example.com:8080",
    ],
    ids=["remote", "private", "link-local", "lookalike"],
)
def test_only_an_engine_on_this_machine_is_used(engine):
    with pytest.raises(InputError) as caught:
        KustoEmulator.create(engine)
    assert "is not on this machine" in str(caught.value)
    assert caught.value.hint == START_HINT


@pytest.mark.parametrize(
    "engine", ["http://localhost:8080", "http://127.0.0.1:18080", "http://[::1]:8080"]
)
def test_an_engine_on_this_machine_is_taken(engine):
    with KustoEmulator.create(engine) as found:
        assert found.api.base_url == engine


def test_the_version_is_read():
    found, adapter = emulator(FakeKusto())
    assert found.version() == VERSION
    assert json_body(adapter.requests[0]) == {"db": SYSTEM_DATABASE, "csl": ".show version"}
    assert adapter.requests[0].url == f"{ENGINE}/v1/rest/mgmt"


def test_an_emulator_that_is_not_running_says_how_to_start_one():
    found, adapter = emulator(lambda request: requests.ConnectionError("refused"))
    with pytest.raises(ApiError) as caught:
        found.version()
    assert str(caught.value).endswith("is the Kusto emulator running?")
    assert caught.value.hint == START_HINT
    assert len(adapter.requests) == 1  # one attempt: a load must never be sent twice


def test_an_emulator_that_answers_with_an_error_is_reported_as_it_is():
    found, _ = emulator(lambda request: kusto_error("SEM0100", "no such table"))
    with pytest.raises(ApiError) as caught:
        found.version()
    assert caught.value.code == "SEM0100"
    assert caught.value.hint != START_HINT


def test_a_failed_command_is_not_sent_again():
    found, adapter = emulator(lambda request: (503, {}))
    with pytest.raises(ApiError):
        found.command(".clear table T data", "db1")
    assert len(adapter.requests) == 1


def test_a_query_goes_to_the_query_endpoint_and_its_first_table_is_read():
    def answer(request):
        assert request.url == f"{ENGINE}/v1/rest/query"
        assert json_body(request) == {"db": "db1", "csl": "T | take 2"}
        reply = result(["a", "b"], [[1, "x"], [2, "y"], "not a row"])
        reply[1]["Tables"].append({"TableName": "Table_1", "Columns": [], "Rows": []})
        return reply

    found, _ = emulator(answer)
    answered = found.query("T | take 2", "db1")
    assert answered.columns == ["a", "b"]
    assert answered.rows == [[1, "x"], [2, "y"]]


def test_each_column_s_kusto_type_is_read_when_every_column_has_one():
    columns = [
        {"ColumnName": "a", "DataType": "Int64", "ColumnType": "long"},
        {"ColumnName": "b", "DataType": "String", "ColumnType": "string"},
    ]
    typed_answer = {"Tables": [{"Columns": columns, "Rows": [[1, "x"]]}]}
    found, _ = emulator(lambda request: (200, typed_answer))
    assert found.query("T", "db1").types == ["long", "string"]
    found, _ = emulator(lambda request: result(["a"], [[1]]))
    assert found.query("T", "db1").types == []


def test_an_answer_with_no_tables_is_an_empty_result():
    found, _ = emulator(lambda request: (200, {}))
    answered = found.command(".show version")
    assert answered.columns == []
    assert answered.rows == []
    assert found.version() == ""


def test_a_scratch_database_is_made_and_dropped_even_when_the_block_fails():
    kusto = FakeKusto()
    found, _ = emulator(kusto)
    names = []

    def failing_run():
        with found.scratch_database() as name:
            names.append(name)
            raise RuntimeError("the run failed")

    with pytest.raises(RuntimeError):
        failing_run()
    (name,) = names
    assert name.startswith(f"{brand.COMMAND}_")
    assert kusto.commands == [
        (SYSTEM_DATABASE, f".create database {name} volatile"),
        (SYSTEM_DATABASE, f".drop database {name}"),
    ]


def test_a_scratch_database_that_cannot_be_dropped_is_only_warned_of(caplog):
    kusto = FakeKusto()
    kusto.refuse[".drop database"] = kusto_error("Internal", "busy")
    found, _ = emulator(kusto)
    with caplog.at_level(logging.WARNING), found.scratch_database() as name:
        pass
    assert f"could not drop the scratch database {name}" in caplog.text


def test_each_scratch_database_has_a_name_of_its_own():
    found, _ = emulator(FakeKusto())
    with found.scratch_database() as first, found.scratch_database() as second:
        assert first != second
