import errno
import json
import re
import sys
from datetime import UTC, datetime

import pytest
import typer

from libre_devops_helpers.cli import render
from libre_devops_helpers.cli.render import Output
from libre_devops_helpers.core import brand, colour
from libre_devops_helpers.core.errors import InputError
from libre_devops_helpers.core.tables import QueryResult

ESC = "\x1b["


def as_terminal(monkeypatch) -> None:
    """Make stderr claim to be a terminal and clear the banner variables.

    Call it in the test itself: pytest swaps sys.stderr between fixture setup and the
    test body, so a patch made in a fixture would land on the wrong stream.
    """
    monkeypatch.setattr(sys.stderr, "isatty", lambda: True)
    monkeypatch.delenv(brand.env_var("NO_BANNER"), raising=False)
    monkeypatch.delenv("NO_COLOR", raising=False)


def test_the_banner_is_coloured_on_a_terminal(monkeypatch, capsys):
    as_terminal(monkeypatch)
    render.banner()
    err = capsys.readouterr().err
    assert ESC in err
    assert f"{brand.DISPLAY_NAME}  {brand.COMMAND}" in err


def test_no_color_keeps_the_banner_but_drops_the_colour(monkeypatch, capsys):
    as_terminal(monkeypatch)
    monkeypatch.setenv("NO_COLOR", "1")
    render.banner()
    err = capsys.readouterr().err
    first = brand.BANNER.strip("\n").splitlines()[0]
    assert first in err.splitlines()


def test_the_banner_stays_out_of_pipes_and_when_turned_off(monkeypatch, capsys):
    as_terminal(monkeypatch)
    monkeypatch.setenv(brand.env_var("NO_BANNER"), "1")
    render.banner()
    assert capsys.readouterr().err == ""
    render.banner(force=True)
    assert brand.DISPLAY_NAME in capsys.readouterr().err
    monkeypatch.delenv(brand.env_var("NO_BANNER"))
    monkeypatch.setattr(sys.stderr, "isatty", lambda: False)
    render.banner()
    assert capsys.readouterr().err == ""


TINY = "p #1E3A8A :\nr #F97316 #\n---\nprrp\npppp\n"


def test_a_brands_picture_is_drawn_in_colour_and_its_words_bold(monkeypatch, capsys):
    as_terminal(monkeypatch)
    monkeypatch.setenv("COLORTERM", "truecolor")
    monkeypatch.setattr(brand, "BANNER_PICTURE", TINY)
    render.banner()
    err = capsys.readouterr().err
    assert "\x1b[38;2;249;115;22m\x1b[48;2;30;58;138m\u2580" in err
    first = brand.BANNER.strip("\n").splitlines()[0]
    assert colour.style(first, bold=True) in err  # not in the rainbow: the picture has colour


def test_without_colour_or_the_blocks_a_picture_is_drawn_plain(monkeypatch, capsys):
    as_terminal(monkeypatch)
    monkeypatch.setattr(brand, "BANNER_PICTURE", TINY)
    monkeypatch.setenv("NO_COLOR", "1")
    render.banner()
    assert capsys.readouterr().err.splitlines()[0] == ":##:"
    monkeypatch.delenv("NO_COLOR")
    monkeypatch.setattr(render, "shows_blocks", lambda stream: False)
    render.banner()
    assert capsys.readouterr().err.splitlines()[0] == ":##:"


@pytest.mark.parametrize(("encoding", "shown"), [("utf-8", True), ("cp1252", False), (None, False)])
def test_blocks_need_an_encoding_that_holds_them(encoding, shown):
    class Stream:
        pass

    stream = Stream()
    stream.encoding = encoding
    assert render.shows_blocks(stream) is shown


def test_query_cells_flatten_nested_values_to_json(capsys):
    when = datetime(2026, 9, 24, 12, 0, tzinfo=UTC)
    result = QueryResult.from_records(
        [
            {
                "name": "vm1",
                "tags": {"env": "prod"},
                "seen": [when],
                "count": 3,
                "on": True,
                "gone": None,
                "other": Output.TABLE,
            }
        ],
        truncated=True,
    )
    render.query_result(result, Output.CSV)
    captured = capsys.readouterr()
    header, row = captured.out.splitlines()
    assert header == "name,tags,seen,count,on,gone,other"
    cells = row.split(",", 1)
    assert cells[0] == "vm1"
    assert '""env"": ""prod""' in cells[1]
    assert "2026-09-24T12:00:00+00:00" in cells[1]
    assert row.endswith(",3,True,,table")
    assert "raise --limit to fetch more" in captured.err


def test_query_results_as_json_are_the_rows(capsys):
    render.query_result(QueryResult.from_records([{"a": 1}]), Output.JSON)
    assert json.loads(capsys.readouterr().out) == [{"a": 1}]


ANSI = re.compile(r"\x1b\[[0-9;]*m")


def test_print_json_colours_on_a_terminal(monkeypatch, capsys):
    monkeypatch.setattr(colour, "wanted", lambda stream=None: True)
    render.print_json({"when": datetime(2026, 9, 24, tzinfo=UTC)})
    out = capsys.readouterr().out
    assert "\x1b[" in out
    assert ANSI.sub("", out) == '{\n  "when": "2026-09-24T00:00:00+00:00"\n}\n'


def test_a_date_the_platform_cannot_convert_is_shown_in_utc(monkeypatch):
    class Unconvertible(datetime):
        def astimezone(self, tz=None):
            raise OverflowError("date value out of range")

    value = Unconvertible(1969, 12, 31, 23, 0, tzinfo=UTC)
    assert render.when(value, now=datetime(2026, 9, 25, tzinfo=UTC)).startswith(
        "1969-12-31 23:00 UTC ("
    )


def test_tsv_is_values_only_one_row_a_line_like_az():
    rows = [["web01", ("ok", "green"), "a\tb"], ["db01", "", "line one\nline two"]]
    assert render.tsv_text(rows) == "web01\tok\ta b\ndb01\t\tline one line two\n"
    assert render.tsv_text([]) == ""


def test_emit_writes_tsv_without_a_header(capsys):
    render.emit(Output.TSV, ["NAME", "STATE"], [["web01", "on"]], None)
    assert capsys.readouterr().out == "web01\ton\n"


def test_a_table_fits_the_window_by_cutting_its_last_column():
    long = "Microsoft Graph: HTTP 403 Forbidden: Missing application scopes. " * 3
    text = render.table(["COMMAND", "RESULT", "DETAIL"], [["xdr hunt", "refused", long]], width=60)
    lines = [ANSI.sub("", line) for line in text.splitlines()]
    assert all(len(line) <= 60 for line in lines)
    assert lines[2].endswith("…")
    # The last column gets what is left of 60: less the two columns before it and the gaps.
    assert lines[1].split()[-1] == "-" * (60 - len("xdr hunt") - len("refused") - 2 * 2)


def test_piped_tables_keep_every_character():
    long = "x" * 500
    text = render.table(["A", "DETAIL"], [["a", long]])  # stdout is not a terminal here
    assert long in text


def arranged_names(capsys, output=Output.CSV):
    headers = ["DEVICE", "SEVERITY", "LAST SEEN"]
    rows = [
        ["web10", ("High", "red"), "2026-09-01 10:00 (24d ago)"],
        ["web2", ("Critical", "red"), "-"],
        ["WEB2", ("Low", None), "2026-09-20 10:00 (5d ago)"],
        ["db01", ("High", "red"), "2026-09-24 10:00 (1d ago)"],
    ]
    render.emit(output, headers, rows, [{"device": row[0]} for row in rows])
    out = capsys.readouterr().out
    return [line.split(",")[0] for line in out.splitlines()[1:]] if output is Output.CSV else out


def test_rows_come_as_they_are_unless_sorted(capsys):
    assert arranged_names(capsys) == ["web10", "web2", "WEB2", "db01"]


def test_sort_by_several_columns_most_significant_first(capsys):
    render.sort_rows(["severity:desc", "device"])
    assert arranged_names(capsys) == ["web2", "db01", "web10", "WEB2"]


def test_unique_after_sort_keeps_the_newest_of_each(capsys):
    render.sort_rows(["last_seen:desc"])
    render.unique_rows(["Device"])
    # web2 is blank for LAST SEEN, so sorts last and its later twin WEB2 is kept.
    assert arranged_names(capsys) == ["db01", "WEB2", "web10"]


def test_arranged_tables_and_tsv_too(capsys):
    render.sort_rows(["device"])
    table = ANSI.sub("", arranged_names(capsys, Output.TABLE)).splitlines()
    assert [line.split()[0] for line in table[2:]] == ["db01", "web2", "WEB2", "web10"]
    render.unique_rows(["device"])
    tsv = arranged_names(capsys, Output.TSV).splitlines()
    assert [line.split("\t")[0] for line in tsv] == ["db01", "web2", "web10"]


def test_json_is_left_as_it_is_with_a_pointer_to_jq(capsys):
    render.sort_rows(["device:desc"])
    out = arranged_names(capsys, Output.JSON)
    assert [item["device"] for item in json.loads(out)] == ["web10", "web2", "WEB2", "db01"]
    render.query_result(QueryResult.from_records([{"a": 1}]), Output.JSON)
    assert capsys.readouterr().err.count("for JSON use jq's sort_by") == 1


def test_an_unknown_column_names_the_ones_there_are(capsys):
    render.unique_rows(["owner"])
    with pytest.raises(InputError, match="no 'owner' column") as caught:
        arranged_names(capsys)
    assert caught.value.hint == "columns: DEVICE, SEVERITY, LAST SEEN"


def test_a_sort_without_a_direction_it_knows_is_a_usage_error():
    with pytest.raises(typer.BadParameter, match="cannot sort by 'device:up'"):
        render.sort_rows(["device:up"])


def test_query_results_sort_by_their_columns(capsys):
    render.sort_rows(["count:desc"])
    rows = [{"Name": "a", "Count": 2}, {"Name": "b", "Count": 10}, {"Name": "c", "Count": None}]
    render.query_result(QueryResult.from_records(rows), Output.TSV)
    assert capsys.readouterr().out == "b\t10\na\t2\nc\t\n"


def test_a_moment_is_local_time_to_the_second_or_utc_where_it_cannot_be():
    class Unconvertible(datetime):
        def astimezone(self, tz=None):
            raise OverflowError("date value out of range")

    assert render.moment(None) == "-"
    at = datetime(2026, 9, 24, 8, 0, 5, tzinfo=UTC)
    assert render.moment(at) == f"{at.astimezone():%Y-%m-%d %H:%M:%S}"
    old = Unconvertible(1969, 12, 31, 23, 0, 5, tzinfo=UTC)
    assert render.moment(old) == "1969-12-31 23:00:05 UTC"


def test_html_gathers_every_table_and_the_notes_and_writes_one_page_at_the_end(capsys):
    render.begin_report(command="ldo devices check web01", heading="devices check")
    render.note("before the table")
    render.emit(Output.HTML, ["DEVICE", "STATE"], [["web01", ("ok", "green")]], None)
    render.warn("after it")
    assert capsys.readouterr().out == ""  # nothing is written until the command is done
    render.finish_report()
    page = capsys.readouterr().out
    assert page.startswith("<!doctype html>")
    assert "<h1>devices check</h1>" in page
    assert "<code>ldo devices check web01</code>" in page
    assert '<p class="note">before the table</p>' in page
    assert '<p class="warning">after it</p>' in page
    render.finish_report()
    assert capsys.readouterr().out == ""  # written once


def test_html_on_a_terminal_is_a_file_here_opened_in_the_browser(monkeypatch, tmp_path, capsys):
    opened = []
    monkeypatch.chdir(tmp_path)
    monkeypatch.setattr(sys.stdout, "isatty", lambda: True)
    monkeypatch.setattr("webbrowser.open", opened.append)
    render.begin_report(command="ldo xdr analyzer r.zip", heading="xdr analyzer")
    # The second is as Python reads a file name that is not UTF-8.
    render.emit(Output.HTML, ["HOST"], [["web01"], ["caf\udce9"]], None)
    render.finish_report()
    (written,) = tmp_path.glob("ldo-xdr-analyzer-*.html")
    assert b"<td>web01</td>" in written.read_bytes()
    assert b"<td>caf\xe9</td>" in written.read_bytes()
    assert opened == [written.as_uri()]
    assert f"wrote {written}" in capsys.readouterr().err


def test_html_with_no_browser_to_open_still_says_where_the_page_is(monkeypatch, tmp_path, capsys):
    import webbrowser

    def refuse(url):
        raise webbrowser.Error("no browser")

    monkeypatch.chdir(tmp_path)
    monkeypatch.setattr(sys.stdout, "isatty", lambda: True)
    monkeypatch.setattr("webbrowser.open", refuse)
    render.begin_report()
    render.emit(Output.HTML, ["HOST"], [["web01"]], None)
    render.finish_report()
    assert "wrote " in capsys.readouterr().err


def test_a_page_that_cannot_be_written_is_an_error(monkeypatch, tmp_path):
    def refuse(path, *_args, **_options):
        raise PermissionError(errno.EACCES, "Permission denied", path)

    monkeypatch.chdir(tmp_path)
    monkeypatch.setattr(sys.stdout, "isatty", lambda: True)
    monkeypatch.setattr(render, "open", refuse, raising=False)
    render.begin_report(command="ldo xdr analyzer r.zip", heading="xdr analyzer")
    render.emit(Output.HTML, ["HOST"], [["web01"]], None)
    with pytest.raises(InputError, match=r"^cannot write .*\.html: Permission denied$"):
        render.finish_report()


def test_another_programs_words_keep_their_lines_and_have_no_prefix(capsys):
    said = "Error: no such attribute\n  on a.policy.hcl line 3"
    render.begin_report()
    render.tool_output(said)
    assert capsys.readouterr() == ("", f"{said}\n")
    render.emit(Output.HTML, ["FILE"], [["a.policy.hcl"]], None)
    render.finish_report()
    assert f'<p class="output">{said}</p>' in capsys.readouterr().out


def test_a_command_that_wrote_no_table_writes_no_page(capsys):
    render.begin_report()
    render.note("nothing to show")
    render.finish_report()
    assert capsys.readouterr().out == ""


def test_mask_asks_the_runner_to_hide_each_number_once(capsys):
    render.mask(["12", "", "34", "12"], {"GITHUB_ACTIONS": "true"}, table=False)
    captured = capsys.readouterr()
    assert captured.err == "::add-mask::12\n::add-mask::34\n"
    assert captured.out == ""


def test_mask_asks_on_stdout_too_ahead_of_a_table(capsys):
    render.mask(["12"], {"GITHUB_ACTIONS": "TRUE"}, table=True)
    captured = capsys.readouterr()
    assert (captured.out, captured.err) == ("::add-mask::12\n", "::add-mask::12\n")


def test_mask_hides_only_a_number_so_nothing_else_reaches_the_runner(capsys):
    unsafe = ["12\n::stop-commands::x", "::add-mask::1", "12ab", " 12", "12\n", "١٢"]
    render.mask(unsafe, {"GITHUB_ACTIONS": "true"}, table=True)
    assert capsys.readouterr() == ("", "")


def test_mask_says_nothing_outside_github_actions(capsys):
    for environ in ({}, {"GITHUB_ACTIONS": ""}, {"GITHUB_ACTIONS": "false"}, {"CI": "true"}):
        render.mask(["12"], environ, table=True)
    assert capsys.readouterr() == ("", "")


def test_mask_is_a_line_of_its_own_in_a_structured_log_format_too(capsys):
    render.structured_output(True)
    try:
        render.mask(["12"], {"GITHUB_ACTIONS": "true"}, table=False)
    finally:
        render.structured_output(False)
    assert capsys.readouterr().err == "::add-mask::12\n"
