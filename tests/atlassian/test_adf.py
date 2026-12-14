import pytest

from libre_devops_helpers.atlassian import adf


def paragraph(*nodes: dict) -> dict:
    return {"type": "paragraph", "content": list(nodes)}


def text(said: str) -> dict:
    return {"type": "text", "text": said}


def test_text_is_sent_as_a_paragraph_for_each_line_with_something_in_it():
    assert adf.from_text("  Patched tonight. \n\n\tRebooted at 02:00\n") == {
        "type": "doc",
        "version": 1,
        "content": [paragraph(text("Patched tonight.")), paragraph(text("Rebooted at 02:00"))],
    }


@pytest.mark.parametrize("nothing", ["", "  ", "\n \n\t"], ids=["empty", "spaces", "blank lines"])
def test_text_with_nothing_in_it_is_no_document(nothing):
    assert adf.lines(nothing) == []
    with pytest.raises(ValueError, match="needs some text"):
        adf.from_text(nothing)


def test_text_that_was_sent_reads_back_as_itself():
    said = "Patched tonight.\nRebooted at 02:00"
    assert adf.to_text(adf.from_text(f"\n  {said}  \n")) == said
    assert "\n".join(adf.lines(said)) == said


def test_a_documents_formatting_is_left_behind_and_its_lines_kept():
    document = {
        "type": "doc",
        "version": 1,
        "content": [
            {"type": "heading", "attrs": {"level": 2}, "content": [text("Plan")]},
            paragraph(
                text("Ask "),
                {"type": "mention", "attrs": {"id": "acc2", "text": "@Ben Brown"}},
                text(" first "),
                {"type": "emoji", "attrs": {"shortName": ":ok:", "text": "OK"}},
                {"type": "hardBreak"},
                text("then see "),
                {"type": "inlineCard", "attrs": {"url": "https://example.com/runbook"}},
                {"type": "status", "attrs": {"text": "DONE", "color": "green"}},
            ),
            {
                "type": "bulletList",
                "content": [
                    {"type": "listItem", "content": [paragraph(text("drain"))]},
                    {
                        "type": "listItem",
                        "content": [
                            paragraph(
                                text(
                                    "patch",
                                )
                                | {"marks": [{"type": "strong"}]}
                            )
                        ],
                    },
                ],
            },
            {"type": "codeBlock", "content": [text("systemctl restart app")]},
            {"type": "rule"},
            paragraph(),
        ],
    }
    assert adf.to_text(document).splitlines() == [
        "Plan",
        "Ask @Ben Brown first OK",
        "then see https://example.com/runbookDONE",
        "drain",
        "patch",
        "systemctl restart app",
    ]


@pytest.mark.parametrize(
    "broken",
    [
        None,
        "Seen it",
        [],
        {"type": "doc"},
        {"type": "doc", "content": "Seen it"},
        {"type": "doc", "content": [None, 7, {"type": "text", "text": 7}]},
        {"type": "doc", "content": [{"type": "mention"}, {"type": "emoji", "attrs": {"text": 1}}]},
    ],
    ids=["none", "a string", "a list", "no content", "text for content", "odd nodes", "no attrs"],
)
def test_something_that_is_not_a_document_has_no_text(broken):
    assert adf.to_text(broken) == ""
