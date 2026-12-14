"""Atlassian Document Format, as far as plain text goes: the document a comment is sent as,
and the text of one that was read.

Jira's REST API (v3) takes and gives rich text as a document of nodes, never a string.
``from_text`` writes text as plain paragraphs, one for each line; ``to_text`` reads any
document back to its lines of text, leaving its formatting behind. ``lines`` is what the two
agree a text is, so text that was sent compares equal to itself once read.
"""

from __future__ import annotations

from collections.abc import Mapping
from typing import Any

# The nodes that end a line of text: one that follows starts on the next.
_LINES = frozenset({"paragraph", "heading", "codeBlock"})
# The inline nodes that stand for text they carry in ``attrs``, and where.
_STANDS_FOR = {"mention": "text", "emoji": "text", "status": "text", "inlineCard": "url"}


def lines(text: str) -> list[str]:
    """The lines of ``text`` that have something in them, without the spaces around each."""
    return [line.strip() for line in text.splitlines() if line.strip()]


def from_text(text: str) -> dict[str, Any]:
    """A document of plain paragraphs, one for each line of ``text`` with something in it.
    ValueError for text with nothing in it, which is no document at all."""
    found = lines(text)
    if not found:
        raise ValueError("a document needs some text")
    return {
        "type": "doc",
        "version": 1,
        "content": [
            {"type": "paragraph", "content": [{"type": "text", "text": line}]} for line in found
        ],
    }


def to_text(document: object) -> str:
    """The text of ``document``, a line for each of its paragraphs, headings and code
    blocks, as ``lines`` would give it. Nothing for something that is not a document."""
    return "\n".join(lines(_text(document)))


def _text(node: object) -> str:
    """The text within one node, each line of it ended."""
    if not isinstance(node, Mapping):
        return ""
    kind = node.get("type")
    if kind == "text":
        text = node.get("text")
        return text if isinstance(text, str) else ""
    if kind == "hardBreak":
        return "\n"
    if kind in _STANDS_FOR:
        attrs = node.get("attrs")
        said = attrs.get(_STANDS_FOR[kind]) if isinstance(attrs, Mapping) else None
        return said if isinstance(said, str) else ""
    content = node.get("content")
    children = content if isinstance(content, list) else []
    inner = "".join(_text(child) for child in children)
    return inner + "\n" if kind in _LINES else inner
