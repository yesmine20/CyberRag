"""Shared normalization and sentence segmentation for source text."""

from __future__ import annotations

import html
import re
import unicodedata

from bs4 import BeautifulSoup


_HTML_TAG = re.compile(r"</?[A-Za-z][^>]*>")
_SPACE_BEFORE_NEWLINE = re.compile(r"[ \t]+\n")
_EXCESS_NEWLINES = re.compile(r"\n{3,}")
_INLINE_WHITESPACE = re.compile(r"[ \t\f\v]+")
_ABBREVIATIONS = (
    "Mr.", "Mrs.", "Ms.", "Dr.", "Prof.", "Sr.", "Jr.", "St.",
    "vs.", "etc.", "e.g.", "i.e.", "approx.", "No.", "Fig.", "Eq.",
    "Inc.", "Corp.", "U.S.", "U.K.", "a.m.", "p.m.",
)


def normalize_text(text: str) -> str:
    """Normalize source text without flattening meaningful paragraph boundaries."""
    text = unicodedata.normalize("NFC", text)
    text = html.unescape(text)

    # Strip residual markup only when tag-like syntax is present. BeautifulSoup
    # handles malformed fragments more safely than a tag-removal regex.
    if _HTML_TAG.search(text):
        text = BeautifulSoup(text, "html.parser").get_text(" ", strip=False)

    text = text.replace("\r\n", "\n").replace("\r", "\n")
    text = text.replace("\u00a0", " ").replace("\u202f", " ")

    # Remove format controls (BOM, zero-width spaces, bidi controls, soft
    # hyphens, etc.) while preserving ordinary whitespace and line structure.
    text = "".join(
        char for char in text
        if char in "\n\t" or unicodedata.category(char) != "Cf"
    )
    text = "".join(
        "\n" if unicodedata.category(char) in {"Zl", "Zp"} else char
        for char in text
    )

    lines = [_INLINE_WHITESPACE.sub(" ", line).strip() for line in text.split("\n")]
    text = "\n".join(lines)
    text = _SPACE_BEFORE_NEWLINE.sub("\n", text)
    text = _EXCESS_NEWLINES.sub("\n\n", text)
    return text.strip()


def split_sentences(text: str) -> list[str]:
    """Split normalized English prose at sentence boundaries, keeping paragraphs."""
    text = normalize_text(text)
    sentences: list[str] = []
    for paragraph in text.split("\n"):
        paragraph = paragraph.strip()
        if not paragraph:
            continue
        starts = [0]
        for index, char in enumerate(paragraph):
            if char not in ".!?" or index + 1 >= len(paragraph):
                continue
            if char == "." and index and paragraph[index - 1].isdigit():
                if index + 1 < len(paragraph) and paragraph[index + 1].isdigit():
                    continue  # decimal number
            if char == ".":
                prefix = paragraph[:index + 1].casefold()
                if any(
                    prefix.endswith(abbr.casefold())
                    and (len(prefix) == len(abbr) or not prefix[-len(abbr) - 1].isalnum())
                    for abbr in _ABBREVIATIONS
                ):
                    continue
                if index >= 1 and paragraph[index - 1].isupper():
                    before_initial = paragraph[index - 2] if index >= 2 else " "
                    if not before_initial.isalpha():
                        continue  # initial such as "A. Smith"

            next_index = index + 1
            while next_index < len(paragraph) and paragraph[next_index] in "\"'”’)]":
                next_index += 1
            if next_index >= len(paragraph) or not paragraph[next_index].isspace():
                continue
            while next_index < len(paragraph) and paragraph[next_index].isspace():
                next_index += 1
            if next_index < len(paragraph) and paragraph[next_index] in "ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789À-ÖØ-Þ“‘\"'(":
                starts.append(next_index)

        for start, end in zip(starts, starts[1:] + [len(paragraph)]):
            sentence = paragraph[start:end].strip()
            if sentence:
                sentences.append(sentence)
    return sentences
