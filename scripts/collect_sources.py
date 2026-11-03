"""Download source pages and write human-reviewable section files to data/raw/."""
import copy
import io
import re
import time
from datetime import date
from pathlib import Path

import requests
from bs4 import BeautifulSoup
import pdfplumber

from src.text_processing import normalize_text

RAW = Path(__file__).resolve().parent.parent / "data" / "raw"
HEADERS = {"User-Agent": "cyber-alert-rag/0.1 (student project; contact: your_email@example.com)"}

SOURCES = [
    {"id": "owasp_credential_stuffing", "title": "OWASP Credential Stuffing Prevention Cheat Sheet",
     "type": "owasp",
     "url": "https://cheatsheetseries.owasp.org/cheatsheets/Credential_Stuffing_Prevention_Cheat_Sheet.html"},
    {"id": "nist_sp800_61r3", "title": "NIST SP 800-61 Rev. 3", "type": "nist", "format": "pdf",
     "url": "https://nvlpubs.nist.gov/nistpubs/SpecialPublications/NIST.SP.800-61r3.pdf",
     "cite_url": "https://csrc.nist.gov/pubs/sp/800/61/r3/final"},
]


def clean(text: str) -> str:
    text = text.replace("¶", "")
    text = re.sub(r"\[\d+\]", "", text)      # footnote markers like [12]
    return normalize_text(text)


def extract_html(content: bytes):
    soup = BeautifulSoup(content, "html.parser")
    for tag in soup(["script", "style", "nav", "header", "footer", "aside"]):
        tag.decompose()                      # remove menus and page chrome
    root = soup.find("main") or soup.body

    sections = [["Intro", []]]               # a new section starts at every heading
    for el in root.find_all(["h1", "h2", "h3", "p", "li", "tr"]):
        if el.name != "tr" and el.find_parent("tr"):
            continue                         # table cells are handled via their row
        if el.name == "li" and el.find(["ul", "ol"]):
            el = copy.copy(el)               # nested lists would duplicate text,
            for sub in el.find_all(["ul", "ol"]):
                sub.decompose()              # so keep only the item's own text
        sep = " | " if el.name == "tr" else " "
        text = clean(el.get_text(sep, strip=True))
        if not text:
            continue
        if el.name in ("h1", "h2", "h3"):
            sections.append([text, []])
        else:
            sections[-1][1].append(text)
    return [(h, "\n".join(body)) for h, body in sections if body]


def _table_column_groups(table):
    """Merge pdfplumber's nested/overlapping column boxes into visual columns."""
    columns = table.columns
    parents = list(range(len(columns)))

    def find(index):
        while parents[index] != index:
            parents[index] = parents[parents[index]]
            index = parents[index]
        return index

    for left in range(len(columns)):
        lx0, _, lx1, _ = columns[left].bbox
        for right in range(left + 1, len(columns)):
            rx0, _, rx1, _ = columns[right].bbox
            overlap = max(0.0, min(lx1, rx1) - max(lx0, rx0))
            smaller_width = min(lx1 - lx0, rx1 - rx0)
            if smaller_width > 0 and overlap / smaller_width >= 0.85:
                root_left, root_right = find(left), find(right)
                parents[root_right] = root_left

    groups = {}
    for index in range(len(columns)):
        groups.setdefault(find(index), []).append(index)
    return sorted(groups.values(), key=lambda group: min(columns[i].bbox[0] for i in group))


def _merge_table_cells(row, groups):
    """Join wrapped cell fragments and discard duplicate nested cell text."""
    merged = []
    for group in groups:
        candidates = []
        for index in group:
            if index < len(row) and row[index]:
                value = " ".join(clean(row[index]).split())
                if value and value not in candidates:
                    candidates.append(value)
        kept = []
        for value in candidates:
            duplicate_index = next(
                (index for index, existing in enumerate(kept) if value in existing or existing in value),
                None,
            )
            if duplicate_index is None:
                kept.append(value)
            elif kept[duplicate_index] in value:
                kept[duplicate_index] = value
        merged.append(" ".join(kept))
    return merged


def _printed_page_number(page):
    """Read the small numeric footer used as the document's printed page label."""
    candidates = [
        word for word in page.extract_words()
        if word["text"].isdigit()
        and len(word["text"]) <= 3
        and word["top"] >= page.height - 70
    ]
    if not candidates:
        return ""
    return max(candidates, key=lambda word: word["top"])["text"]


def extract_pdf(content: bytes):
    """Extract page prose separately from tables and render table rows as labeled text."""
    sections = []
    table_count = 0
    expected_columns = [
        "CSF Element",
        "CSF Element Description",
        "Priority",
        "Recommendations, Considerations, Notes",
    ]

    with pdfplumber.open(io.BytesIO(content)) as pdf:
        for page_number, page in enumerate(pdf.pages, start=1):
            # Ignore quote boxes and other one-column layouts; they are better
            # retained as ordinary prose than mislabeled as tabular data.
            tables = [
                table for table in page.find_tables()
                if len(_table_column_groups(table)) >= 2
                and len(table.rows) >= 2
            ]
            tables.sort(key=lambda table: table.bbox[1])
            page_parts = []
            table_texts = []
            cursor = page.bbox[1]

            for table_number, table in enumerate(tables, start=1):
                _, top, _, bottom = table.bbox
                if top > cursor:
                    prose = page.crop((page.bbox[0], cursor, page.bbox[2], top)).extract_text()
                    if prose and prose.strip():
                        page_parts.append(clean(prose))

                rows = table.extract() or []
                groups = _table_column_groups(table)
                extracted_rows = [_merge_table_cells(row, groups) for row in rows]
                normalized_rows = []
                for row in extracted_rows:
                    if not any(row):
                        continue
                    if (
                        row[0]
                        or not normalized_rows
                        or normalized_rows[-1][0].casefold() == "csf element"
                    ):
                        if not row[0]:
                            row[0] = f"Continuation from previous page (before page {page_number})"
                        normalized_rows.append(row)
                    else:
                        # PDF table rows often wrap vertically. Attach those
                        # fragments to the preceding record instead of indexing
                        # each visual line as an independent recommendation.
                        previous = normalized_rows[-1]
                        for index, value in enumerate(row):
                            if value:
                                existing = previous[index]
                                if value not in existing:
                                    previous[index] = value if existing in value else f"{existing} {value}".strip()

                if normalized_rows:
                    table_count += 1
                    width = max(len(row) for row in normalized_rows)
                    columns = expected_columns if width == 4 else [
                        f"Column {index}" for index in range(1, width + 1)
                    ]
                    table_start = len(page_parts)
                    page_parts.append(f"Extracted table {table_number} (page {page_number}):")
                    row_number = 0
                    for row in normalized_rows:
                        values = (row + [""] * width)[:width]
                        if values[0].casefold() == "csf element":
                            continue
                        row_number += 1
                        fields = [
                            f"{columns[index]}: {value}"
                            for index, value in enumerate(values)
                            if value
                        ]
                        if fields:
                            page_parts.append(f"Row {row_number}: " + " | ".join(fields))
                    table_texts.append(" ".join(page_parts[table_start:]))
                cursor = max(cursor, bottom)

            if cursor < page.bbox[3]:
                prose = page.crop((page.bbox[0], cursor, page.bbox[2], page.bbox[3])).extract_text()
                if prose and prose.strip():
                    cleaned_prose = clean(prose)
                    table_text = " ".join(" ".join(table_texts).split()).casefold()
                    remaining_lines = [
                        line for line in cleaned_prose.splitlines()
                        if not line.strip().isdigit()
                        and not (
                            line.strip()
                            and " ".join(line.split()).casefold() in table_text
                        )
                    ]
                    cleaned_prose = clean("\n".join(remaining_lines))
                    if cleaned_prose:
                        page_parts.append(cleaned_prose)

            printed_page = _printed_page_number(page)
            page_marker = f"[[PAGE:{page_number};PRINTED:{printed_page}]]"
            page_text = clean("\n\n".join(page_parts))
            sections.append((f"Page {page_number}", f"{page_marker}\n{page_text}"))

    print(f"NIST table extraction: {table_count} tables found")
    return sections


def write_raw(src, sections):
    RAW.mkdir(parents=True, exist_ok=True)
    lines = [
        f"title: {src['title']}",
        f"source_url: {src.get('cite_url', src['url'])}",
        f"source_type: {src['type']}",
        f"retrieved: {date.today().isoformat()}",
        "---",
    ]
    for heading, body in sections:
        lines += [f"## {heading}", body, ""]
    (RAW / f"{src['id']}.md").write_text("\n".join(lines), encoding="utf-8")


def main():
    for src in SOURCES:
        response = requests.get(src["url"], headers=HEADERS, timeout=30)
        response.raise_for_status()
        if src.get("format") == "pdf":
            pdf_path = RAW / f"{src['id']}.pdf"
            pdf_path.parent.mkdir(parents=True, exist_ok=True)
            pdf_path.write_bytes(response.content)
            sections = extract_pdf(response.content)
        else:
            sections = extract_html(response.content)
        write_raw(src, sections)
        print(f"{src['id']}: {len(sections)} sections")
        time.sleep(1)                        # be polite: one request per second


if __name__ == "__main__":
    main()
