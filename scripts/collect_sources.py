"""Download source pages and write human-reviewable section files to data/raw/."""
import copy
import io
import re
import time
from datetime import date
from pathlib import Path

import requests
from bs4 import BeautifulSoup
from pypdf import PdfReader

RAW = Path(__file__).resolve().parent.parent / "data" / "raw"
HEADERS = {"User-Agent": "cyber-alert-rag/0.1 (student project; contact: your_email@example.com)"}

SOURCES = [
    {"id": "mitre_t1110", "title": "Brute Force (T1110)", "type": "mitre_attack",
     "url": "https://attack.mitre.org/techniques/T1110/"},
    {"id": "mitre_t1110_001", "title": "Password Guessing (T1110.001)", "type": "mitre_attack",
     "url": "https://attack.mitre.org/techniques/T1110/001/"},
    {"id": "mitre_t1110_002", "title": "Password Cracking (T1110.002)", "type": "mitre_attack",
     "url": "https://attack.mitre.org/techniques/T1110/002/"},
    {"id": "mitre_t1110_003", "title": "Password Spraying (T1110.003)", "type": "mitre_attack",
     "url": "https://attack.mitre.org/techniques/T1110/003/"},
    {"id": "mitre_t1110_004", "title": "Credential Stuffing (T1110.004)", "type": "mitre_attack",
     "url": "https://attack.mitre.org/techniques/T1110/004/"},
    {"id": "owasp_logging", "title": "OWASP Logging Cheat Sheet", "type": "owasp",
     "url": "https://cheatsheetseries.owasp.org/cheatsheets/Logging_Cheat_Sheet.html"},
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
    return re.sub(r"[ \t]+", " ", text).strip()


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


def extract_pdf(content: bytes):
    reader = PdfReader(io.BytesIO(content))
    return [(f"Page {i + 1}", clean(page.extract_text() or "")) for i, page in enumerate(reader.pages)]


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
            sections = extract_pdf(response.content)
        else:
            sections = extract_html(response.content)
        write_raw(src, sections)
        print(f"{src['id']}: {len(sections)} sections")
        time.sleep(1)                        # be polite: one request per second


if __name__ == "__main__":
    main()