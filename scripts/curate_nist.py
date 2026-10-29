
"""Select useful NIST incident-response sections for the RAG corpus."""

import re
from collections import Counter
from datetime import date

from src.config import ROOT
from src.text_processing import normalize_text

RAW_PATH = ROOT / "data" / "raw" / "nist_sp800_61r3.md"
CURATED_PATH = ROOT / "data" / "curated" / "nist_sp800_61r3.md"

KEEP = [
    "2.2. Incident Response Roles and Responsibilities",
    "3.1. Preparation and Lessons Learned",
    "3.2. Incident Response",
]


def main():
    text = RAW_PATH.read_text(encoding="utf-8")
    pages = re.findall(
        r"(?ms)^## Page (\d+)\s*\n(.*?)(?=^## Page \d+\s*$|\Z)",
        text,
    )
    if not pages:
        raise SystemExit("Aucune page NIST trouvée dans le fichier brut")

    # Les en-têtes courants sont répétés dans l'extraction PDF. On retire les
    # lignes récurrentes et les variantes connues avant de chercher les sections.
    page_lines = [[line.strip() for line in body.splitlines()] for _, body in pages]
    repeated = Counter(line for lines in page_lines for line in set(lines) if line)
    recurring = {line for line, count in repeated.items() if count >= 4}
    noise = re.compile(
        r"^(?:NIST SP 800-61r3 Incident Response Recommendations and|"
        r"April 2025 Considerations for Cyber Risk Management|"
        r"NIST SP 800-61r3|\d{1,3})$"
    )
    cleaned_pages = []
    for lines in page_lines:
        kept = [line for line in lines if line not in recurring and not noise.match(line)]
        cleaned_pages.append("\n".join(kept))
    full_text = "\n".join(cleaned_pages)
    sections = []

    for title in KEEP:
        pattern = re.compile(
            rf"(?m)^\s*{re.escape(title)}\s*$"
        )
        match = pattern.search(full_text)

        if not match:
            raise SystemExit(f"Titre introuvable : {title}")

        next_heading = re.search(
            r"(?m)^\s*(?:\d+\.\d+\.|References\b|Appendix [A-C]\.)",
            full_text[match.end():],
        )
        end = (
            match.end() + next_heading.start()
            if next_heading
            else len(full_text)
        )
        body = full_text[match.end():end].strip()
        body = re.sub(r"[ \t]+\n", "\n", body)
        body = re.sub(r"\n{3,}", "\n\n", body)
        # PDF table extraction repeats this note for many rows; keep it once.
        lines = body.splitlines()
        note = "Medium N1: See the notes for PR."
        seen_note = False
        cleaned = []
        for line in lines:
            if line.strip() == note:
                if seen_note:
                    continue
                seen_note = True
            cleaned.append(line)
        body = normalize_text("\n".join(cleaned))
        sections.append((title, body))

    header = [
        "title: NIST SP 800-61 Rev. 3",
        "source_url: https://csrc.nist.gov/pubs/sp/800/61/r3/final",
        "source_type: nist",
        f"retrieved: {date.today().isoformat()}",
        "version: Rev. 3",
        "---",
    ]

    output = header[:]
    for title, body in sections:
        output.extend([f"## {title}", body, ""])

    CURATED_PATH.parent.mkdir(parents=True, exist_ok=True)
    CURATED_PATH.write_text("\n".join(output), encoding="utf-8")
    print(f"NIST curé : {CURATED_PATH}")
    print(f"Sections sélectionnées : {len(sections)}")


if __name__ == "__main__":
    main()
