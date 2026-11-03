"""Curate the collected OWASP credential-stuffing cheat sheet."""

import re
from pathlib import Path

from src.config import ROOT
from src.text_processing import normalize_text

RAW_PATH = ROOT / "data" / "raw" / "owasp_credential_stuffing.md"
CURATED_PATH = ROOT / "data" / "curated" / "owasp_credential_stuffing.md"


def main():
    raw = RAW_PATH.read_text(encoding="utf-8")
    header, separator, body = raw.partition("\n---\n")
    if not separator:
        raise SystemExit(f"En-tête de source invalide : {RAW_PATH}")

    metadata = dict(
        line.split(": ", 1) for line in header.splitlines() if ": " in line
    )
    sections = re.findall(r"(?ms)^## (.+?)\s*\n(.*?)(?=^## |\Z)", body)
    if not sections:
        raise SystemExit("Aucune section trouvée dans la fiche OWASP")

    output = [
        f"title: {metadata['title']}",
        f"source_url: {metadata['source_url']}",
        f"source_type: {metadata['source_type']}",
        f"retrieved: {metadata.get('retrieved', '')}",
        "version: OWASP Credential Stuffing Prevention Cheat Sheet",
        "---",
    ]
    for title, content in sections:
        if title.strip().casefold() == "references":
            continue
        content = normalize_text(content)
        if content:
            output.extend([f"## {title.strip()}", content, ""])

    CURATED_PATH.parent.mkdir(parents=True, exist_ok=True)
    CURATED_PATH.write_text("\n".join(output), encoding="utf-8")
    print(f"{CURATED_PATH.name}: {len(sections)} sections")


if __name__ == "__main__":
    main()
