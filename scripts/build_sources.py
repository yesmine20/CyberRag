import json
import re
from pathlib import Path

from src.text_processing import normalize_text

ROOT = Path(__file__).resolve().parent.parent
CURATED = ROOT / "data" / "curated"
OUT = ROOT / "data" / "knowledge_base" / "sources.jsonl"
PAUSED_SOURCE_TYPES = {"nist"}


def slug(text: str) -> str:
    return re.sub(r"[^a-z0-9]+", "_", text.lower()).strip("_")


def parse(path: Path):
    head, _, body = path.read_text(encoding="utf-8").partition("\n---\n")
    meta = dict(line.split(": ", 1) for line in head.splitlines() if ": " in line)
    sections, current = [], None
    for line in body.splitlines():
        if line.startswith("## "):
            current = [line[3:].strip(), []]
            sections.append(current)
        elif current is not None:
            current[1].append(line)
    if not sections and body.strip():
        sections.append(("Content", body.splitlines()))
    return meta, [(h, normalize_text("\n".join(b))) for h, b in sections]


def extract_record_metadata(meta, heading, text, path):
    """Expose stable source and CTI identifiers as JSONL metadata fields."""
    record_meta = {
        "section": heading,
        "content_kind": "prose",
        "source_record_id": path.stem,
    }
    source_type = meta.get("source_type", "")
    if source_type in {"cisa_kev", "nvd_cve"}:
        cve = re.search(r"\bCVE-\d{4}-\d{4,}\b", text, re.I)
        if cve:
            record_meta["cve_id"] = cve.group(0).upper()
        for label, key in (
            ("Vendor", "vendor"), ("Product", "product"),
            ("Date added to CISA KEV", "date_added"),
            ("Due date", "due_date"), ("Known ransomware use", "known_ransomware_campaign_use"),
            ("Published", "published_at"), ("Last modified", "modified_at"),
            ("Status", "vulnerability_status"),
        ):
            value = re.search(rf"(?m)^{re.escape(label)}:\s*(.+)$", text)
            if value and value.group(1).strip():
                record_meta[key] = value.group(1).strip()
        scores = re.search(r"(?m)^CVSS:\s*(.+)$", text)
        if scores:
            record_meta["cvss_summary"] = scores.group(1).strip()
        record_meta["data_category"] = "known_exploited_vulnerability" if source_type == "cisa_kev" else "vulnerability_record"
    elif source_type == "cisa_advisory":
        published = re.search(r"(?m)^Published:\s*(.+)$", text)
        if published:
            record_meta["published_at"] = published.group(1).strip()
        cve = re.search(r"(?m)^CVE:\s*(CVE-\d{4}-\d{4,})\b", text, re.I)
        if cve:
            record_meta["cve_id"] = cve.group(1).upper()
            record_meta["data_category"] = "advisory_vulnerability"
        else:
            record_meta["data_category"] = "threat_advisory"
    elif source_type == "mitre_attack":
        technique = re.search(r"\bT\d{4}(?:\.\d{3})?\b", path.stem.upper())
        if technique:
            record_meta["attack_id"] = technique.group(0)
        record_meta["data_category"] = "attack_technique_reference"
    elif source_type == "owasp":
        record_meta["data_category"] = "application_security_guidance"
    return record_meta


def main():
    records, seen = [], set()
    for path in sorted(CURATED.rglob("*.md")):
        meta, sections = parse(path)
        if meta.get("source_type", "").casefold() in PAUSED_SOURCE_TYPES:
            continue
        for heading, text in sections:
            if not text:
                continue
            doc_id = f"{path.stem}__{slug(heading)}"
            if doc_id in seen:
                raise ValueError(f"Duplicate document_id: {doc_id} (rename one heading)")
            seen.add(doc_id)
            record = {
                "document_id": doc_id,
                "title": f'{meta["title"]} - {heading}',
                "source_url": meta["source_url"],
                "source_type": meta["source_type"],
                "retrieved": meta.get("retrieved", ""),
                "version": meta.get("version", ""),
                "text": text,
            }
            record.update(extract_record_metadata(meta, heading, text, path))
            records.append(record)
    OUT.parent.mkdir(parents=True, exist_ok=True)
    OUT.write_text("\n".join(json.dumps(r, ensure_ascii=False) for r in records) + "\n", encoding="utf-8")
    print(f"Wrote {len(records)} records to {OUT}")


if __name__ == "__main__":
    main()
