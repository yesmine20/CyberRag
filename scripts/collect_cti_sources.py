"""Collect CISA KEV, matching NVD CVEs, and recent CISA advisories."""

import json
import argparse
import html
import re
import time
import xml.etree.ElementTree as ET
from datetime import date
from pathlib import Path

import requests
from bs4 import BeautifulSoup

ROOT = Path(__file__).resolve().parents[1]
RAW = ROOT / "data" / "raw" / "cti"
CURATED = ROOT / "data" / "curated" / "cti"
KEV_URL = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
NVD_URL = "https://services.nvd.nist.gov/rest/json/cves/2.0"
CISA_FEED_URL = "https://www.cisa.gov/cybersecurity-advisories/all.xml"
ADVISORY_LIMIT = 25
HEADERS = {"User-Agent": "Mozilla/5.0 (compatible; CyberAG-CTI/0.1)"}


def write_record(document_id, title, url, source_type, version, text):
    """Write one curated document using the existing build_sources format."""
    safe_id = re.sub(r"[^a-zA-Z0-9_-]+", "_", document_id)
    path = CURATED / f"{safe_id}.md"
    content = "\n".join([
        f"title: {title}", f"source_url: {url}",
        f"source_type: {source_type}", f"retrieved: {date.today().isoformat()}",
        f"version: {version}", "---", "## Intel", text.strip(), "",
    ])
    path.write_text(content, encoding="utf-8")


def collect_kev(session):
    response = session.get(KEV_URL, timeout=45)
    response.raise_for_status()
    catalog = response.json()
    (RAW / "cisa_kev.json").write_text(
        json.dumps(catalog, ensure_ascii=False, indent=2), encoding="utf-8"
    )
    entries = catalog.get("vulnerabilities", [])
    for item in entries:
        cve = item["cveID"]
        details = [
            f"CVE: {cve}", f"Vendor: {item.get('vendorProject', '')}",
            f"Product: {item.get('product', '')}",
            f"Vulnerability: {item.get('vulnerabilityName', '')}",
            f"Date added to CISA KEV: {item.get('dateAdded', '')}",
            f"Known ransomware use: {item.get('knownRansomwareCampaignUse', '')}",
            f"Required action: {item.get('requiredAction', '')}",
            f"Due date: {item.get('dueDate', '')}",
            f"Description: {item.get('shortDescription', '')}",
            f"Notes: {item.get('notes', '')}",
        ]
        write_record(
            f"cisa_kev_{cve}", f"CISA KEV - {cve}",
            "https://www.cisa.gov/known-exploited-vulnerabilities-catalog",
            "cisa_kev", catalog.get("catalogVersion", ""), "\n".join(details),
        )
    print(f"CISA KEV: {len(entries)} CVE enregistrées (catalogue {catalog.get('catalogVersion')})")
    return sorted({item["cveID"] for item in entries})


def collect_nvd(session, cve_ids):
    """Fetch NVD records in batches of up to 100 CVE IDs."""
    (RAW / "nvd").mkdir(parents=True, exist_ok=True)
    saved = 0
    for start in range(0, len(cve_ids), 100):
        batch = cve_ids[start:start + 100]
        response = session.get(
            NVD_URL, params={"cveIds": ",".join(batch)}, timeout=60
        )
        response.raise_for_status()
        data = response.json()
        (RAW / "nvd" / f"batch_{start // 100:04d}.json").write_text(
            json.dumps(data, ensure_ascii=False, indent=2), encoding="utf-8"
        )
        for item in data.get("vulnerabilities", []):
            cve = item.get("cve", {})
            cve_id = cve.get("id")
            descriptions = cve.get("descriptions", [])
            description = next((d["value"] for d in descriptions if d.get("lang") == "en"), "")
            metrics = cve.get("metrics", {})
            score_lines = []
            for metric_name, entries in metrics.items():
                for metric in entries[:1]:
                    cvss = metric.get("cvssData", {})
                    if cvss.get("baseScore") is not None:
                        score_lines.append(
                            f"{metric_name}: CVSS {cvss.get('version')} "
                            f"{cvss['baseScore']} ({cvss.get('baseSeverity', 'severity inconnue')})"
                        )
            references = [ref.get("url", "") for ref in cve.get("references", [])[:10]]
            text = "\n".join([
                f"CVE: {cve_id}", f"Published: {cve.get('published', '')}",
                f"Last modified: {cve.get('lastModified', '')}",
                f"Status: {cve.get('vulnStatus', '')}",
                f"Description: {description}",
                "CVSS: " + ("; ".join(score_lines) if score_lines else "not provided"),
                "References:\n" + "\n".join(references),
            ])
            write_record(
                f"nvd_{cve_id}", f"NVD CVE - {cve_id}",
                f"https://nvd.nist.gov/vuln/detail/{cve_id}", "nvd_cve",
                cve.get("sourceIdentifier", "NVD API 2.0"), text,
            )
            saved += 1
        print(f"NVD: lot {start // 100 + 1}, {len(data.get('vulnerabilities', []))} CVE")
        if start + 100 < len(cve_ids):
            time.sleep(6)
    print(f"NVD: {saved} enregistrements associés aux CVE KEV")


def extract_advisory_page(session, url, fallback_summary):
    """Extract readable advisory blocks from the linked CISA page."""
    response = requests.get(url, timeout=45)
    response.raise_for_status()
    soup = BeautifulSoup(response.content, "html.parser")
    for tag in soup(["script", "style", "nav", "header", "footer", "aside", "form"]):
        tag.decompose()

    root = soup.select_one("main article") or soup.find("article") or soup.find("main")
    if root is None:
        print(f"Page CISA sans conteneur d'article ({url}); contenu RSS structuré utilisé")
        return fallback_summary

    blocks = []
    for element in root.find_all(["h1", "h2", "h3", "h4", "p", "li", "tr"]):
        if element.name == "li" and element.find_parent("li"):
            continue
        if element.name == "tr":
            cells = [cell.get_text(" ", strip=True) for cell in element.find_all(["th", "td"], recursive=False)]
            value = " | ".join(cell for cell in cells if cell)
            if value:
                blocks.append(f"Table row: {value}")
            continue
        value = element.get_text(" ", strip=True)
        if not value:
            continue
        if element.name.startswith("h"):
            blocks.append(f"{value}:")
        elif element.name == "li":
            blocks.append(f"- {value}")
        else:
            blocks.append(value)

    # Remove only immediately repeated extraction artifacts; repeated material
    # under different affected products remains attributed to the source.
    unique_blocks = []
    for block in blocks:
        if not unique_blocks or block != unique_blocks[-1]:
            unique_blocks.append(block)
    extracted = "\n\n".join(unique_blocks).strip()
    if len(extracted) < 400:
        print(f"Contenu de page CISA trop court ({url}); contenu RSS structuré utilisé")
        return fallback_summary
    return extracted


def format_advisory_markup(markup):
    """Preserve headings, paragraphs, lists, and table rows from RSS HTML."""
    decoded = html.unescape(markup)
    soup = BeautifulSoup(decoded, "html.parser")
    blocks = []
    for element in soup.find_all(["h1", "h2", "h3", "h4", "p", "li", "tr"]):
        if element.name == "li" and element.find_parent("li"):
            continue
        if element.name == "tr":
            cells = [cell.get_text(" ", strip=True) for cell in element.find_all(["th", "td"], recursive=False)]
            value = " | ".join(cell for cell in cells if cell)
            if value:
                blocks.append(f"Table row: {value}")
            continue
        value = element.get_text(" ", strip=True)
        if not value:
            continue
        if element.name.startswith("h"):
            blocks.append(f"{value}:")
        elif element.name == "li":
            blocks.append(f"- {value}")
        else:
            blocks.append(value)

    if not blocks:
        plain = soup.get_text(" ", strip=True)
        # Some CISA feed entries contain HTML-escaped plain text rather than
        # block markup; add boundaries before known section labels.
        plain = re.sub(
            r"\s+(View CSAF Summary|Background|Vulnerabilities|Affected Products|"
            r"Remediations|Additional Metrics|Acknowledgments|Recommended Practices)\b",
            r"\n\n\1\n",
            plain,
        )
        return plain.strip()

    # CISA's RSS sometimes repeats identical remediation blocks for each
    # affected product version. Keep the affected-version list and one copy
    # of each exact block; preserve any wording that differs.
    unique_blocks = []
    seen_blocks = set()
    for block in blocks:
        if block not in seen_blocks:
            unique_blocks.append(block)
            seen_blocks.add(block)
    return "\n\n".join(unique_blocks).strip()


def collect_advisories(session):
    # CISA's feed contains rich/flattened item descriptions and may return 403
    # for custom User-Agent values, so use the standard Requests headers here.
    response = requests.get(CISA_FEED_URL, timeout=45)
    response.raise_for_status()
    (RAW / "cisa_advisories.xml").write_bytes(response.content)
    root = ET.fromstring(response.content)
    items = root.findall(".//item")[:ADVISORY_LIMIT]
    saved = 0
    for item in items:
        title = (item.findtext("title") or "").strip()
        link = (item.findtext("link") or "").strip()
        guid = (item.findtext("guid") or link or title).strip()
        published = (item.findtext("pubDate") or "").strip()
        description_markup = item.findtext("description") or ""
        summary = format_advisory_markup(description_markup)
        if not title or not link:
            continue
        try:
            advisory_body = extract_advisory_page(session, link, summary)
        except requests.RequestException as exc:
            print(f"Avis CISA non récupéré ({link}) : {exc}; résumé RSS utilisé")
            advisory_body = summary
        text = f"Title: {title}\nPublished: {published}\nURL: {link}\n\n{advisory_body}"
        write_record(
            f"cisa_advisory_{guid}", f"CISA Advisory - {title}", link,
            "cisa_advisory", published, text,
        )
        saved += 1
    print(f"CISA Advisories: {saved} avis récents enregistrés (limite {ADVISORY_LIMIT})")


def main():
    RAW.mkdir(parents=True, exist_ok=True)
    CURATED.mkdir(parents=True, exist_ok=True)
    parser = argparse.ArgumentParser(description="Collect CTI source feeds")
    parser.add_argument(
        "--advisories-only", action="store_true",
        help="Refresh only CISA advisories without refetching KEV/NVD",
    )
    args = parser.parse_args()
    if args.advisories_only:
        collect_advisories(requests.Session())
        return
    with requests.Session() as session:
        session.headers.update(HEADERS)
        cve_ids = collect_kev(session)
        collect_nvd(session, cve_ids)
        collect_advisories(session)


if __name__ == "__main__":
    main()
