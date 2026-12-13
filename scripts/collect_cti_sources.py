"""Collect CISA KEV, matching NVD CVEs, and recent CISA advisories."""

import json
import argparse
import html
import logging
import re
import time
import xml.etree.ElementTree as ET
from datetime import date
from pathlib import Path
from urllib.parse import urlparse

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


def write_record(
    document_id, title, url, source_type, version, text, *,
    section="Intel", metadata=None,
):
    """Write one curated document using the existing build_sources format."""
    safe_id = re.sub(r"[^a-zA-Z0-9_-]+", "_", document_id)
    path = CURATED / f"{safe_id}.md"
    fields = [
        f"title: {title}", f"source_url: {url}",
        f"source_type: {source_type}", f"retrieved: {date.today().isoformat()}",
        f"version: {version}",
    ]
    fields.extend(
        f"{key}: {json.dumps(value, ensure_ascii=False) if isinstance(value, list) else value}"
        for key, value in (metadata or {}).items()
        if value is not None and str(value).strip()
    )
    content = "\n".join([*fields, "---", f"## {section}", text.strip(), ""])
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
    response = session.get(
        url, headers={"User-Agent": requests.utils.default_user_agent()},
        timeout=(10, 30),
    )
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


def csaf_url_for_advisory(url):
    """Return the official CISA CSAF JSON URL for an ICS advisory page."""
    slug = Path(urlparse(url).path).name.lower()
    match = re.fullmatch(r"ics(?:a|ma)-(\d{2})-\d{3}-\d{2}", slug)
    if not match:
        return None
    year = 2000 + int(match.group(1))
    return (
        "https://raw.githubusercontent.com/cisagov/CSAF/develop/"
        f"csaf_files/OT/white/{year}/{slug}.json"
    )


def index_csaf_products(product_tree):
    """Map CSAF product IDs to readable names, preserving vendor/version."""
    products = {}

    def visit(branches, parents=()):
        for branch in branches or []:
            label = branch.get("name", "").strip()
            path = (*parents, label) if label else parents
            product = branch.get("product")
            if isinstance(product, dict) and product.get("product_id"):
                product_id = product["product_id"]
                products[product_id] = product.get("name") or " > ".join(path)
            visit(branch.get("branches", []), path)

    visit(product_tree.get("branches", []))
    return products


def index_csaf_product_vendors(product_tree):
    """Map affected product IDs to the supplier branch that contains them."""
    vendors_by_product = {}

    def visit(branches, supplier=""):
        for branch in branches or []:
            category = branch.get("category", "").casefold()
            name = branch.get("name", "").strip()
            current_supplier = name if category == "vendor" and name else supplier
            product = branch.get("product")
            if isinstance(product, dict) and product.get("product_id") and current_supplier:
                suppliers = vendors_by_product.setdefault(product["product_id"], [])
                if current_supplier not in suppliers:
                    suppliers.append(current_supplier)
            visit(branch.get("branches", []), current_supplier)

    visit(product_tree.get("branches", []))
    return vendors_by_product


def format_csaf_advisory(data):
    """Render CSAF as one advisory summary plus one record per CVE."""
    document = data.get("document", {})
    vulnerabilities = data.get("vulnerabilities", [])
    if not isinstance(vulnerabilities, list) or not vulnerabilities:
        return None

    product_tree = data.get("product_tree") or {}
    product_names = index_csaf_products(product_tree)
    product_vendors = index_csaf_product_vendors(product_tree)

    def names_for(product_ids):
        return [product_names.get(product_id, product_id) for product_id in product_ids or []]

    common_sections = []
    top_notes = document.get("notes", [])
    summaries = [
        note.get("text", "").strip()
        for note in top_notes
        if note.get("category") == "summary" and note.get("text", "").strip()
    ]
    if summaries:
        common_sections.append("Advisory summary:\n" + "\n\n".join(dict.fromkeys(summaries)))

    recommendations = [
        note.get("text", "").strip()
        for note in top_notes
        if note.get("title", "").casefold() == "recommended practices"
        and note.get("text", "").strip()
    ]
    if recommendations:
        common_sections.append(
            "CISA recommended practices:\n- "
            + "\n- ".join(dict.fromkeys(recommendations))
        )

    vulnerability_records = []
    advisory_id = (
        document.get("tracking", {}).get("id")
        or document.get("title")
        or "avis CSAF sans identifiant"
    )
    for vulnerability in vulnerabilities:
        cve = vulnerability.get("cve", "CVE non précisée")
        block = [f"CVE: {cve}"]
        cwe = vulnerability.get("cwe", {})
        if cwe.get("id") or cwe.get("name"):
            block.append(f"CWE: {cwe.get('id', '')} {cwe.get('name', '')}".strip())

        for note in vulnerability.get("notes", []):
            if note.get("category") in {"summary", "description", "details"}:
                title = note.get("title", "Vulnerability details").strip()
                text = note.get("text", "").strip()
                if text and title.casefold() != "ssvc":
                    block.append(f"{title}: {text}")

        statuses = vulnerability.get("product_status", {})
        affected_product_ids = statuses.get("known_affected", [])
        affected = names_for(affected_product_ids)
        unresolved_product_ids = list(dict.fromkeys(
            product_id
            for product_id in affected_product_ids or []
            if product_id not in product_names
        ))
        if unresolved_product_ids:
            logging.getLogger(__name__).warning(
                "CSAF advisory %s: known_affected product IDs absent from product_tree: %s",
                advisory_id,
                unresolved_product_ids,
            )
        vendors = list(dict.fromkeys(
            supplier
            for product_id in affected_product_ids or []
            for supplier in product_vendors.get(product_id, [])
        ))
        vendor = vendors[0] if len(vendors) == 1 and not unresolved_product_ids else ""
        if affected:
            block.append("Known affected products/versions:\n- " + "\n- ".join(affected))

        other_statuses = {
            status: names_for(product_ids)
            for status, product_ids in statuses.items()
            if status != "known_affected" and product_ids
        }
        for status, products in other_statuses.items():
            block.append(f"Products with status '{status}':\n- " + "\n- ".join(products))

        scores = []
        for score in vulnerability.get("scores", []):
            for key in ("cvss_v4", "cvss_v3", "cvss_v2"):
                cvss = score.get(key, {})
                if cvss:
                    scores.append(
                        f"CVSS {cvss.get('version', key.removeprefix('cvss_'))}: "
                        f"{cvss.get('baseScore', 'score inconnu')} "
                        f"({cvss.get('baseSeverity', 'sévérité inconnue')})"
                    )
        if scores:
            block.append("Scores: " + "; ".join(dict.fromkeys(scores)))

        remediations = []
        for remediation in vulnerability.get("remediations", []):
            details = remediation.get("details", "").strip()
            if not details:
                continue
            category = remediation.get("category", "remediation")
            applicable = names_for(remediation.get("product_ids", []))
            applies_to = ", ".join(applicable) if applicable else "produits non précisés"
            remediations.append(f"- {category}; s'applique à {applies_to}: {details}")
        if remediations:
            block.append("Remediations:\n" + "\n".join(remediations))

        description = " ".join(
            note.get("text", "") for note in vulnerability.get("notes", [])
        )
        component_match = re.search(r"\b(OpenSSH|sshd)\b", description, re.I)
        cwe_id = cwe.get("id", "").strip()
        is_siemens_simatic = (
            vendor.casefold() == "siemens"
            and any(re.search(r"\bSIMATIC\b", product, re.I) for product in affected)
        )
        vulnerability_records.append({
            "cve_id": cve,
            "text": "\n".join(block).strip(),
            "metadata": {
                "vendor": vendor,
                "vendors": vendors,
                "product": document.get("title", ""),
                "component": (
                    "sshd (OpenSSH)"
                    if component_match and "sshd" in description.casefold()
                    else component_match.group(1) if component_match else ""
                ),
                "affected_versions": "; ".join(affected),
                "remediation_scope": "product_specific",
                "scope_label": "Siemens SIMATIC" if is_siemens_simatic else vendor,
                "cwe_id": cwe_id,
                "cwe_attribution": "CISA CSAF advisory",
            },
        })

    return {
        "summary": "\n\n".join(common_sections).strip(),
        "vulnerabilities": vulnerability_records,
    }


def extract_csaf_advisory(session, advisory_url):
    """Fetch and format CISA's machine-readable CSAF JSON, when available."""
    csaf_url = csaf_url_for_advisory(advisory_url)
    if not csaf_url:
        return None

    response = session.get(csaf_url, timeout=(10, 30))
    if response.status_code == 404:
        return None
    response.raise_for_status()
    data = response.json()
    formatted = format_csaf_advisory(data)
    if not formatted:
        return None

    csaf_dir = RAW / "csaf"
    csaf_dir.mkdir(parents=True, exist_ok=True)
    slug = Path(urlparse(advisory_url).path).name.lower()
    (csaf_dir / f"{slug}.json").write_text(
        json.dumps(data, ensure_ascii=False, indent=2), encoding="utf-8"
    )
    return formatted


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
    response = session.get(
        CISA_FEED_URL,
        headers={"User-Agent": requests.utils.default_user_agent()},
        timeout=(10, 30),
    )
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
            csaf_content = extract_csaf_advisory(session, link)
            if csaf_content:
                print(f"CSAF structuré utilisé : {link}")
                advisory_id = f"cisa_advisory_{guid}"
                summary_text = csaf_content["summary"] or (
                    "Advisory-level summary unavailable in CSAF. "
                    "See the CVE-specific records for vulnerability details."
                )
                write_record(
                    advisory_id, f"CISA Advisory - {title}", link,
                    "cisa_advisory", published, summary_text,
                    section="Advisory summary",
                )
                for vulnerability in csaf_content["vulnerabilities"]:
                    cve_id = vulnerability["cve_id"]
                    write_record(
                        f"{advisory_id}_{cve_id}",
                        f"CISA Advisory - {title} - {cve_id}",
                        link, "cisa_advisory", published, vulnerability["text"],
                        section=cve_id,
                        metadata=vulnerability.get("metadata"),
                    )
                saved += 1
                continue
            advisory_body = extract_advisory_page(session, link, summary)
        except requests.RequestException as exc:
            print(f"CSAF/page CISA non récupéré ({link}) : {exc}; résumé RSS utilisé")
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
        with requests.Session() as session:
            collect_advisories(session)
        return
    with requests.Session() as session:
        session.headers.update(HEADERS)
        cve_ids = collect_kev(session)
        collect_nvd(session, cve_ids)
        collect_advisories(session)


if __name__ == "__main__":
    main()
