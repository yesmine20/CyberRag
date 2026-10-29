"""Collecte la fiche OWASP Logging Cheat Sheet depuis sa source Markdown (GitHub)
et genere data/curated/owasp_logging.md avec les sections choisies.

Usage : python -m scripts.collect_owasp
"""
import re
from datetime import date

import requests

from src.config import ROOT
from src.text_processing import normalize_text

MD_URL = 'https://raw.githubusercontent.com/OWASP/CheatSheetSeries/master/cheatsheets/Logging_Cheat_Sheet.md'
PAGE_URL = 'https://cheatsheetseries.owasp.org/cheatsheets/Logging_Cheat_Sheet.html'
RAW_PATH = ROOT / 'data' / 'raw' / 'owasp_logging.md'
CURATED_PATH = ROOT / 'data' / 'curated' / 'owasp_logging.md'

# Les sections retenues (titres exacts). C'est ICI que se fait la curation.
KEEP = [
    'Security use cases',
    'Which events to log',
    'Event attributes',
    'Data to exclude',
    'Monitoring of events',
    'Log Injection',
]

MD_LINK = re.compile(r'\[([^\]]+)\]\([^)]*\)')


def download():
    RAW_PATH.parent.mkdir(parents=True, exist_ok=True)
    response = requests.get(MD_URL, timeout=60)
    response.raise_for_status()
    text = response.content.decode("utf-8")
    for term in ["credential-based", "credential-stuffing", "password-spraying"]:
      print(term, term in text)
    RAW_PATH.write_text(text, encoding="utf-8")
    print("Source Markdown enregistree :", RAW_PATH)
    return text


def split_sections(text):
    # coupe aux titres de niveau 2 (##) et 3 (###) ; les #### restent dans leur section
    parts = re.split(r'(?m)^#{2,3} (.+)$', text)
    return {parts[i].strip(): parts[i + 1] for i in range(1, len(parts), 2)}



def clean(body):
    # Remplacer les liens Markdown par leur texte visible
    body = MD_LINK.sub(r'\1', body)

    return normalize_text(body)


def main():
    text = download()
    sections = split_sections(text)

    missing = [name for name in KEEP if name not in sections]
    if missing:
        raise SystemExit(f'Sections introuvables (la fiche a change ?) : {missing}')

    header = [
        'title: OWASP Logging Cheat Sheet',
        f'source_url: {PAGE_URL}',
        'source_type: owasp',
        f'retrieved: {date.today().isoformat()}',
        f'version: OWASP Cheat Sheet Series (GitHub master), retrieved {date.today().isoformat()}',
        '---',
    ]
    body = []
    for name in KEEP:
        body += [f'## {name}', clean(sections[name]), '']
    CURATED_PATH.parent.mkdir(parents=True, exist_ok=True)
    CURATED_PATH.write_text('\n'.join(header + body), encoding='utf-8')
    print(f'{CURATED_PATH.name}: {len(KEEP)} sections')


if __name__ == '__main__':
    main()
