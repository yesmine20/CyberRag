"""Genere des fichiers 'cures' MITRE ATT&CK a partir du bundle STIX officiel.

Usage : python -m scripts.collect_mitre_stix            (utilise data/raw/enterprise-attack.json)
        python -m scripts.collect_mitre_stix --refresh  (re-telecharge le bundle)
"""
import json
import re
import sys
from collections import defaultdict
from datetime import date

import requests

from src.config import ROOT

STIX_URL = 'https://raw.githubusercontent.com/mitre-attack/attack-stix-data/master/enterprise-attack/enterprise-attack.json'
RAW_PATH = ROOT / 'data' / 'raw' / 'enterprise-attack.json'
CURATED_DIR = ROOT / 'data' / 'curated'

# Techniques racines a extraire. Leurs sous-techniques sont ajoutees automatiquement.
ROOT_TECHNIQUES = ['T1110']

CITATION = re.compile(r'\s*\(Citation: [^)]*\)')
MD_LINK = re.compile(r'\[([^\]]+)\]\(https?://[^)]*\)')


def download_bundle():
    RAW_PATH.parent.mkdir(parents=True, exist_ok=True)
    print('Telechargement du bundle STIX (environ 55 Mo)...')
    with requests.get(STIX_URL, stream=True, timeout=120) as response:
        response.raise_for_status()
        with RAW_PATH.open('wb') as f:
            for block in response.iter_content(chunk_size=1 << 20):
                f.write(block)
    print('Bundle enregistre :', RAW_PATH)


def clean(text):
    text = CITATION.sub('', text)          # retire (Citation: ...)
    text = MD_LINK.sub(r'\1', text)        # [texte](url) -> texte
    text = text.replace('<code>', '').replace('</code>', '')
    text = re.sub(r'[ \t]+', ' ', text)
    return text.strip()


def active(obj):
    return not obj.get('revoked') and not obj.get('x_mitre_deprecated')


def attack_id(obj):
    for ref in obj.get('external_references', []):
        if ref.get('source_name') == 'mitre-attack':
            return ref.get('external_id')
    return None


def attack_url(obj):
    for ref in obj.get('external_references', []):
        if ref.get('source_name') == 'mitre-attack':
            return ref.get('url')
    return None


def main():
    if '--refresh' in sys.argv or not RAW_PATH.exists():
        download_bundle()

    bundle = json.loads(RAW_PATH.read_text(encoding='utf-8'))
    objs = {o['id']: o for o in bundle['objects']}
    collection = next(o for o in bundle['objects'] if o['type'] == 'x-mitre-collection')
    release = collection['x_mitre_version']

    incoming = defaultdict(list)   # relations indexees par cible
    for o in bundle['objects']:
        if o['type'] == 'relationship' and active(o):
            incoming[o['target_ref']].append(o)

    techniques = {attack_id(o): o for o in bundle['objects']
                  if o['type'] == 'attack-pattern' and active(o)}

    wanted = []
    for tid in ROOT_TECHNIQUES:
        wanted.append(techniques[tid])
        subs = [objs[r['source_ref']] for r in incoming[techniques[tid]['id']]
                if r['relationship_type'] == 'subtechnique-of']
        wanted.extend(sorted((s for s in subs if active(s)), key=attack_id))

    CURATED_DIR.mkdir(parents=True, exist_ok=True)
    for t in wanted:
        tid = attack_id(t)
        tactic = ', '.join(p['phase_name'] for p in t.get('kill_chain_phases', []))
        platforms = ', '.join(t.get('x_mitre_platforms', []))
        sections = []

        head = f'{tid} {t["name"]}. Tactic: {tactic}. Platforms: {platforms}.'
        sections.append(('Description', head + '\n\n' + clean(t['description'])))

        lines = []
        for r in sorted((r for r in incoming[t['id']] if r['relationship_type'] == 'mitigates'),
                        key=lambda r: attack_id(objs[r['source_ref']]) or ''):
            course = objs[r['source_ref']]
            text = clean(r.get('description', '')) or clean(course.get('description', ''))
            lines.append(f'- {attack_id(course)} {course["name"]}: {text}')
        if lines:
            sections.append(('Mitigations', '\n'.join(lines)))

        lines = []
        for r in incoming[t['id']]:
            if r['relationship_type'] != 'detects':
                continue
            strategy = objs[r['source_ref']]
            lines.append(f'Detection strategy {attack_id(strategy)}: {strategy["name"]}')
            for aref in strategy.get('x_mitre_analytic_refs', []):
                a = objs[aref]
                sources = '; '.join(
                    s['name'] + (' (' + s['channel'] + ')' if s.get('channel') else '')
                    for s in a.get('x_mitre_log_source_references', []))
                plat = ', '.join(a.get('x_mitre_platforms', []))
                desc = clean(a.get('description', '')).rstrip('.')
                lines.append(f'- [{plat}] {desc}. Log sources: {sources}.')
        if lines:
            sections.append(('Detection', '\n'.join(lines)))

        header = [
            f'title: {t["name"]} ({tid})',
            f'source_url: {attack_url(t)}',
            'source_type: mitre_attack',
            f'retrieved: {date.today().isoformat()}',
            f'version: ATT&CK Enterprise v{release}, {tid} object v{t["x_mitre_version"]}, modified {t["modified"][:10]}',
            '---',
        ]
        body = []
        for name, text in sections:
            body += [f'## {name}', text, '']
        out = CURATED_DIR / ('mitre_' + tid.lower().replace('.', '_') + '.md')
        out.write_text('\n'.join(header + body), encoding='utf-8')
        print(f'{out.name}: {len(sections)} sections')


if __name__ == '__main__':
    main()