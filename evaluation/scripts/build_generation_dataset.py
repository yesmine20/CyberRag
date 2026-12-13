"""Génère les questions CANDIDATES du dataset d'évaluation de la génération (Ragas TestsetGenerator).

Deux phases :
  1. Construction du graphe de connaissances à partir d'un échantillon de chunks.
     C'est la phase LENTE (appels LLM pour résumer, extraire thèmes et entités de chaque chunk).
     Le graphe est sauvegardé : les exécutions suivantes le réutilisent et vont beaucoup plus vite.
  2. Génération des questions + réponses de référence, selon la répartition voulue.

Les questions produites sont des CANDIDATES : elles doivent être relues et corrigées à la main
avant de devenir le dataset de référence.

Usage (depuis la racine du projet) :
    .\\.venv\\Scripts\\python.exe evaluation\\scripts\\build_generation_dataset.py --model <identifiant-groq>
"""
import os

# from __future__ import annotations

import argparse
import io
import json
import random
import re
import sys
import time
from collections import Counter, defaultdict
from pathlib import Path
from typing import Any

# Racine du projet = premier dossier parent qui contient "src" : le script peut être rangé n'importe où.
ROOT = next(p for p in Path(__file__).resolve().parents if (p / "src").is_dir())
sys.path.insert(0, str(ROOT))

DEFAULT_CHUNKS_FILE = ROOT / "data" / "knowledge_base" / "chunks.jsonl"
DEFAULT_GRAPH_FILE = ROOT / "artifacts" / "generation_dataset" / "knowledge_graph.json"
DEFAULT_OUTPUT = ROOT / "evaluation" / "generation_candidates_v1.jsonl"

MIN_TOKENS = 100
BOILERPLATE_PREFIX = "CISA recommended practices"
METADATA_KEYS = ("chunk_id", "source_type", "data_category", "source_record_id", "cve_id")
NOT_FOUND = "NON_TROUVE"
CVE_PATTERN = re.compile(r"CVE-\d{4}-\d{4,}", re.IGNORECASE)

# Consigne ajoutée aux instructions de Ragas pour cadrer les questions (une seule phrase à ajuster).
LLM_CONTEXT = (
    "Write short, natural questions of one sentence (maximum 30 words), as a security analyst "
    "would type them into a search box. Start directly with the question: no introduction, "
    "no role description, and no mention of compliance or directives unless the source text "
    "is about them. Keep the answer concise (maximum 3 sentences)."
)

# Répartition visée sur les 38 questions issues de Ragas : 20 simples, 10 multi-hop, 8 raisonnement.
WEIGHT_SINGLE_HOP = 0.53
WEIGHT_MULTI_HOP_SPECIFIC = 0.26
WEIGHT_MULTI_HOP_ABSTRACT = 0.21

CATEGORY_BY_SYNTHESIZER = {
    "single_hop_specific_query_synthesizer": "factuelle_simple",
    "multi_hop_specific_query_synthesizer": "multi_hop",
    "multi_hop_abstract_query_synthesizer": "raisonnement",
}


# --------------------------------------------------------------------------- #
# Choix des chunks (aucun appel LLM)
# --------------------------------------------------------------------------- #

def is_usable(record: dict[str, Any]) -> bool:
    """Garde seulement les chunks qui permettent une question à réponse claire."""
    text = record.get("text")
    if not isinstance(text, str) or not isinstance(record.get("chunk_id"), str):
        return False
    if (record.get("chunk_tokens") or 0) < MIN_TOKENS:
        return False  # trop court
    stripped = text.lstrip()
    if stripped.startswith(BOILERPLATE_PREFIX):
        return False  # texte standard répété dans de nombreux avis
    if (record.get("chunk_index") or 1) > 1 and stripped[:1].islower():
        return False  # fragment de continuation (commence en milieu de phrase)
    return True


def load_usable_chunks(path: Path) -> tuple[list[dict[str, Any]], int]:
    usable: list[dict[str, Any]] = []
    total = 0
    with path.open(encoding="utf-8") as file:
        for line in file:
            if not line.strip():
                continue
            total += 1
            record = json.loads(line)
            if is_usable(record):
                usable.append(record)
    return usable, total


def stratified_sample(records: list[dict[str, Any]], n: int, seed: int) -> list[dict[str, Any]]:
    """Tirage à tour de rôle dans chaque (source_type, data_category) : parts égales, reproductible."""
    rng = random.Random(seed)
    groups: dict[tuple[Any, Any], list[dict[str, Any]]] = defaultdict(list)
    for record in records:
        groups[(record.get("source_type"), record.get("data_category"))].append(record)
    for group in groups.values():
        rng.shuffle(group)
    keys = sorted(groups, key=str)
    picked: list[dict[str, Any]] = []
    while len(picked) < n and any(groups[key] for key in keys):
        for key in keys:
            if groups[key] and len(picked) < n:
                picked.append(groups[key].pop())
    return picked


def to_metadata(record: dict[str, Any]) -> dict[str, Any]:
    return {key: record[key] for key in METADATA_KEYS if record.get(key) is not None}


# --------------------------------------------------------------------------- #
# Retrouver les chunk_id à partir des textes renvoyés par Ragas
# --------------------------------------------------------------------------- #

def match_chunk_ids(contexts: list[str], text_to_id: dict[str, str]) -> list[str]:
    """Ragas renvoie le TEXTE des contextes ; on retrouve l'identifiant du chunk."""
    found: list[str] = []
    for context in contexts:
        cleaned = context.strip()
        chunk_id = text_to_id.get(cleaned)
        if chunk_id is None:  # repli : correspondance partielle
            chunk_id = next(
                (cid for text, cid in text_to_id.items() if cleaned in text or text in cleaned),
                NOT_FOUND,
            )
        found.append(chunk_id)
    return found


def graph_text_to_id(graph: Any, node_type: Any) -> dict[str, str]:
    """Table texte -> chunk_id construite depuis le graphe (valable aussi pour un graphe rechargé)."""
    table: dict[str, str] = {}
    for node in graph.nodes:
        if node.type != node_type:
            continue
        metadata = node.properties.get("document_metadata") or {}
        chunk_id = metadata.get("chunk_id")
        if chunk_id:
            table[str(node.properties.get("page_content", "")).strip()] = str(chunk_id)
    return table


# --------------------------------------------------------------------------- #
# Script principal
# --------------------------------------------------------------------------- #

def main() -> None:
    parser = argparse.ArgumentParser(description="Génère les questions candidates du dataset.")
    parser.add_argument("--model", required=True, help="Identifiant exact du modèle Groq")
    parser.add_argument("--n-chunks", type=int, default=120, help="Taille de l'échantillon (graphe)")
    parser.add_argument("--candidates", type=int, default=55, help="Nombre de questions candidates")
    parser.add_argument("--max-workers", type=int, default=6, help="Appels LLM en parallèle")
    parser.add_argument("--max-tokens", type=int, default=4096)
    parser.add_argument("--seed", type=int, default=42)
    parser.add_argument("--chunks-file", type=Path, default=DEFAULT_CHUNKS_FILE)
    parser.add_argument("--graph-file", type=Path, default=DEFAULT_GRAPH_FILE)
    parser.add_argument("--rebuild-graph", action="store_true", help="Ignorer le graphe sauvegardé")
    parser.add_argument("--output", type=Path, default=DEFAULT_OUTPUT)
    parser.add_argument("--overwrite", action="store_true", help="Écraser un fichier de sortie existant")
    args = parser.parse_args()
    if isinstance(sys.stdout, io.TextIOWrapper):
        sys.stdout.reconfigure(encoding="utf-8")  # accents corrects dans PowerShell

    if args.output.exists() and not args.overwrite:
        sys.exit(f"{args.output} existe déjà (peut-être déjà relu). Utilisez --overwrite pour l'écraser.")

    # Imports lourds ici, pour que les fonctions ci-dessus restent testables sans Ragas.
    import instructor
    from openai import OpenAI
    from pydantic import BaseModel
    from ragas.embeddings import HuggingFaceEmbeddings
    from ragas.llms import llm_factory
    from ragas.run_config import RunConfig
    from ragas.testset import Testset, TestsetGenerator
    from ragas.testset.graph import KnowledgeGraph, Node, NodeType
    from ragas.testset.synthesizers.multi_hop import (
        MultiHopAbstractQuerySynthesizer,
        MultiHopSpecificQuerySynthesizer,
    )
    from ragas.testset.synthesizers.single_hop.specific import SingleHopSpecificQuerySynthesizer
    from ragas.testset.transforms import apply_transforms
    from ragas.testset.transforms.default import default_transforms_for_prechunked

    from src.config import settings

    # --- 1. Modèle et embeddings ------------------------------------------ #
    from dotenv import load_dotenv

    load_dotenv(ROOT / ".env", override=True)  # rend GEMINI_API_KEY lisible via os.environ
    _k = os.environ["GEMINI_API_KEY"]
    print("clé :", repr(_k[:4]), "longueur", len(_k))
    client = OpenAI(
    api_key=os.environ["MISTRAL_API_KEY"],
    base_url="https://api.mistral.ai/v1",
)
    llm = llm_factory(
    args.model,
    provider="openai",
    client=client,
    temperature=0,
    mode=instructor.Mode.MD_JSON,
    max_tokens=args.max_tokens,
)

    # Un seul appel de contrôle : on échoue tout de suite si le modèle est inaccessible.
    class Ping(BaseModel):
        answer: str

    try:
        llm.generate("Reply with the single word OK.", Ping)
    except Exception as exc:
        sys.exit(f"Le modèle '{args.model}' ne répond pas : {exc}")
    embeddings = HuggingFaceEmbeddings(
        model=settings.embedding_model, use_api=False, normalize_embeddings=True
    )
    run_config = RunConfig(max_workers=args.max_workers, timeout=180, max_retries=5, max_wait=60)
    print(f"[1/4] Modèle prêt et testé : {args.model} | {args.max_workers} appels en parallèle")

    # --- 2. Graphe de connaissances (phase lente, mise en cache) ---------- #
    if args.graph_file.exists() and not args.rebuild_graph:
        graph = KnowledgeGraph.load(args.graph_file)
        print(f"[2/4] Graphe rechargé : {len(graph.nodes)} nœuds ({args.graph_file.name}) "
              "-> pas de reconstruction. Utilisez --rebuild-graph pour le refaire.")
    else:
        usable, total = load_usable_chunks(args.chunks_file)
        sample = stratified_sample(usable, args.n_chunks, args.seed)
        print(f"[2/4] {total} chunks lus, {len(usable)} utilisables, {len(sample)} tirés :")
        for (source, category), count in Counter(
            (r.get("source_type"), r.get("data_category")) for r in sample
        ).most_common():
            print(f"      {source} / {category} : {count}")
        nodes = [
            Node(
                type=NodeType.CHUNK,
                properties={"page_content": r["text"], "document_metadata": to_metadata(r)},
            )
            for r in sample
        ]
        graph = KnowledgeGraph(nodes=nodes)
        print("      Construction du graphe (lent : résumés, thèmes, entités)...")
        start = time.perf_counter()
        transforms = default_transforms_for_prechunked(llm, embeddings)  # type: ignore[arg-type]
        apply_transforms(graph, transforms, run_config=run_config)
        print(f"      Graphe construit en {time.perf_counter() - start:.0f} s")
        args.graph_file.parent.mkdir(parents=True, exist_ok=True)
        graph.save(args.graph_file)  # sauvegardé tout de suite : une panne plus loin ne le perd pas
        print(f"      Graphe sauvegardé : {args.graph_file}")
    text_to_id = graph_text_to_id(graph, NodeType.CHUNK)

    # --- 3. Génération des questions -------------------------------------- #
    wanted = [
        (SingleHopSpecificQuerySynthesizer(llm=llm, llm_context=LLM_CONTEXT), WEIGHT_SINGLE_HOP),
        (MultiHopSpecificQuerySynthesizer(llm=llm, llm_context=LLM_CONTEXT), WEIGHT_MULTI_HOP_SPECIFIC),
        (MultiHopAbstractQuerySynthesizer(llm=llm, llm_context=LLM_CONTEXT), WEIGHT_MULTI_HOP_ABSTRACT),
    ]
    distribution = []
    for synthesizer, weight in wanted:
        try:
            available = bool(synthesizer.get_node_clusters(graph))
        except Exception:
            available = False
        print(f"      {synthesizer.name} : {'possible' if available else 'IMPOSSIBLE avec ce graphe (ignoré)'}")
        if available:
            distribution.append((synthesizer, weight))
    if not distribution:
        sys.exit("Aucun type de question n'est possible avec ce graphe.")
    total_weight = sum(weight for _, weight in distribution)
    distribution = [(synthesizer, weight / total_weight) for synthesizer, weight in distribution]

    print(f"[3/4] Génération de {args.candidates} questions candidates...")
    generator = TestsetGenerator(llm=llm, embedding_model=embeddings, knowledge_graph=graph, llm_context=LLM_CONTEXT)  # type: ignore[arg-type]
    start = time.perf_counter()
    testset = generator.generate(
        testset_size=args.candidates,
        query_distribution=distribution,
        run_config=run_config,
        raise_exceptions=False,  # un échec isolé ne doit pas tuer le run
    )
    elapsed = time.perf_counter() - start
    if not isinstance(testset, Testset):
        raise TypeError(f"Résultat inattendu de Ragas : {type(testset).__name__}")

    # --- 4. Écriture ------------------------------------------------------- #
    df = testset.to_pandas()
    print(f"[4/4] Terminé en {elapsed:.0f} s : {len(df)} question(s) sur {args.candidates} demandées")
    if df.empty:
        sys.exit("Aucune question produite : voir les messages d'erreur ci-dessus.")

    df.insert(0, "case_id", [f"gen-{number:03d}" for number in range(1, len(df) + 1)])
    df["chunk_ids"] = df["reference_contexts"].apply(
        lambda contexts: match_chunk_ids(list(contexts), text_to_id)
    )
    df["category_suggested"] = df["synthesizer_name"].map(CATEGORY_BY_SYNTHESIZER)
    df["has_cve_id"] = df["user_input"].apply(lambda question: bool(CVE_PATTERN.search(question)))
    df["generator_model"] = args.model
    df["keep"] = None  # à remplir à la relecture
    df["review_note"] = ""

    args.output.parent.mkdir(parents=True, exist_ok=True)
    df.to_json(args.output, orient="records", lines=True, force_ascii=False)

    print(f"      Par catégorie suggérée : {dict(Counter(df['category_suggested']))}")
    print(f"      Questions avec identifiant CVE : {int(df['has_cve_id'].sum())} / {len(df)}")
    unmatched = sum(NOT_FOUND in ids for ids in df["chunk_ids"])
    print(f"      Questions avec chunk_id non retrouvé : {unmatched}")
    print(f"\nCandidates écrites : {args.output}")


if __name__ == "__main__":
    main()