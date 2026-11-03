"""Evaluate the dense retriever against the curated retrieval golden set."""

from __future__ import annotations

import argparse
import json
import math
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from src.config import settings
from src.rag import create_retriever


ROOT = Path(__file__).resolve().parents[1]
DEFAULT_EVALUATION_PATH = ROOT / "evaluation" / "retrieval_golden_v3.jsonl"
DEFAULT_CUTOFFS = (1, 3, 5)


def load_cases(path: Path) -> list[dict[str, Any]]:
    """Read evaluation cases and validate fields needed for retrieval metrics."""
    if not path.is_file():
        raise FileNotFoundError(f"Jeu d'évaluation introuvable : {path}")

    cases: list[dict[str, Any]] = []
    seen_case_ids: set[str] = set()
    with path.open(encoding="utf-8") as file:
        for line_number, line in enumerate(file, start=1):
            if not line.strip():
                continue
            try:
                case = json.loads(line)
            except json.JSONDecodeError as exc:
                raise ValueError(
                    f"JSON invalide dans {path.name}, ligne {line_number}: {exc}"
                ) from exc

            if not isinstance(case, dict):
                raise ValueError(f"Cas invalide à la ligne {line_number}: objet attendu")
            case_id = case.get("case_id")
            query = case.get("query")
            expected = case.get("expected_chunk_ids")
            if not isinstance(case_id, str) or not case_id.strip():
                raise ValueError(f"case_id absent à la ligne {line_number}")
            if case_id in seen_case_ids:
                raise ValueError(f"case_id dupliqué : {case_id}")
            if not isinstance(query, str) or not query.strip():
                raise ValueError(f"query vide ou absente pour {case_id}")
            if (
                not isinstance(expected, list)
                or not expected
                or any(not isinstance(item, str) or not item.strip() for item in expected)
            ):
                raise ValueError(
                    f"expected_chunk_ids doit être une liste non vide de chaînes pour {case_id}"
                )
            if len(expected) != len(set(expected)):
                raise ValueError(f"expected_chunk_ids contient des doublons pour {case_id}")

            cases.append(case)
            seen_case_ids.add(case_id)

    if not cases:
        raise ValueError(f"Aucun cas d'évaluation exploitable dans {path}")
    return cases


def parse_cutoffs(value: str) -> tuple[int, ...]:
    """Parse comma-separated positive ranking cutoffs, e.g. '1,3,5'."""
    try:
        cutoffs = tuple(sorted({int(part.strip()) for part in value.split(",")}))
    except ValueError as exc:
        raise argparse.ArgumentTypeError(
            "Les valeurs de --ks doivent être des entiers séparés par des virgules, ex. 1,3,5"
        ) from exc
    if not cutoffs or cutoffs[0] < 1:
        raise argparse.ArgumentTypeError("Chaque valeur de --ks doit être supérieure à zéro")
    return cutoffs


def rank_metrics(
    retrieved_ids: list[str], expected_ids: set[str], cutoff: int
) -> dict[str, float]:
    """Compute binary relevance metrics at a fixed ranking cutoff."""
    ranked_ids = retrieved_ids[:cutoff]
    relevant_ranks = [
        rank for rank, chunk_id in enumerate(ranked_ids, start=1)
        if chunk_id in expected_ids
    ]
    relevant_count = len(relevant_ranks)

    recall = relevant_count / len(expected_ids)
    precision = relevant_count / cutoff
    reciprocal_rank = 1 / relevant_ranks[0] if relevant_ranks else 0.0

    dcg = sum(1 / math.log2(rank + 1) for rank in relevant_ranks)
    ideal_relevant_count = min(cutoff, len(expected_ids))
    ideal_dcg = sum(
        1 / math.log2(rank + 1)
        for rank in range(1, ideal_relevant_count + 1)
    )
    ndcg = dcg / ideal_dcg if ideal_dcg else 0.0

    return {
        "recall": recall,
        "precision": precision,
        "mrr": reciprocal_rank,
        "ndcg": ndcg,
        "hit_rate": 1.0 if relevant_count else 0.0,
    }


def evaluate(
    cases: list[dict[str, Any]],
    cutoffs: tuple[int, ...],
    retriever_type: str = "dense",
    candidate_k: int = 50,
) -> dict[str, Any]:
    """Run one fixed evaluation set through dense, lexical, or hybrid retrieval."""
    if retriever_type == "dense":
        retriever = create_retriever(top_k=max(cutoffs))
    elif retriever_type == "bm25":
        from src.rag import create_bm25_retriever

        retriever = create_bm25_retriever(top_k=max(cutoffs))
    elif retriever_type == "hybrid":
        from src.rag import create_hybrid_retriever

        retriever = create_hybrid_retriever(
            top_k=max(cutoffs), candidate_k=max(candidate_k, max(cutoffs))
        )
    else:
        raise ValueError(f"Retriever inconnu : {retriever_type}")
    case_results: list[dict[str, Any]] = []

    for case in cases:
        documents = retriever.invoke(case["query"])
        retrieved_ids = [
            str(document.metadata.get("chunk_id", document.id or ""))
            for document in documents
        ]
        expected_ids = set(case["expected_chunk_ids"])
        metrics = {
            f"{metric}@{cutoff}": value
            for cutoff in cutoffs
            for metric, value in rank_metrics(retrieved_ids, expected_ids, cutoff).items()
        }
        case_results.append({
            "case_id": case["case_id"],
            "case_type": case.get("case_type", "unknown"),
            "query": case["query"],
            "expected_chunk_ids": case["expected_chunk_ids"],
            "retrieved_chunk_ids": retrieved_ids,
            "retrieved_sources": [
                document.metadata.get("source_type", "") for document in documents
            ],
            "retrieved_scores": [
                {
                    "dense": document.metadata.get("similarity_score", document.metadata.get("dense_score")),
                    "bm25": document.metadata.get("bm25_score"),
                    "fusion_rank": document.metadata.get("fusion_rank"),
                }
                for document in documents
            ],
            "retrieval_channels": [
                {
                    "dense_rank": document.metadata.get("dense_rank"),
                    "bm25_rank": document.metadata.get("bm25_rank"),
                }
                for document in documents
            ],
            "metrics": metrics,
        })

    aggregate: dict[str, float] = {}
    for cutoff in cutoffs:
        for metric in ("recall", "precision", "mrr", "ndcg", "hit_rate"):
            key = f"{metric}@{cutoff}"
            aggregate[key] = sum(row["metrics"][key] for row in case_results) / len(case_results)

    return {
        "evaluation_name": f"CyberRAG {retriever_type} retrieval",
        "created_at_utc": datetime.now(timezone.utc).isoformat(),
        "embedding_model": settings.embedding_model if retriever_type != "bm25" else None,
        "index_type": {
            "dense": "IndexFlatIP",
            "bm25": "BM25S",
            "hybrid": "IndexFlatIP + BM25S",
        }[retriever_type],
        "retriever_type": retriever_type,
        "fusion": ({"method": "langchain_ensemble_retriever_rrf",
                     "package": "langchain-classic",
                     "weights": [0.5, 0.5],
                     "constant": 60,
                     "candidate_k": max(candidate_k, max(cutoffs))}
                    if retriever_type == "hybrid" else None),
        "evaluation_set": str(DEFAULT_EVALUATION_PATH.relative_to(ROOT)),
        "case_count": len(cases),
        "cutoffs": list(cutoffs),
        "metric_definitions": {
            "recall@k": "Relevant expected chunks retrieved in top k / all expected relevant chunks",
            "precision@k": "Relevant expected chunks retrieved in top k / k",
            "mrr@k": "Reciprocal rank of the first relevant result within top k, else 0",
            "ndcg@k": "Normalized discounted cumulative gain with binary relevance labels",
            "hit_rate@k": "1 if at least one expected chunk appears in top k, otherwise 0",
        },
        "aggregate_metrics": aggregate,
        "cases": case_results,
        "limitations": [
            "The v3 set has 25 source-grounded cases, including locally generated and source-checked questions; it is exploratory and not statistically representative.",
            "Precision metrics may be underestimated if relevant results are missing from the expected_chunk_ids labels.",
            "This evaluates retrieval only; it does not evaluate LLM-generated answers.",
        ],
    }


def print_report(report: dict[str, Any]) -> None:
    print(f"=== ÉVALUATION DU RETRIEVER {report['retriever_type'].upper()} ===")
    if report["embedding_model"]:
        print(f"Modèle dense : {report['embedding_model']}")
    if report["retriever_type"] in {"bm25", "hybrid"}:
        print("Recherche lexicale : BM25S (Lucene)")
    print(f"Cas évalués : {report['case_count']}")
    for case in report["cases"]:
        print(f"\n[{case['case_id']}] ({case['case_type']})")
        print(f"Question : {case['query']}")
        print("Chunks retrouvés :", ", ".join(case["retrieved_chunk_ids"]) or "aucun")
        for key, value in case["metrics"].items():
            print(f"  {key}: {value:.3f}")

    print("\n=== MOYENNES ===")
    for key, value in report["aggregate_metrics"].items():
        print(f"{key}: {value:.3f}")


def main() -> None:
    parser = argparse.ArgumentParser(
        description="Évalue les retrievers dense, lexical BM25 ou hybride CyberRAG sur le jeu JSONL."
    )
    parser.add_argument(
        "--evaluation-file",
        type=Path,
        default=DEFAULT_EVALUATION_PATH,
        help="Chemin vers le jeu JSONL (défaut: evaluation/retrieval_golden_v3.jsonl)",
    )
    parser.add_argument(
        "--ks",
        type=parse_cutoffs,
        default=DEFAULT_CUTOFFS,
        help="Coupures à évaluer, séparées par des virgules (défaut: 1,3,5)",
    )
    parser.add_argument(
        "--output",
        type=Path,
        help="Optionnel : chemin de sortie du rapport JSON",
    )
    parser.add_argument(
        "--retriever",
        choices=("dense", "bm25", "hybrid"),
        default="dense",
        help="dense = BGE/FAISS; bm25 = lexical seul; hybrid = dense + BM25 fusionnés par LangChain RRF",
    )
    parser.add_argument(
        "--candidate-k",
        type=int,
        default=50,
        help="Nombre de candidats par canal avant fusion hybride (défaut : 50)",
    )
    args = parser.parse_args()

    evaluation_path = args.evaluation_file.resolve()
    cases = load_cases(evaluation_path)
    if args.candidate_k < 1:
        parser.error("--candidate-k doit être supérieur à zéro")
    report = evaluate(cases, args.ks, args.retriever, args.candidate_k)
    report["evaluation_set"] = str(evaluation_path)
    print_report(report)

    if args.output:
        output_path = args.output.resolve()
        output_path.parent.mkdir(parents=True, exist_ok=True)
        output_path.write_text(
            json.dumps(report, ensure_ascii=False, indent=2) + "\n",
            encoding="utf-8",
        )
        print(f"\nRapport JSON écrit : {output_path}")


if __name__ == "__main__":
    main()
