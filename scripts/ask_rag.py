"""Ask CTI questions through CyberRAG, once or interactively in one session."""

from __future__ import annotations

import argparse
import logging

from src.config import settings
from src.rag.generation import RAGResponse, create_rag_chain
from src.rag.service import ask_question


TIMING_LABELS = {
    "cross_encoder_model_initialization_ms": "Initialisation du cross-encoder",
    "faiss_index_and_metadata_load_ms": "Chargement et validation FAISS/métadonnées",
    "embedding_model_initialization_ms": "Initialisation de BGE-M3",
    "bm25_index_load_and_validation_ms": "Chargement et validation BM25/chunks",
    "rrf_ensemble_initialization_ms": "Initialisation de la fusion RRF",
    "hybrid_retriever_initialization_ms": "Sous-total initialisation du retriever hybride",
    "prompt_and_llm_client_setup_ms": "Préparation du prompt et du client LLM",
    "rag_chain_initialization_total_ms": "Initialisation totale de la chaîne",
    "question_validation_and_cve_detection_ms": "Validation de la question et détection CVE",
    "query_embedding_ms": "Embedding de la requête (BGE-M3)",
    "faiss_search_and_mapping_ms": "Recherche FAISS et association des chunks",
    "bm25_query_tokenization_ms": "Tokenisation de la requête BM25",
    "bm25_search_and_mapping_ms": "Recherche BM25 et association des chunks",
    "rrf_fusion_and_metadata_mapping_ms": "Fusion RRF et association des rangs",
    "cross_encoder_reranking_ms": "Reranking cross-encoder",
    "exact_cve_filter_ms": "Filtrage CVE exact",
    "exact_cve_metadata_lookup_ms": "Recherche exacte CVE dans les métadonnées",
    "lazy_full_retriever_initialization_ms": "Chargement différé de BGE-M3 et du reranker",
    "context_and_citation_map_formatting_ms": "Préparation du contexte et des citations",
    "llm_request_wall_clock_ms": "Appel du LLM (temps mural)",
    "groq_request_wall_clock_ms": "Appel Groq (temps mural)",
    "llm_output_parsing_ms": "Lecture du texte généré",
    "cve_fact_check_and_fallback_ms": "Vérification des faits CVE et fallback",
    "field_guardrails_and_citation_normalization_ms": "Garde-fous et normalisation des citations",
    "total_ms": "Temps total de la requête",
}


def _print_timings(title: str, timings: dict[str, float]) -> None:
    print(f"\n=== {title} ===")
    for key, duration_ms in timings.items():
        label = TIMING_LABELS.get(key, key)
        if duration_ms >= 1000:
            formatted = f"{duration_ms:,.0f} ms ({duration_ms / 1000:.2f} s)"
        else:
            formatted = f"{duration_ms:.2f} ms"
        print(f"- {label} : {formatted}")
    if title.startswith("Initialisation"):
        print("Les durées d'initialisation détaillées sont incluses dans le sous-total.")
    else:
        print(
            "Le temps total inclut les étapes précédentes. Le temps mural du LLM "
            "et ses durées internes se recouvrent : ne les additionne pas."
        )


def _print_response(response: RAGResponse) -> None:
    if not response.is_success:
        print("\n=== ÉCHEC TECHNIQUE DE LA REQUÊTE ===")
        if response.error_message:
            print(f"Erreur système: {response.error_message}")
    print("\n=== Réponse CyberRAG ===")
    print(response.answer)
    print("\n=== Sources récupérées ===")
    if not response.sources:
        print("Aucune source pertinente récupérée.")
    for source in response.sources:
        citation = source.get("chunk_id", "chunk inconnu")
        details = " | ".join(
            str(source[key])
            for key in ("source_type", "cve_id", "section")
            if source.get(key)
        )
        print(f"- [{citation}]" + (f" — {details}" if details else ""))
        if source.get("source_url"):
            print(f"  {source['source_url']}")

    print("\n=== Contrôle technique des citations ===")
    if response.citation_warnings:
        for warning in response.citation_warnings:
            print(f"À vérifier : {warning}")
    elif response.sources:
        print(
            "Les identifiants cités correspondent aux chunks fournis au LLM. "
            "Ce contrôle ne valide pas à lui seul les affirmations factuelles."
        )
    else:
        print("Aucune source n'a été retournée : aucune citation n'a pu être vérifiée.")
    if response.timings_ms:
        _print_timings("Chronométrage de cette question", response.timings_ms)


def _run_interactive(chain) -> None:
    print("Session CyberRAG prête. Tape 'exit' ou 'quit' pour terminer.")
    history: list[dict[str, str]] = []
    while True:
        try:
            question = input("\nCyberRAG> ").strip()
        except EOFError:
            print("\nFin de l'entrée.")
            return
        except KeyboardInterrupt:
            print("\nArrêt demandé.")
            return

        if question.lower() in {"exit", "quit", ":q"}:
            return
        if not question:
            continue
        response = ask_question(
            question,
            engine=chain,
            conversation_history=history,
        )
        history.append({"role": "user", "content": question})
        history.append({"role": "assistant", "content": response.answer})
        _print_response(response)


def main() -> None:
    logging.basicConfig(
        level=getattr(logging, settings.log_level, logging.INFO),
        format="%(asctime)s %(levelname)s %(name)s: %(message)s",
    )
    parser = argparse.ArgumentParser(
        description="Interroger les sources CTI avec le pipeline CyberRAG."
    )
    parser.add_argument(
        "question",
        nargs="?",
        help="Question unique. Sans question, démarre une session interactive.",
    )
    parser.add_argument(
        "--interactive",
        action="store_true",
        help="Démarrer une session interactive et réutiliser les modèles.",
    )
    parser.add_argument(
        "--llm-model",
        default=None,
        help=f"Modèle Groq (défaut : {settings.groq_model}).",
    )
    parser.add_argument(
        "--groq-api-key",
        default=None,
        help="Clé d'API Groq (si non définie dans .env)",
    )
    parser.add_argument(
        "--candidate-k",
        type=int,
        default=settings.candidate_k,
        help=f"Nombre maximal de candidats hybrides (défaut : {settings.candidate_k}).",
    )
    parser.add_argument(
        "--top-n",
        type=int,
        default=settings.top_n,
        help="Nombre de chunks retenus après reranking (hors cas CVE exact).",
    )
    args = parser.parse_args()

    if args.question and args.interactive:
        parser.error("Fournis une question unique ou --interactive, pas les deux.")

    print("Initialisation du retriever, de BGE-M3 et du reranker...")
    try:
        chain = create_rag_chain(
            llm_model=args.llm_model,
            groq_api_key=args.groq_api_key,
            candidate_k=args.candidate_k,
            top_n=args.top_n,
        )
    except Exception as exc:
        logging.getLogger(__name__).exception("Impossible d'initialiser CyberRAG.")
        parser.exit(status=1, message=f"Erreur d'initialisation: {exc}\n")
    try:
        _print_timings("Initialisation (une seule fois par session)", chain.initialization_timings_ms)
        if args.interactive or args.question is None:
            _run_interactive(chain)
        else:
            _print_response(
                ask_question(args.question, engine=chain)
            )
    finally:
        chain.close()


if __name__ == "__main__":
    main()
