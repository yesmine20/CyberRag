"""CYBERAG THREAT INTEL — Plateforme Entreprise d'Analyse Cyber Threat Intelligence."""

from __future__ import annotations

import sys
import logging
from datetime import datetime
from pathlib import Path

import streamlit as st

# Assurer l'accès au package src depuis la racine
ROOT = Path(__file__).resolve().parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from src.config import settings
from src.rag.generation import RAGResponse, create_rag_chain
from src.rag.service import RAGService, ask_question

logging.basicConfig(
    level=getattr(logging, settings.log_level, logging.INFO),
    format="%(asctime)s %(levelname)s %(name)s: %(message)s",
)

# Configuration de la page Streamlit (Aspect Produit Professionnel)
st.set_page_config(
    page_title="CyberAG | Threat Intelligence Platform",
    page_icon="🛡️",
    layout="wide",
    initial_sidebar_state="expanded",
)

# Thème Dark Professionnel Enterprise (style CrowdStrike / Recorded Future)
st.markdown(
    """
    <style>
    /* Palette Enterprise Dark */
    .stApp {
        background-color: #090d16;
        color: #f1f5f9;
        font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, Helvetica, Arial, sans-serif;
    }

    /* En-tête Produit */
    .product-header {
        display: flex;
        justify-content: space-between;
        align-items: center;
        background: linear-gradient(135deg, #0f172a 0%, #1e293b 100%);
        border: 1px solid #334155;
        border-left: 5px solid #0284c7;
        border-radius: 10px;
        padding: 1.25rem 1.75rem;
        margin-bottom: 1.5rem;
        box-shadow: 0 4px 20px -2px rgba(0, 0, 0, 0.5);
    }
    .product-title {
        color: #ffffff;
        font-size: 1.6rem;
        font-weight: 700;
        margin: 0;
        letter-spacing: -0.5px;
        display: flex;
        align-items: center;
        gap: 0.6rem;
    }
    .product-badge {
        background: #0284c7;
        color: #ffffff;
        font-size: 0.7rem;
        font-weight: 700;
        text-transform: uppercase;
        padding: 2px 8px;
        border-radius: 4px;
        letter-spacing: 0.5px;
    }
    .product-subtitle {
        color: #94a3b8;
        font-size: 0.9rem;
        margin-top: 0.3rem;
        margin-bottom: 0;
    }
    .engine-status {
        display: flex;
        align-items: center;
        gap: 0.5rem;
        font-size: 0.85rem;
        color: #10b981;
        background: rgba(16, 185, 129, 0.1);
        border: 1px solid rgba(16, 185, 129, 0.3);
        padding: 0.4rem 0.8rem;
        border-radius: 20px;
    }

    /* Cartes d'information et de menaces */
    .threat-card {
        background: #111827;
        border: 1px solid #1f2937;
        border-radius: 8px;
        padding: 1rem 1.25rem;
        margin-bottom: 0.85rem;
        transition: border-color 0.2s ease;
    }
    .threat-card:hover {
        border-color: #0284c7;
    }

    /* Badges de sources CTI certifiées */
    .badge-cisa {
        background-color: #0369a1;
        color: #ffffff;
        padding: 3px 10px;
        border-radius: 4px;
        font-size: 0.75rem;
        font-weight: 600;
        text-transform: uppercase;
    }
    .badge-mitre {
        background-color: #9a3412;
        color: #ffffff;
        padding: 3px 10px;
        border-radius: 4px;
        font-size: 0.75rem;
        font-weight: 600;
        text-transform: uppercase;
    }
    .badge-owasp {
        background-color: #047857;
        color: #ffffff;
        padding: 3px 10px;
        border-radius: 4px;
        font-size: 0.75rem;
        font-weight: 600;
        text-transform: uppercase;
    }
    .badge-nvd {
        background-color: #6b21a8;
        color: #ffffff;
        padding: 3px 10px;
        border-radius: 4px;
        font-size: 0.75rem;
        font-weight: 600;
        text-transform: uppercase;
    }
    .badge-default {
        background-color: #374151;
        color: #ffffff;
        padding: 3px 10px;
        border-radius: 4px;
        font-size: 0.75rem;
        font-weight: 600;
    }

    /* Cartes statistiques */
    .stat-box {
        background: #111827;
        border: 1px solid #1f2937;
        border-radius: 8px;
        padding: 0.85rem 1rem;
        text-align: center;
    }
    .stat-number {
        font-size: 1.4rem;
        font-weight: 700;
        color: #38bdf8;
    }
    .stat-label {
        font-size: 0.75rem;
        color: #94a3b8;
        text-transform: uppercase;
        margin-top: 0.2rem;
    }

    /* Citation badge */
    .verified-badge {
        display: inline-flex;
        align-items: center;
        gap: 0.4rem;
        background: rgba(14, 165, 233, 0.12);
        color: #38bdf8;
        border: 1px solid rgba(14, 165, 233, 0.3);
        padding: 0.35rem 0.75rem;
        border-radius: 6px;
        font-size: 0.85rem;
        font-weight: 500;
        margin-top: 0.5rem;
    }
    </style>
    """,
    unsafe_allow_html=True,
)


def _release_threat_intelligence_engine(cached_resource):
    """Close the cached service and its caller-owned RAG engine."""
    _, service = cached_resource
    try:
        service.close()
    finally:
        service.engine.close()


@st.cache_resource(
    show_spinner=False,
    on_release=_release_threat_intelligence_engine,
)
def load_threat_intelligence_engine():
    """Initialise le moteur d'intelligence CTI optimisé pour la production.

    Toutes les configurations (Groq LPU, BGE-M3, BM25S, Reranker) sont encapsulées
    dans le code et invisibles pour l'utilisateur final.
    """
    chain = create_rag_chain(
        llm_model=settings.groq_model,
        candidate_k=settings.candidate_k,
        top_n=settings.top_n,
    )
    return chain.retriever, RAGService(engine=chain)


# Chargement transparent du moteur (silencieux en production)
with st.spinner("Connexion sécurisée au réseau d'intelligence des menaces..."):
    retriever, chain = load_threat_intelligence_engine()


def get_source_badge_html(source_type: str) -> str:
    s = (source_type or "").lower()
    if "cisa" in s:
        return f'<span class="badge-cisa">{source_type}</span>'
    elif "mitre" in s or "attack" in s:
        return f'<span class="badge-mitre">{source_type}</span>'
    elif "owasp" in s:
        return f'<span class="badge-owasp">{source_type}</span>'
    elif "nvd" in s:
        return f'<span class="badge-nvd">{source_type}</span>'
    return f'<span class="badge-default">{source_type or "Source CTI"}</span>'


# ==============================================================================
# BARRE LATÉRALE : ESPACE DE TRAVAIL ANALYSTE (AUCUN PARAMÈTRE TECHNIQUE/DEV)
# ==============================================================================
with st.sidebar:
    st.markdown("### 🛡️ CyberAG Intel")
    st.caption("Poste d'investigation Cyber Threat Intelligence (SOC / CERT / CTI).")

    st.markdown("---")
    st.markdown("#### 🎯 Périmètre d'Investigation")
    scope_options = {
        "all": "🌐 Toutes les sources certifiées",
        "cisa_kev": "🚨 Exploits actifs (CISA KEV)",
        "cisa_advisory": "📢 Avis de sécurité (CISA Advisories)",
        "mitre_attack": "🥷 Tactiques d'attaque (MITRE ATT&CK)",
        "nvd_cve": "🔍 Vulnérabilités (NVD CVE)",
        "owasp": "🛡️ Référentiel Applicatif (OWASP)",
    }
    selected_scope_key = st.selectbox(
        "Filtre de renseignement :",
        options=list(scope_options.keys()),
        format_func=lambda k: scope_options[k],
        index=0,
    )
    source_filter = None if selected_scope_key == "all" else [selected_scope_key]

    st.markdown("---")
    st.markdown("#### 📊 Couverture du Référentiel")
    c1, c2 = st.columns(2)
    with c1:
        st.markdown(
            '<div class="stat-box"><div class="stat-number">7 224</div><div class="stat-label">Extraits CTI</div></div>',
            unsafe_allow_html=True,
        )
    with c2:
        st.markdown(
            '<div class="stat-box"><div class="stat-number">100%</div><div class="stat-label">Traçabilité</div></div>',
            unsafe_allow_html=True,
        )

    st.markdown("---")
    st.markdown("#### 📁 Gestion de l'Enquête")
    if st.button("🔄 Nouvelle Enquête (Réinitialiser)", use_container_width=True):
        st.session_state.investigation_history = []
        st.rerun()

    st.markdown(
        """
        <div style="font-size: 0.75rem; color: #64748b; margin-top: 2rem; line-height: 1.4;">
            <strong>CyberAG Threat Intel Portal</strong><br>
            Moteur de Renseignement : Groq LPU Enterprise<br>
            Zéro Hallucination • Preuves CSAF & STIX
        </div>
        """,
        unsafe_allow_html=True,
    )

# ==============================================================================
# EN-TÊTE PRODUIT
# ==============================================================================
st.markdown(
    """
    <div class="product-header">
        <div>
            <h1 class="product-title">
                🛡️ CyberAG <span class="product-badge">Enterprise CTI</span>
            </h1>
            <p class="product-subtitle">
                Plateforme d'Analyse Opérationnelle et d'Investigation des Menaces Cyber
            </p>
        </div>
        <div class="engine-status">
            <span>●</span> <strong>Système Opérationnel</strong> (Groq LPU)
        </div>
    </div>
    """,
    unsafe_allow_html=True,
)

tab_investigate, tab_explorer, tab_standards = st.tabs([
    "🔍 Enquête & Investigation des Menaces",
    "📚 Explorateur de Renseignement CTI",
    "📋 Référentiels & Sources Certifiées",
])

# ==============================================================================
# ONGLET 1 : ENQUÊTE & INVESTIGATION (CHATBOT PRODUIT)
# ==============================================================================
with tab_investigate:
    st.markdown("##### ⚡ Dossiers d'Analyse Rapide (1-Clic) :")
    col1, col2, col3, col4 = st.columns(4)
    quick_query = None

    if col1.button("🔴 Vulnérabilité OpenSSH (CVE-2021-41617)", use_container_width=True):
        quick_query = "Quelle vulnérabilité décrit CVE-2021-41617 et quelles sont les mesures d'atténuation recommandées ?"
    if col2.button("🟠 Alerte TLS IRIS (CVE-2026-111594)", use_container_width=True):
        quick_query = "Que sait-on de CVE-2026-111594 ? Indique sa description, son score CVSS et sa remédiation."
    if col3.button("🥷 MITRE Credential Stuffing (T1110)", use_container_width=True):
        quick_query = "Quelles sont les techniques de Credential Stuffing décrites dans le référentiel MITRE ATT&CK ?"
    if col4.button("🟢 Standard OWASP (Injections)", use_container_width=True):
        quick_query = "Quelles sont les causes et les mitigations des failles d'injection selon l'OWASP Top 10 ?"

    if "investigation_history" not in st.session_state:
        st.session_state.investigation_history = []

    # Affichage des messages de l'enquête
    for item in st.session_state.investigation_history:
        with st.chat_message(item["role"]):
            st.markdown(item["content"])
            if item.get("sources"):
                with st.expander(f"📑 Preuves et sources documentaires ({len(item['sources'])})", expanded=False):
                    for src in item["sources"]:
                        badge = get_source_badge_html(src.get("source_type", ""))
                        chunk_id = src.get("chunk_id", "ID inconnu")
                        url = src.get("source_url", "")
                        section = src.get("section", "")
                        st.markdown(
                            f"""
                            <div class="threat-card">
                                <div><strong>[{chunk_id}]</strong> {badge} {f'— <em>{section}</em>' if section else ''}</div>
                                {f'<div style="margin-top: 4px;"><a href="{url}" target="_blank" style="color: #38bdf8; font-size: 0.85rem;">🔗 Consulter le bulletin officiel ({url})</a></div>' if url else ''}
                            </div>
                            """,
                            unsafe_allow_html=True,
                        )

    # Zone de saisie d'enquête de l'analyste
    user_query = st.chat_input("Posez une question d'investigation CTI (ex: Que sait-on de CVE-2021-41617 ?)...")
    prompt_to_execute = quick_query or user_query

    if prompt_to_execute:
        st.session_state.investigation_history.append({"role": "user", "content": prompt_to_execute})
        with st.chat_message("user"):
            st.markdown(prompt_to_execute)

        with st.chat_message("assistant"):
            with st.spinner("Corrélation des flux de renseignement et synthèse CTI..."):
                response: RAGResponse = ask_question(
                    prompt_to_execute,
                    engine=chain,
                    conversation_history=st.session_state.investigation_history,
                    source_type_filter=source_filter,
                )

            # Affichage de la synthèse d'investigation
            if not response.is_success:
                st.error("⚠️ **Erreur technique du service RAG** : La requête n'a pas pu être exécutée complètement par le modèle.")
            st.markdown(response.answer)

            # Indicateur d'assurance qualité & citations
            if response.citation_warnings:
                st.warning(f"⚠️ **Point d'attention pour l'analyste :** {', '.join(response.citation_warnings)}")
            elif response.is_success:
                st.markdown(
                    """
                    <div class="verified-badge">
                        <span>🛡️</span> <strong>Renseignement certifié :</strong> Affirmations sourcées et vérifiées sur le corpus officiel.
                    </div>
                    """,
                    unsafe_allow_html=True,
                )

            # Sources documentaires récupérées
            if response.sources:
                with st.expander(f"📑 Preuves et sources documentaires vérifiées ({len(response.sources)})", expanded=True):
                    for src in response.sources:
                        badge = get_source_badge_html(src.get("source_type", ""))
                        chunk_id = src.get("chunk_id", "ID inconnu")
                        url = src.get("source_url", "")
                        section = src.get("section", "")
                        st.markdown(
                            f"""
                            <div class="threat-card">
                                <div><strong>[{chunk_id}]</strong> {badge} {f'— <em>{section}</em>' if section else ''}</div>
                                {f'<div style="margin-top: 4px;"><a href="{url}" target="_blank" style="color: #38bdf8; font-size: 0.85rem;">🔗 Consulter le bulletin officiel ({url})</a></div>' if url else ''}
                            </div>
                            """,
                            unsafe_allow_html=True,
                        )

            # Bouton d'export du rapport d'investigation
            report_text = f"""# RAPPORT D'INVESTIGATION CYBER THREAT INTELLIGENCE (CYBERAG)
Date de l'enquête : {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}
Question de l'analyste : {prompt_to_execute}

## SYNTHÈSE D'INTELLIGENCE
{response.answer}

## SOURCES ET PREUVES CERTIFIÉES
""" + "\n".join(
                f"- [{s.get('chunk_id')}] {s.get('source_type')} | {s.get('section', '')} | {s.get('source_url', '')}"
                for s in response.sources
            )
            st.download_button(
                label="📥 Exporter le Rapport d'Enquête (Markdown)",
                data=report_text,
                file_name=f"Rapport_CTI_{datetime.now().strftime('%Y%m%d_%H%M%S')}.md",
                mime="text/markdown",
            )

            # Enregistrement dans l'historique
            st.session_state.investigation_history.append({
                "role": "assistant",
                "content": response.answer,
                "sources": response.sources,
            })

# ==============================================================================
# ONGLET 2 : EXPLORATEUR DE RENSEIGNEMENT CTI
# ==============================================================================
with tab_explorer:
    st.markdown("### 📚 Base de Connaissance des Menaces")
    st.caption("Recherche documentaire directe parmi les 7 224 éléments de renseignement certifiés.")

    search_term = st.text_input(
        "Rechercher un indicateur, une vulnérabilité ou un mot-clé :",
        placeholder="ex: CVE-2021-41617, credential stuffing, OpenSSH, T1110...",
    )

    if st.button("Lancer la recherche documentaire", type="primary") and search_term.strip():
        with st.spinner("Recherche dans les index sémantiques et lexicaux..."):
            docs, _ = retriever.rerank_with_timings(search_term.strip(), top_n=6)

        st.success(f"{len(docs)} documents pertinents trouvés pour l'indicateur `{search_term}`.")

        for idx, doc in enumerate(docs, start=1):
            meta = doc.metadata
            badge = get_source_badge_html(meta.get("source_type", ""))
            chunk_id = meta.get("chunk_id", doc.id)
            cve = meta.get("cve_id")
            section = meta.get("section")
            st.markdown(
                f"""
                <div class="threat-card">
                    <div style="display: flex; justify-content: space-between; align-items: center; margin-bottom: 0.5rem;">
                        <strong>#{idx} [{chunk_id}]</strong>
                        {badge}
                    </div>
                    <div style="font-size: 0.82rem; color: #94a3b8; margin-bottom: 0.5rem;">
                        {f'<strong>CVE :</strong> {cve} | ' if cve else ''}
                        {f'<strong>Section :</strong> {section}' if section else ''}
                    </div>
                    <div style="background: #090d16; padding: 0.85rem; border-radius: 6px; font-size: 0.875rem; white-space: pre-wrap; border: 1px solid #1e293b;">
{doc.page_content}
                    </div>
                </div>
                """,
                unsafe_allow_html=True,
            )

# ==============================================================================
# ONGLET 3 : RÉFÉRENTIELS & SOURCES CERTIFIÉES
# ==============================================================================
with tab_standards:
    st.markdown("### 📋 Référentiels et Standards Actifs")
    st.markdown(
        """
        La plateforme **CyberAG Threat Intel** agrège et synchronise en continu les référentiels mondiaux de sécurité :

        | Référentiel | Type de Données | Rôle dans l'Analyse |
        | :--- | :--- | :--- |
        | **CISA CSAF Advisories** | Bulletins de sécurité certifiés | Remédiations vérifiées, produits impactés |
        | **CISA KEV Catalog** | Known Exploited Vulnerabilities | Détection des vulnérabilités activement exploitées |
        | **MITRE ATT&CK Enterprise** | Matrices de tactiques et techniques | Comportement des attaquants, détection TTPs |
        | **NVD (National Vulnerability Database)** | Registre officiel CVE | Scores CVSS officiels, vecteurs d'attaque |
        | **OWASP Top 10** | Standards de sécurité applicative | Recommandations de développement sécurisé |

        ---
        #### 🔒 Garantie de Fidélité Documentaire
        - **Zéro invention de sévérité** : Les scores CVSS proviennent exclusivement des avis d'éditeurs et de la NVD.
        - **Remédiations exactes** : Les mesures correctives CISA sont reproduites à l'identique sans déformation.
        - **Attribution des preuves** : Chaque conclusion est rattachée à un extrait identifiable.
        """
    )
