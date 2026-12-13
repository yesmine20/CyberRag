"""FastAPI application and RAG lifecycle for CyberRAG."""

from collections.abc import AsyncIterator
from contextlib import asynccontextmanager

from fastapi import FastAPI, HTTPException, Request

from src.api.schemas import AskRequest, AskResponse
from src.rag.generation import create_rag_chain
from src.rag.service import RAGService


@asynccontextmanager
async def lifespan(app: FastAPI) -> AsyncIterator[None]:
    """Own the RAG engine and service for the application lifespan."""
    with create_rag_chain() as engine:
        with RAGService(engine=engine) as service:
            app.state.rag_service = service
            try:
                yield
            finally:
                del app.state.rag_service


app = FastAPI(title="CyberRAG API", lifespan=lifespan)


@app.get("/health")
def health_check() -> dict[str, str]:
    return {"status": "ok"}


@app.get("/ready")
def readiness_check(request: Request) -> dict[str, str]:
    service = getattr(request.app.state, "rag_service", None)
    if service is None:
        raise HTTPException(status_code=503, detail="Le service RAG est indisponible.")
    if service.is_closed:
        raise HTTPException(status_code=503, detail="Le service RAG est fermé.")
    if service.engine.is_closed:
        raise HTTPException(
            status_code=503,
            detail="Le moteur RAG est fermé ou en cours de fermeture.",
        )
    return {"status": "ready"}


@app.post("/ask", response_model=AskResponse)
def ask(payload: AskRequest, request: Request) -> AskResponse:
    service = getattr(request.app.state, "rag_service", None)
    if service is None or service.is_closed or service.engine.is_closed:
        raise HTTPException(status_code=503, detail="Le service RAG est indisponible.")

    conversation_history = None
    if payload.conversation_history is not None:
        conversation_history = [
            turn.model_dump(exclude_none=True) for turn in payload.conversation_history
        ]

    result = service.ask(
        payload.question,
        conversation_history=conversation_history,
        source_type_filter=payload.source_type_filter,
    )
    if not result.is_success:
        raise HTTPException(status_code=500, detail="La requête RAG a échoué.")

    return AskResponse.model_validate(result)
