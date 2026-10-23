import os
from dataclasses import dataclass
from pathlib import Path

from dotenv import load_dotenv

load_dotenv()  # read .env into environment variables (does nothing if the file is absent)

ROOT = Path(__file__).resolve().parent.parent


@dataclass(frozen=True)  # frozen: settings can't be modified accidentally at runtime
class Settings:
    embedding_model: str = os.getenv("EMBEDDING_MODEL", "BAAI/bge-small-en-v1.5")
    query_prefix: str = os.getenv("QUERY_PREFIX", "")
    top_k: int = int(os.getenv("TOP_K", "3"))
    artifacts_dir: Path = ROOT / "artifacts"
    kb_path: Path = ROOT / "data" / "knowledge_base" / "sources.jsonl"


settings = Settings()