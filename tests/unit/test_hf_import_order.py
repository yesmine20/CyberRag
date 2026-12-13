"""Static checks ensuring chunk scripts configure Hugging Face before imports."""

import ast
from pathlib import Path


def _import_roots(node: ast.Import | ast.ImportFrom) -> set[str]:
    if isinstance(node, ast.Import):
        return {alias.name.split(".", maxsplit=1)[0] for alias in node.names}
    if node.module is None:
        return set()
    return {node.module.split(".", maxsplit=1)[0]}


def test_chunk_scripts_configure_environment_before_hugging_face_imports() -> None:
    scripts = (
        Path("scripts/build_chunks.py"),
        Path("scripts/validate_chunks.py"),
    )
    hugging_face_roots = {"transformers", "huggingface_hub"}

    for path in scripts:
        tree = ast.parse(path.read_text(encoding="utf-8"), filename=str(path))
        imports = [
            node
            for node in ast.walk(tree)
            if isinstance(node, (ast.Import, ast.ImportFrom))
        ]
        config_imports = [
            node
            for node in imports
            if isinstance(node, ast.ImportFrom) and node.module == "src.config"
        ]
        hugging_face_imports = [
            node for node in imports if _import_roots(node) & hugging_face_roots
        ]

        assert len(config_imports) == 1, f"Expected one src.config import in {path}"
        assert hugging_face_imports, f"Expected a Hugging Face import in {path}"
        assert config_imports[0] in tree.body, f"src.config import must be top-level in {path}"

        config_position = (config_imports[0].lineno, config_imports[0].col_offset)
        for hf_import in hugging_face_imports:
            hf_position = (hf_import.lineno, hf_import.col_offset)
            assert config_position < hf_position, (
                f"{path} imports a Hugging Face package before src.config"
            )
