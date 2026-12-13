"""Regenerate the committed API docs: `uv run python -m app.export_docs` (docs/openapi.json, docs/error-catalogue.md).

A test fails when these files are out of date, so a contract change is always visible in the pull request.
"""

from pathlib import Path

from .api.openapi import render_error_catalogue, render_openapi_json
from .main import app


def write_docs(root: Path) -> None:
    (root / "docs").mkdir(exist_ok=True)
    (root / "docs" / "openapi.json").write_text(render_openapi_json(app), encoding="utf-8")
    (root / "docs" / "error-catalogue.md").write_text(render_error_catalogue(), encoding="utf-8")


if __name__ == "__main__":
    write_docs(Path(__file__).resolve().parents[1])
