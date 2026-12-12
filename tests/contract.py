"""Check real responses against the committed OpenAPI file (story 04)."""

import json
from pathlib import Path
from typing import Any

from jsonschema import Draft202012Validator

OPENAPI: dict[str, Any] = json.loads((Path(__file__).parents[1] / "docs" / "openapi.json").read_text(encoding="utf-8"))


def assert_matches_contract(response: Any, method: str, path_template: str) -> None:
    """The status must be documented for this operation and a JSON body must fit the documented schema."""
    op = OPENAPI["paths"][path_template][method.lower()]
    documented = op["responses"].get(str(response.status_code))
    assert documented is not None, f"{method} {path_template} returned undocumented status {response.status_code}"
    content = documented.get("content", {}).get("application/json")
    if content is None:
        return  # e.g. a binary download
    schema = {**content["schema"], "components": OPENAPI["components"]}
    Draft202012Validator(schema).validate(response.json())
