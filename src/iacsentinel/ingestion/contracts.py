"""Intent Contract loading and deterministic validation."""

from __future__ import annotations

from pathlib import Path

import yaml
from pydantic import ValidationError

from iacsentinel.contracts import ContractValidationError, IntentContract


def load_contract(path: str) -> IntentContract:
    """Load and validate the developer's intent contract YAML. Raises ContractValidationError on error."""
    contract_path = Path(path)
    if not contract_path.exists() or not contract_path.is_file():
        raise ContractValidationError(f"Intent contract file not found: {path}")

    try:
        raw_text = contract_path.read_text(encoding="utf-8")
        data = yaml.safe_load(raw_text)
    except (OSError, yaml.YAMLError) as exc:
        raise ContractValidationError(f"Failed to parse intent contract YAML '{path}': {exc}") from exc

    if not isinstance(data, dict):
        raise ContractValidationError(f"Intent contract '{path}' must be a YAML mapping")

    try:
        return IntentContract.model_validate(data)
    except ValidationError as exc:
        raise ContractValidationError(f"Intent contract '{path}' failed schema validation: {exc}") from exc
