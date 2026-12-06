"""RuleRecipe registry and scanner-ID mapping."""

from __future__ import annotations

from pathlib import Path

import yaml
from pydantic import ValidationError

from iacsentinel.contracts import RuleRecipe, UnsupportedRuleError

_DEFAULT_RULES_DIR = Path(__file__).resolve().parents[3] / "rules" / "aws"
_RECIPE_CACHE: dict[str, RuleRecipe] = {}
_SCANNER_ID_TO_KEY: dict[str, str] = {}


def _load_all_recipes(rules_dir: Path | None = None) -> None:
    target_dir = rules_dir or _DEFAULT_RULES_DIR
    if not target_dir.exists():
        return

    _RECIPE_CACHE.clear()
    _SCANNER_ID_TO_KEY.clear()
    for yaml_path in sorted(target_dir.glob("*.yaml")):
        raw = yaml_path.read_text(encoding="utf-8").strip()
        if not raw:
            continue
        data = yaml.safe_load(raw)
        if not isinstance(data, dict):
            continue
        try:
            recipe = RuleRecipe.model_validate(data)
        except ValidationError as exc:
            raise UnsupportedRuleError(f"Invalid RuleRecipe in {yaml_path}: {exc}") from exc

        _RECIPE_CACHE[recipe.rule_key.upper()] = recipe
        for sid in recipe.scanner_ids:
            _SCANNER_ID_TO_KEY[sid.upper()] = recipe.rule_key.upper()


def clear_recipe_cache() -> None:
    """Clear cached recipes (useful in tests)."""
    _RECIPE_CACHE.clear()
    _SCANNER_ID_TO_KEY.clear()


def resolve_rule_key(rule_or_scanner_id: str) -> str | None:
    """Resolve a canonical rule key (R-01..R-10) or scanner ID (CKV_*, AVD-*) to a rule_key."""
    if not _RECIPE_CACHE:
        _load_all_recipes()
    normalized = rule_or_scanner_id.strip().upper()
    if normalized in _RECIPE_CACHE:
        return normalized
    if normalized in _SCANNER_ID_TO_KEY:
        return _SCANNER_ID_TO_KEY[normalized]
    if normalized.startswith("AWS-"):
        return _SCANNER_ID_TO_KEY.get(f"AVD-{normalized}")
    return None


def get_recipe(rule_key: str) -> RuleRecipe:
    """Retrieve the versioned remediation recipe for rule_key. Raises UnsupportedRuleError if unsupported."""
    if not _RECIPE_CACHE:
        _load_all_recipes()
    resolved = resolve_rule_key(rule_key)
    if not resolved or resolved not in _RECIPE_CACHE:
        raise UnsupportedRuleError(f"Unsupported rule key or scanner ID: {rule_key}")
    return _RECIPE_CACHE[resolved]


def list_recipes() -> list[RuleRecipe]:
    """Return all loaded RuleRecipe objects sorted by rule_key."""
    if not _RECIPE_CACHE:
        _load_all_recipes()
    return [_RECIPE_CACHE[k] for k in sorted(_RECIPE_CACHE)]
