"""Unit tests for the 10 AWS RuleRecipes and recipe registry."""

from pathlib import Path

import pytest

from iacsentinel.contracts import RuleRecipe, UnsupportedRuleError
from iacsentinel.ingestion import clear_recipe_cache, get_recipe, list_recipes, resolve_rule_key


def setup_function():
    clear_recipe_cache()


def test_all_ten_recipes_loaded_and_valid():
    recipes = list_recipes()
    keys = [r.rule_key for r in recipes]
    assert keys == [f"R-{i:02d}" for i in range(1, 11)]
    for recipe in recipes:
        assert isinstance(recipe, RuleRecipe)
        assert recipe.scanner_ids
        assert Path(recipe.vulnerable_fixture).exists(), f"Missing {recipe.vulnerable_fixture}"
        assert Path(recipe.safe_fixture).exists(), f"Missing {recipe.safe_fixture}"


@pytest.mark.parametrize(
    "scanner_id,expected_key",
    [
        ("CKV_AWS_54", "R-01"),
        ("AVD-AWS-0086", "R-01"),
        ("CKV_AWS_145", "R-02"),
        ("CKV_AWS_21", "R-03"),
        ("CKV_AWS_24", "R-04"),
        ("CKV_AWS_17", "R-05"),
        ("CKV_AWS_16", "R-06"),
        ("CKV_AWS_3", "R-07"),
        ("CKV_AWS_79", "R-08"),
        ("CKV_AWS_62", "R-09"),
        ("CKV_AWS_7", "R-10"),
    ],
)
def test_get_recipe_by_scanner_id(scanner_id: str, expected_key: str):
    assert resolve_rule_key(scanner_id) == expected_key
    recipe = get_recipe(scanner_id)
    assert recipe.rule_key == expected_key


def test_get_recipe_unsupported_raises():
    with pytest.raises(UnsupportedRuleError):
        get_recipe("CKV_AWS_999999")
