"""Nutrition and mass for the full labelled serving."""

import asyncio
import json
from unittest.mock import Mock

from myfitnesspal_mcp import server


def serving(value, unit, multiplier, weight=None):
    return {"value": value, "unit": unit, "nutrition_multiplier": multiplier, "gram_weight": weight}


def details(monkeypatch, sizes, grams=None, unit="calories"):
    food = {
        "id": 42,
        "serving_sizes": sizes,
        "nutritional_contents": {
            "grams": grams,
            "energy": {"value": 418.4, "unit": unit},
            "protein": 8,
            "fat": 0,
        },
    }
    client = Mock()
    client.session.get.return_value.status_code = 200
    client.session.get.return_value.json.return_value = {"items": [food]}
    monkeypatch.setattr(server, "get_mfp_client", lambda: client)
    params = server.GetFoodDetailsInput(mfp_id="42", response_format="json")
    return json.loads(asyncio.run(server.mfp_get_food_details(params)))


def test_count_portions_scale_nutrition_without_inventing_a_mass(monkeypatch):
    data = details(
        monkeypatch,
        [serving(2, "slices", 1, 1), serving(1, "slice", 0.5, 0.5)],
        grams=1,
        unit="kilojoules",
    )
    whole, half = data["serving_options"]
    assert data["servings"] == ["2 slices", "1 slice"]
    assert (whole["calories"], half["calories"], half["nutrition"]["protein"]) == (100, 50, 4)
    assert whole["grams"] is half["grams"] is None
    assert half["nutrition"]["fat"] == 0 and half["nutrition"]["sodium"] is None


def test_published_count_weight_establishes_the_reference_mass(monkeypatch):
    data = details(monkeypatch, [serving(1, "breast", 1.2, 120), serving(1, "half breast", 0.6)])
    assert data["nutrition_basis_grams"] == 100
    assert [option["grams"] for option in data["serving_options"]] == [120, 60]


def test_rounding_an_ounce_label_preserves_the_reported_gram_weight(monkeypatch):
    data = details(
        monkeypatch, [serving(4, "oz", 1.13, 113), serving(1, "cup", 1.2, 120)], grams=100
    )
    assert data["nutrition_basis_grams"] == 100
    assert data["serving_options"][1]["grams"] == 120


def test_conflicting_mass_references_leave_unmeasured_servings_unknown(monkeypatch):
    data = details(monkeypatch, [serving(1, "kg", 1), serving(5, "g", 1), serving(1, "cup", None)])
    measured, _, cup = data["serving_options"]
    assert measured["grams"] == 1000
    assert cup["grams"] is cup["calories"] is None
