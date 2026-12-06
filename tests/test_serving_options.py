import asyncio
import json
from unittest.mock import patch

import pytest

from myfitnesspal_mcp import server


def details(sizes, grams=1, energy_unit="calories"):
    food = {
        "serving_sizes": sizes,
        "nutritional_contents": {
            "grams": grams,
            "energy": {"value": 418.4, "unit": energy_unit},
            "protein": 8,
            "fat": 0,
        },
    }
    with (
        patch.object(server, "get_mfp_client"),
        patch.object(server, "get_food_v2", return_value=food),
    ):
        return json.loads(
            asyncio.run(
                server.mfp_get_food_details(
                    server.GetFoodDetailsInput(mfp_id="42", response_format="json")
                )
            )
        )


def option(value, unit, multiplier):
    return {"value": value, "unit": unit, "nutrition_multiplier": multiplier}


def test_count_portions_and_kj_without_assumed_mass():
    data = details(
        [
            dict(option(2, "slices", 1), gram_weight=1),
            dict(option(1, "slice", 0.5), gram_weight=0.5),
        ],
        energy_unit="kilojoules",
    )
    assert data["servings"] == ["2 slices", "1 slice"]
    assert data["nutrition_basis_grams"] is None
    assert data["calories"] == pytest.approx(100)
    first, half = data["serving_options"]
    assert first["grams"] is half["grams"] is None
    assert (first["calories"], half["calories"]) == (100, 50)
    assert (first["nutrition"]["protein"], half["nutrition"]["protein"]) == (8, 4)
    assert half["nutrition"]["fat"] == 0
    assert half["nutrition"]["sodium"] is None


def test_measured_choice_relates_portions_to_mass():
    data = details([option(40, "grams", 0.5), option(1, "bowl", 1.5)])
    assert data["nutrition_basis_grams"] == 80
    assert [s["grams"] for s in data["serving_options"]] == [40, 120]


def test_conflicting_anchors_or_missing_scale():
    data = details([option(1, "kg", 1), option(5, "g", 1), option(1, "cup", None)])
    assert data["nutrition_basis_grams"] is None
    measured, _, cup = data["serving_options"]
    assert measured["grams"] == 1000
    assert cup["grams"] is cup["calories"] is cup["nutrition"]["protein"] is None


def test_reported_basis_when_no_mass_label():
    data = details([option(1, "cup", 0.5)], grams=120)
    assert data["serving_options"][0]["grams"] == 60


def test_markdown_shows_scaled_amounts_for_full_label():
    food = {
        "serving_sizes": [option(2, "slices", 0.5)],
        "nutritional_contents": {"energy": {"value": 200, "unit": "calories"}, "protein": 8},
    }
    with (
        patch.object(server, "get_mfp_client"),
        patch.object(server, "get_food_v2", return_value=food),
    ):
        result = asyncio.run(server.mfp_get_food_details(server.GetFoodDetailsInput(mfp_id="42")))
    assert "**2 slices** — 100 kcal, protein 4" in result


def test_count_portions_have_real_published_weights_without_a_reference_mass():
    data = details(
        [
            dict(option(1, "breast", 1.2), gram_weight=120),
            dict(option(1, "cup, diced", 1.35), gram_weight=135),
            option(1, "half cup", 0.675),
        ],
        grams=None,
    )
    assert data["nutrition_basis_grams"] == 100
    assert [s["grams"] for s in data["serving_options"]] == [120, 135, 67.5]


def test_prefer_published_mass_within_rounding_of_an_ounce_anchor():
    data = details(
        [
            dict(option(4, "oz", 1.13), gram_weight=113),
            dict(option(1, "cup", 1.2), gram_weight=120),
        ],
        grams=100,
    )
    assert data["nutrition_basis_grams"] == 100
    assert data["serving_options"][1]["grams"] == 120


def test_provider_mass_is_available_even_if_nutrients_cannot_be_scaled():
    data = details([dict(option(1, "cup", None), gram_weight=135)], grams=None)
    serving = data["serving_options"][0]
    assert serving["grams"] == 135
    assert serving["calories"] is None


@pytest.mark.parametrize("ids", [["52"], ["41", "41"]])
def test_food_details_refuses_unconfirmed_food_identity(ids):
    from unittest.mock import Mock

    client = Mock()
    client.session.get.return_value.status_code = 200
    client.session.get.return_value.json.return_value = {"items": [{"id": i} for i in ids]}
    with (
        patch.object(server, "get_mfp_client", return_value=client),
        pytest.raises(RuntimeError, match="Could not confirm a unique food record"),
    ):
        asyncio.run(server.mfp_get_food_details(server.GetFoodDetailsInput(mfp_id="41")))
