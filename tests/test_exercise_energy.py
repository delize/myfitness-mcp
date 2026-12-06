"""Exercise log energy uses the member's display unit; Calories means kcal."""

import asyncio
import json
from unittest.mock import Mock, patch

import pytest
from lxml import html
from myfitnesspal import Client

from myfitnesspal_mcp import server

DAY = "2025-01-02"


def table(name, headers, rows):
    columns = "".join(f"<td>{value}</td>" for value in [name, *headers])
    entries = "".join(
        "<tr><td><a>Fixture exercise</a></td>"
        + "".join(f"<td>{row.get(key) if row.get(key) is not None else ''}</td>" for key in headers)
        + "</tr>"
        for row in rows
    )
    return f'<table class="table0"><thead><tr>{columns}</tr></thead><tbody>{entries}<tr class="bottom"/></tbody></table>'


def run(page, preference=None):
    client = Client.__new__(Client)
    client._user_metadata = {"username": "fixture", "unit_preferences": {"energy": preference}}
    client._get_document_for_url = Mock(return_value=html.fromstring(page))
    with patch.object(server, "get_mfp_client", return_value=client):
        result = asyncio.run(
            server.mfp_get_exercises(server.GetExercisesInput(date=DAY, response_format="json"))
        )
    client._get_document_for_url.assert_called_once()
    assert client._get_document_for_url.call_args.args[0].endswith(
        f"exercise/diary/fixture?date={DAY}"
    )
    return result


def exercise_log(cardio, strength=(), goal_unit="kilojoules"):
    def headers(rows, default):
        return list(dict.fromkeys(key for row in rows for key in row)) or default

    doc = (
        f'<input id="date_selector" value="{DAY}">'
        + table("Cardiovascular", headers(cardio, ["minutes"]), cardio)
        + table("Strength Training", headers(strength, ["sets"]), strength)
    )
    return json.loads(run(doc, goal_unit))


def test_kilojoules_are_summed_before_conversion():
    fields = {"kilojoules burned": 1, "minutes": 5}
    data = exercise_log([fields, fields], [fields])
    assert data["total_calories_burned"] == round(3 / 4.184, 3)
    assert data["total_kilojoules_burned"] == 3
    assert data["account_energy_unit"] == "kJ"
    entry = data["exercises"][1]["entries"][0]
    assert entry["nutrition_information"] == fields
    assert entry["energy_kj"] == 1
    assert entry["energy_kcal"] == round(1 / 4.184, 3)


def test_kcal_total_preserves_signed_adjustments():
    data = exercise_log(
        [{"calories burned": 120}, {"calories burned": -25}],
        [{"calories burned": 5}],
        goal_unit="calories",
    )
    assert data["total_calories_burned"] == 100
    assert data["total_kilojoules_burned"] == 418.4
    assert data["account_energy_unit"] == "kcal"


@pytest.mark.parametrize("strength", [[{"sets": 3}], [{"kilojoules burned": None}]])
def test_missing_energy_is_unknown(strength):
    data = exercise_log([{"kilojoules burned": 10}], strength)
    assert data["total_calories_burned"] is None
    assert data["total_kilojoules_burned"] is None
    assert data["exercises"][0]["entries"][0]["energy_kj"] == 10
    assert data["exercises"][1]["entries"][0]["energy_kcal"] is None


@pytest.mark.parametrize(
    "display, expected", [("−35", -35), ("—", None), ("4,358", 4358), ("0", 0)]
)
def test_parses_published_energy_without_losing_sign_or_missingness(display, expected):
    data = exercise_log([{"kJ burned": display}])
    assert data["total_kilojoules_burned"] == expected
    assert data["exercises"][0]["entries"][0]["energy_kj"] == expected
    assert data["total_calories_burned"] == (
        None if expected is None else round(expected / 4.184, 3)
    )


def test_uses_log_header_to_report_unit_even_on_empty_log():
    doc = f'<input id="date_selector" value="{DAY}">' + table(
        "Cardiovascular", ["Calories Burned"], []
    )
    partial = json.loads(run(doc))
    assert partial["total_calories_burned"] is None
    assert partial["account_energy_unit"] == "kcal"
    complete = json.loads(run(doc + table("Strength Training", ["Sets"], [])))
    assert complete["total_calories_burned"] == 0


def test_rejects_a_different_date():
    doc = '<input id="date_selector" value="2020-01-01">' + table(
        "Cardiovascular", ["kcal burned"], []
    )
    with pytest.raises(RuntimeError, match="Could not verify the date"):
        run(doc)


def test_log_units_drive_conversion_even_if_account_preference_differs():
    data = exercise_log([{"Calories Burned": 100}], goal_unit="kilojoules")
    assert data["account_energy_unit"] == "kJ"
    assert data["total_kilojoules_burned"] == 418.4


@pytest.mark.parametrize("kj, expected", [(418, 100), (900, None)])
def test_dual_label_rows_represent_one_amount_or_a_conflict(kj, expected):
    data = exercise_log([{"calories burned": 100, "kilojoules burned": kj}], goal_unit="calories")
    assert data["total_calories_burned"] == expected
    assert data["exercises"][0]["entries"][0]["energy_kcal"] == expected


def test_preserves_rows_with_unrecognised_headers_without_guessing_units():
    doc = f'<input id="date_selector" value="{DAY}">' + table(
        "Ausdauer", ["Minuten"], [{"Minuten": "45"}]
    )
    data = json.loads(run(doc))
    assert data["exercises"][0]["entries"][0]["nutrition_information"] == {"minuten": 45}
    assert data["total_calories_burned"] is None
