"""Exercise log energy uses the member's display unit; Calories means kcal."""

import asyncio
import json
from unittest.mock import Mock, patch

import pytest
from myfitnesspal.entry import Entry
from myfitnesspal.exercise import Exercise

from myfitnesspal_mcp import server


def exercise_log(cardio, strength=(), goal_unit="kilojoules"):
    client = Mock()
    day = client.get_date.return_value
    day.goals = {goal_unit: 1000} if goal_unit else {}
    day.exercises = [
        Exercise("cardiovascular", [Entry("Ride", fields) for fields in cardio]),
        Exercise("strength training", [Entry("Lift", fields) for fields in strength]),
    ]
    params = server.GetExercisesInput(date="2025-01-02", response_format="json")
    with patch.object(server, "get_mfp_client", return_value=client):
        return json.loads(asyncio.run(server.mfp_get_exercises(params)))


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
    data = exercise_log([{"calories burned": 120}, {"calories burned": -25}],
                        [{"calories burned": 5}], goal_unit="calories")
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


@pytest.mark.parametrize("cardio", [[], [{"calories burned": 0}]])
def test_empty_and_explicit_zero(cardio):
    data = exercise_log(cardio, goal_unit=None)
    assert data["total_calories_burned"] == data["total_kilojoules_burned"] == 0
    assert data["account_energy_unit"] == ("kcal" if cardio else None)
