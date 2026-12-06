"""Public exercise totals and per-entry energy in the member's display unit."""

import asyncio
import json
from unittest.mock import Mock

from lxml import html
from myfitnesspal import Client

from myfitnesspal_mcp import server


def section(name, column, entries):
    rows = "".join(
        f"<tr><td><a>{label}</a></td><td>{amount}</td></tr>" for label, amount in entries
    )
    return f"""<table class="table0"><thead><tr><td>{name}</td><td>{column}</td></tr></thead>
        <tbody>{rows}<tr class="bottom"></tr></tbody></table>"""


def exercises(monkeypatch, unit, cardio=(), strength=(), strength_column=None):
    day = "2026-12-06"
    energy = f"{unit} Burned"
    page = (
        f'<input id="date_selector" value="{day}">'
        + section("Cardiovascular", energy, cardio)
        + section("Strength Training", strength_column or energy, strength)
    )
    client = Client.__new__(Client)
    client._user_metadata = {"username": "member", "unit_preferences": {"energy": unit.lower()}}
    client._get_document_for_url = Mock(return_value=html.fromstring(page))
    monkeypatch.setattr(server, "get_mfp_client", lambda: client)
    params = server.GetExercisesInput(date=day, response_format="json")
    return json.loads(asyncio.run(server.mfp_get_exercises(params)))


def test_kj_sums_cardio_and_strength_before_rounding(monkeypatch):
    data = exercises(
        monkeypatch, "Kilojoules", [("Ride", "4,158"), ("Walk", 100)], [("Squat", 100)]
    )
    assert data["account_energy_unit"] == "kJ"
    assert data["total_kilojoules_burned"] == 4358
    assert data["total_calories_burned"] == 1041.587
    squat = data["exercises"][1]["entries"][0]
    assert squat["nutrition_information"]["kilojoules burned"] == squat["energy_kj"] == 100
    assert squat["energy_kcal"] == 23.901


def test_kcal_keeps_a_negative_step_adjustment(monkeypatch):
    data = exercises(monkeypatch, "Calories", [("Run", 120), ("Step adjustment", "−25")])
    assert data["account_energy_unit"] == "kcal"
    assert data["exercises"][0]["entries"][1]["energy_kcal"] == -25
    assert data["total_calories_burned"] == 95
    assert data["total_kilojoules_burned"] == 397.48


def test_unreported_energy_is_distinct_from_zero(monkeypatch):
    data = exercises(monkeypatch, "Calories", [("Ride", "—"), ("Walk", 0)], [("Squat", 3)], "Sets")
    cardio, strength = data["exercises"]
    assert [row["energy_kcal"] for row in cardio["entries"]] == [None, 0]
    assert strength["entries"][0]["energy_kcal"] is None
    assert data["total_calories_burned"] is data["total_kilojoules_burned"] is None


def test_empty_log_totals_zero(monkeypatch):
    data = exercises(monkeypatch, "Kilojoules")
    assert data["total_kilojoules_burned"] == data["total_calories_burned"] == 0
