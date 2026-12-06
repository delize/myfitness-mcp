"""Exercise the full-week replacement that backs the goal-writing tool."""

import json
from copy import deepcopy
from unittest.mock import Mock

import pytest
from lxml import html
from mcp.shared.memory import create_connected_server_and_client_session
from pydantic import ValidationError
from requests import Timeout

from myfitnesspal_mcp import server

DAY = "2025-02-03"
WEEKDAYS = ("monday", "tuesday", "wednesday", "thursday", "friday", "saturday", "sunday")


def account(monkeypatch, unit="calories"):
    def goal(index):
        return {
            "energy": {
                "value": (2000 + 100 * index) * (4.184 if unit == "kilojoules" else 1),
                "unit": unit,
            },
            "protein": 100 + index,
            "fat": 70,
            "carbohydrates": 250,
            "sodium": 2000 + index,
            "meal_goals": [{"meal_name": "Lunch", "protein": 20 + index}],
        }

    week = {
        "valid_from": "2020-01-01",
        "default_goal": goal(0),
        "daily_goals": [dict(goal(i), day_of_week=day) for i, day in enumerate(WEEKDAYS, 1)],
    }
    client = Mock(user_metadata={})
    client._get_document_for_url.return_value = html.fromstring(
        f'<input id="date_selector" value="{DAY}">'
    )
    fetched = client.session.get.return_value
    fetched.status_code = 200
    fetched.json.return_value = {"items": [week]}

    def save(url, *, json, **kwargs):
        fetched.json.return_value = {"items": [deepcopy(json["item"])]}
        return Mock(status_code=204)

    client.session.post.side_effect = save
    monkeypatch.setattr(server, "get_mfp_client", lambda: client)
    return client, week


async def update(**changes):
    return json.loads(await server.mfp_set_goals(server.SetGoalsInput(**changes)))


async def test_weekday_edit_preserves_the_rest_of_the_week_and_meal_settings(monkeypatch):
    client, old = account(monkeypatch, "kilojoules")
    expected = deepcopy(old)
    expected["valid_from"] = DAY
    wednesday = expected["daily_goals"][2]
    wednesday["energy"]["value"] = 10042  # 2,400 kcal, rounded to whole kJ.
    wednesday["fat"] = 0
    result = await update(day="Wednesday", calories=2400, fat=0)
    assert result["success"] and result["scope"] == "wednesday"
    assert client.session.post.call_args.kwargs["json"]["item"] == expected
    assert client.session.get.call_args.kwargs["params"]["date"] == DAY


async def test_whole_week_energy_change_scales_each_days_own_macros(monkeypatch):
    client, old = account(monkeypatch)
    assert (await update(calories=2300))["scope"] == "whole_week"
    saved = client.session.post.call_args.kwargs["json"]["item"]
    for before, after in zip(
        [old["default_goal"], *old["daily_goals"]],
        [saved["default_goal"], *saved["daily_goals"]],
        strict=True,
    ):
        assert after["energy"]["value"] == 2300
        ratio = 2300 / before["energy"]["value"]
        for nutrient in ("fat", "carbohydrates", "protein"):
            assert after[nutrient] == round(before[nutrient] * ratio)


def test_misspelled_weekday_field_cannot_widen_a_write():
    with pytest.raises(ValidationError, match="Extra inputs"):
        server.SetGoalsInput(weekday="monday", protein=90)


async def test_incomplete_untouched_day_blocks_the_full_replacement(monkeypatch):
    client, week = account(monkeypatch)
    del week["daily_goals"][4]["protein"]
    with pytest.raises(RuntimeError, match="complete week"):
        await update(day="monday", protein=90)
    client.session.post.assert_not_called()


async def test_accepted_but_unsaved_edit_returns_an_mcp_error(monkeypatch):
    client, old = account(monkeypatch)
    old["valid_from"] = DAY

    def echo(url, *, json, **kwargs):
        return Mock(status_code=201, json=lambda: json)

    client.session.post.side_effect = echo
    async with create_connected_server_and_client_session(server.mcp) as session:
        result = await session.call_tool(
            "mfp_set_goals", {"params": {"day": "wednesday", "protein": 90}}
        )
    assert result.isError and "saved wednesday protein differs" in result.content[0].text
    assert client.session.get.call_count == 2
    client.session.post.assert_called_once()


async def test_dropped_meal_goals_on_an_untouched_day_are_detected(monkeypatch):
    client, _ = account(monkeypatch)

    def save(url, *, json, **kwargs):
        saved = deepcopy(json["item"])
        saved["daily_goals"][1]["meal_goals"] = []
        client.session.get.return_value.json.return_value = {"items": [saved]}
        return Mock(status_code=204)

    client.session.post.side_effect = save
    with pytest.raises(RuntimeError, match="saved tuesday meal_goals differs"):
        await update(day="monday", protein=95)
    client.session.post.assert_called_once()


async def test_timeout_leaves_the_write_unrepeated(monkeypatch):
    client, _ = account(monkeypatch)
    client.session.post.side_effect = Timeout()
    with pytest.raises(RuntimeError, match="outcome is unknown"):
        await update(day="monday", protein=90)
    client.session.post.assert_called_once()
