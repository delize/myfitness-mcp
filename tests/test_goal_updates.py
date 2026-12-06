import asyncio
import json
from copy import deepcopy
from datetime import date
from unittest.mock import Mock

import pytest
from pydantic import ValidationError

from myfitnesspal_mcp import server


def week(unit="calories"):
    def goal(i):
        return {
            "energy": {"value": (2000 + 100 * i) * (4.184 if unit == "kilojoules" else 1), "unit": unit},
            "protein": 100 + i, "fat": 70, "carbohydrates": 250,
            "sodium": 2000 + i, "exercise_protein_percentage": 20,
            "meal_goals": [{"meal_name": "Snack", "protein": 12 + i}],
        }
    return {
        "valid_from": "2020-01-01", "default_group_id": 1, "default_goal": goal(0),
        "daily_goals": [dict(goal(i), day_of_week=day, group_id=i)
                        for i, day in enumerate(server._WEEKDAYS, start=1)],
    }


def response(status, body):
    result = Mock(status_code=status)
    result.json.return_value = body
    return result


def account(item):
    client = Mock()
    client.session.get.return_value = response(200, {"items": [item]})
    client.session.post.side_effect = lambda url, **kw: response(201, json.loads(kw["data"]))
    return client


def invoke(monkeypatch, client, **kwargs):
    monkeypatch.setattr(server, "get_mfp_client", lambda: client)
    return asyncio.run(server.mfp_set_goals(server.SetGoalsInput(**kwargs)))


def posted(client):
    return json.loads(client.session.post.call_args.kwargs["data"])["item"]


@pytest.mark.parametrize("day", [None, "Monday"])
@pytest.mark.parametrize("unit", ["calories", "kilojoules"])
def test_edit_preserves_week_and_converts_energy(monkeypatch, day, unit):
    old = week(unit)
    original = deepcopy(old)
    client = account(old)
    result = json.loads(invoke(monkeypatch, client, day=day, calories=2400, fat=0))
    assert result["success"]
    assert result["updated_goals"] == {"calories": 2400, "fat": 0, "protein": None, "carbohydrates": None}
    assert result["scope"] == ("monday" if day else "whole_week")
    sent = posted(client)
    assert client.session.get.call_args.kwargs["params"]["date"] == sent["valid_from"] == date.today().isoformat()
    assert client.session.post.call_args.args[0].endswith("/v2/nutrient-goals")
    assert "default_group_id" not in sent
    for after, before in zip([sent["default_goal"], *sent["daily_goals"]], [old["default_goal"], *old["daily_goals"]]):
        expected = deepcopy(before)
        expected.pop("group_id", None)
        if not day or before.get("day_of_week") == "monday":
            expected["energy"]["value"] = 2400 if unit == "calories" else 10042
            expected["fat"] = 0
        assert after == expected
    assert old == original


def test_calories_only_rescale_each_days_own_macros(monkeypatch):
    old = week("kilojoules")
    client = account(old)
    assert json.loads(invoke(monkeypatch, client, calories=2325))["success"]
    for before, after in zip(old["daily_goals"], posted(client)["daily_goals"]):
        ratio = round(2325 * 4.184) / before["energy"]["value"]
        for key in ("protein", "fat", "carbohydrates"):
            assert after[key] == round(before[key] * ratio)
        assert after["sodium"] == before["sodium"]
        assert after["meal_goals"] == before["meal_goals"]


def test_204_triggers_reread_and_zero_is_an_update(monkeypatch):
    old = week()
    client = account(old)
    saved = deepcopy(old)
    saved["daily_goals"][0]["protein"] = 0
    client.session.get.side_effect = [response(200, {"items": [old]}), response(200, {"items": [saved]})]
    client.session.post.side_effect = None
    client.session.post.return_value = response(204, None)
    assert json.loads(invoke(monkeypatch, client, day="Monday", protein=0))["success"]
    assert client.session.post.call_count == 1
    assert client.session.get.call_count == 2


@pytest.mark.parametrize("problem", ["missing day", "duplicate day", "missing default", "unknown unit", "empty update", "get failure"])
def test_unconfirmed_input_never_posts(monkeypatch, problem):
    item = week()
    client = account(item)
    kwargs = {"calories": 2400}
    if problem == "missing day":
        item["daily_goals"].pop()
    elif problem == "duplicate day":
        item["daily_goals"][0]["day_of_week"] = "sunday"
    elif problem == "missing default":
        item.pop("default_goal")
    elif problem == "unknown unit":
        item["daily_goals"][0]["energy"]["unit"] = "unknown"
    elif problem == "empty update":
        kwargs = {}
    else:
        client.session.get.return_value = response(403, {})
    assert invoke(monkeypatch, client, **kwargs).startswith("Error")
    client.session.post.assert_not_called()


@pytest.mark.parametrize("scope, changed", [("monday", "sunday"), (None, "default"), ("monday", "meals")])
def test_accepted_but_mismatched_week_is_reported(monkeypatch, scope, changed):
    client = account(week())

    def post(url, **kwargs):
        body = json.loads(kwargs["data"])
        if changed == "sunday":
            body["item"]["daily_goals"][-1]["energy"]["unit"] = "kilojoules"
        elif changed == "default":
            body["item"]["default_goal"]["protein"] = 80
        else:
            body["item"]["daily_goals"][1]["meal_goals"] = []
        return response(200, body)

    client.session.post.side_effect = post
    assert "accepted the update but" in invoke(monkeypatch, client, day=scope, protein=95)
    client.session.post.assert_called_once()


def test_invalid_weekday_fails_validation():
    with pytest.raises(ValidationError):
        server.SetGoalsInput(day="someday", calories=2200)


def test_acknowledged_write_with_failed_reread_is_not_retried(monkeypatch):
    client = account(week())
    client.session.get.side_effect = [response(200, {"items": [week()]}), response(503, {})]
    client.session.post.side_effect = None
    client.session.post.return_value = response(204, None)
    assert "accepted the update, but the saved goals could not be read" in invoke(monkeypatch, client, protein=80)
    client.session.post.assert_called_once()
