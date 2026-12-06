import asyncio
import json
from copy import deepcopy
from datetime import UTC, datetime
from unittest.mock import Mock

import pytest
from pydantic import ValidationError

from myfitnesspal_mcp import goal_updates, server


def week(unit="calories"):
    def goal(i):
        return {
            "energy": {
                "value": (2000 + 100 * i) * (4.184 if unit == "kilojoules" else 1),
                "unit": unit,
            },
            "protein": 100 + i,
            "fat": 70,
            "carbohydrates": 250,
            "sodium": 2000 + i,
            "exercise_protein_percentage": 20,
            "meal_goals": [{"meal_name": "Snack", "protein": 12 + i}],
        }

    return {
        "valid_from": "2020-01-01",
        "default_group_id": 1,
        "default_goal": goal(0),
        "daily_goals": [
            dict(goal(i), day_of_week=day, group_id=i)
            for i, day in enumerate(goal_updates.WEEKDAYS, start=1)
        ],
    }


def response(status, body):
    result = Mock(status_code=status)
    result.json.return_value = body
    return result


def account(item):
    client = Mock(user_metadata={"location_preferences": {"time_zone": "UTC"}})
    client.session.get.return_value = response(200, {"items": [item]})

    def save(url, **kwargs):
        body = deepcopy(kwargs["json"])
        client.session.get.return_value = response(200, {"items": [body["item"]]})
        return response(204, None)

    client.session.post.side_effect = save
    return client


def invoke(monkeypatch, client, **kwargs):
    monkeypatch.setattr(server, "get_mfp_client", lambda: client)
    return asyncio.run(server.mfp_set_goals(server.SetGoalsInput(**kwargs)))


def invoke_error(monkeypatch, client, **kwargs):
    with pytest.raises(RuntimeError) as error:
        invoke(monkeypatch, client, **kwargs)
    return str(error.value)


def posted(client):
    return client.session.post.call_args.kwargs["json"]["item"]


@pytest.mark.parametrize("day, unit", [(None, "calories"), ("Monday", "kilojoules")])
def test_edit_preserves_week_and_converts_energy(monkeypatch, day, unit):
    old = week(unit)
    original = deepcopy(old)
    client = account(old)
    result = json.loads(invoke(monkeypatch, client, day=day, calories=2400, fat=0))
    assert result["success"]
    assert result["updated_goals"] == {
        "calories": 2400,
        "fat": 0,
        "protein": None,
        "carbohydrates": None,
    }
    assert result["scope"] == ("monday" if day else "whole_week")
    sent = posted(client)
    assert (
        client.session.get.call_args.kwargs["params"]["date"]
        == sent["valid_from"]
        == datetime.now(UTC).date().isoformat()
    )
    assert client.session.post.call_args.args[0].endswith("/v2/nutrient-goals")
    assert "default_group_id" not in sent
    for after, before in zip(
        [sent["default_goal"], *sent["daily_goals"]], [old["default_goal"], *old["daily_goals"]]
    ):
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


def test_partial_untouched_day_blocks_replacement(monkeypatch):
    old = week()
    old["daily_goals"][4].pop("protein")
    client = account(old)
    assert "complete week" in invoke_error(monkeypatch, client, day="monday", protein=80)
    client.session.post.assert_not_called()


def test_duplicate_weekday_blocks_replacement(monkeypatch):
    old = week()
    old["daily_goals"][0]["day_of_week"] = "sunday"
    client = account(old)
    assert "seven distinct" in invoke_error(monkeypatch, client, protein=80)
    client.session.post.assert_not_called()


def test_detects_loss_of_untouched_meal_goals(monkeypatch):
    client = account(week())

    def save(url, **kwargs):
        body = deepcopy(kwargs["json"])
        body["item"]["daily_goals"][1]["meal_goals"] = []
        client.session.get.return_value = response(200, {"items": [body["item"]]})
        return response(201, kwargs["json"])

    client.session.post.side_effect = save
    assert "saved tuesday meal_goals differs" in invoke_error(
        monkeypatch, client, day="monday", protein=95
    )
    client.session.post.assert_called_once()


def test_acknowledged_write_with_failed_reread_is_not_retried(monkeypatch):
    client = account(week())
    client.session.get.side_effect = [response(200, {"items": [week()]}), response(503, {})]
    client.session.post.side_effect = None
    client.session.post.return_value = response(204, None)
    assert "accepted the update, but the saved week could not be verified" in invoke_error(
        monkeypatch, client, protein=80
    )
    client.session.post.assert_called_once()


@pytest.mark.parametrize(
    "inputs",
    [{"weekday": "monday", "protein": 80}, {"day": "someday", "fat": 50}, {"protein": False}],
)
def test_invalid_scope_or_amount_is_rejected(inputs):
    with pytest.raises(ValidationError):
        server.SetGoalsInput(**inputs)


def test_echoed_payload_cannot_confirm_an_ignored_write(monkeypatch):
    old = dict(week(), valid_from=datetime.now(UTC).date().isoformat())
    client = account(old)
    client.session.post.side_effect = lambda url, **kwargs: response(201, deepcopy(kwargs["json"]))
    result = invoke_error(monkeypatch, client, day="wednesday", protein=80)
    assert "saved wednesday protein differs" in result
    assert client.session.get.call_count == 2
    client.session.post.assert_called_once()


def test_midnight_uses_members_local_date(monkeypatch):
    from zoneinfo import ZoneInfo

    instant = datetime(2025, 5, 4, 16, tzinfo=UTC)

    class Clock(datetime):
        @classmethod
        def now(cls, tz=None):
            return instant.astimezone(tz)

    client = account(week())
    client.user_metadata["location_preferences"]["time_zone"] = "Australia/Adelaide"
    monkeypatch.setattr(goal_updates, "datetime", Clock)
    assert json.loads(invoke(monkeypatch, client, day="monday", protein=91))["success"]
    assert (
        posted(client)["valid_from"]
        == instant.astimezone(ZoneInfo("Australia/Adelaide")).date().isoformat()
    )
    assert posted(client)["valid_from"] == "2025-05-05"


def test_unresolved_zone_uses_the_provider_date(monkeypatch):
    from lxml import html

    client = account(week())
    client.user_metadata["location_preferences"]["time_zone"] = "Pacific Time (US & Canada)"
    client._get_document_for_url.return_value = html.fromstring(
        '<input id="date_selector" value="2025-09-18">'
    )
    assert json.loads(invoke(monkeypatch, client, protein=95))["success"]
    assert posted(client)["valid_from"] == "2025-09-18"


def test_expired_version_is_not_used_for_a_full_replacement(monkeypatch):
    old = dict(week(), valid_to="2020-01-05")
    client = account(old)
    assert "different date" in invoke_error(monkeypatch, client, protein=80)
    client.session.post.assert_not_called()


def test_timeout_leaves_writes_unrepeated(monkeypatch):
    from requests import Timeout

    client = account(week())
    client.session.post.side_effect = Timeout()
    assert "outcome is unknown" in invoke_error(monkeypatch, client, protein=95)
    client.session.post.assert_called_once()


def test_energy_only_change_with_no_prior_split_requires_macro_input(monkeypatch):
    old = week()
    old["daily_goals"][0]["energy"]["value"] = 0
    client = account(old)
    assert "Cannot rescale" in invoke_error(monkeypatch, client, calories=2000)
    client.session.post.assert_not_called()


def test_matching_goal_does_not_create_another_version(monkeypatch):
    item = week()
    client = account(item)
    result = invoke(monkeypatch, client, day="monday", protein=item["daily_goals"][0]["protein"])
    assert json.loads(result)["success"]
    client.session.post.assert_not_called()


def test_concurrent_updates_preserve_both_days(monkeypatch):
    client = account(week())
    monkeypatch.setattr(server, "get_mfp_client", lambda: client)

    async def update_both():
        return await asyncio.gather(
            *(
                server.mfp_set_goals(server.SetGoalsInput(day=day, protein=amount))
                for day, amount in [("monday", 141), ("tuesday", 135)]
            )
        )

    assert all(json.loads(result)["success"] for result in asyncio.run(update_both()))
    saved = client.session.get.return_value.json()["items"][0]
    assert [row["protein"] for row in saved["daily_goals"][:2]] == [141, 135]
    assert client.session.post.call_count == 2


def test_mcp_flags_a_failed_write(monkeypatch):
    from mcp.shared.memory import create_connected_server_and_client_session

    client = account(week())
    client.session.post.side_effect = None
    client.session.post.return_value = response(403, {})
    monkeypatch.setattr(server, "get_mfp_client", lambda: client)

    async def request():
        async with create_connected_server_and_client_session(server.mcp) as session:
            return await session.call_tool(
                "mfp_set_goals", {"params": {"day": "monday", "protein": 95}}
            )

    result = asyncio.run(request())
    assert result.isError and "HTTP 403" in result.content[0].text
    client.session.post.assert_called_once()
