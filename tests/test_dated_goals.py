"""Read MyFitnessPal's published allowance for the requested diary date."""

import json
from datetime import date
from unittest.mock import Mock, call

import pytest
from lxml import html
from myfitnesspal import Client

from myfitnesspal_mcp import server


def diary_page(day, unit="Kilojoules", goal="2,201", remaining="202"):
    return html.fromstring(f"""
        <input id="date_selector" value="{day}"><table><tbody>
        <tr class="meal_header"><td>Lunch</td><td>{unit}</td><td>Carbs</td></tr>
        <tr><td><a data-food-entry-id="21">Soup</a></td><td>1,200</td><td>10</td></tr>
        <tr class="meal_header"><td>Dinner</td></tr>
        <tr><td><a data-food-entry-id="22">Rice</a></td><td>800</td><td>20</td></tr>
        <tr class="total"><td>Totals</td><td>1,999</td><td>30</td></tr>
        <tr class="total alt"><td>Base goal</td><td>1,800</td></tr>
        <tr class="total alt"><td>Your Daily Goal</td><td>{goal}</td>
            <td><span class="macro-value">100</span><span>50%</span></td></tr>
        <tr class="total remaining"><td>Remaining</td><td>{remaining}</td><td>70</td></tr>
        </tbody></table>""")


@pytest.fixture
def client(monkeypatch):
    member = Client.__new__(Client)
    member._user_metadata = {"username": "member"}
    member._get_document_for_url = Mock()
    member._get_water = Mock(return_value=250)
    member._get_notes = Mock(return_value="")
    monkeypatch.setattr(server, "get_mfp_client", lambda: member)
    return member


@pytest.mark.parametrize("unit", ["Calories", "Kilojoules"])
async def test_historical_diary_and_goals_agree_on_displayed_values(client, unit):
    day = "2025-02-03"
    client._get_document_for_url.return_value = diary_page(day, unit)
    params = {"date": day, "response_format": "json"}
    diary = json.loads(await server.mfp_get_diary(server.GetDiaryInput(**params)))
    goals = json.loads(await server.mfp_get_goals(server.GetGoalsInput(**params)))
    assert diary["daily_goals"] == goals["goals"] == {unit.lower(): 2201, "carbohydrates": 100}
    assert (
        diary["daily_remaining"]
        == goals["daily_remaining"]
        == {unit.lower(): 202, "carbohydrates": 70}
    )
    assert diary["daily_totals"][unit.lower()] == 1999  # Published total, food rows sum to 2000.
    dinner = diary["meals"]["dinner"]["entries"][0]
    assert (dinner["entry_id"], dinner["nutrition"][unit.lower()]) == ("22", 800)
    expected = server.get_diary_page_url(client, date.fromisoformat(day))
    assert client._get_document_for_url.call_args_list == [call(expected), call(expected)]


async def test_todays_allowance_refreshes_when_activity_syncs(client, monkeypatch):
    today = date(2026, 12, 6)
    monkeypatch.setattr(server, "date", Mock(today=lambda: today))
    client._get_document_for_url.side_effect = [
        diary_page(today, goal="2,000", remaining="—"),
        diary_page(today, goal="1,999", remaining="0"),
    ]
    params = server.GetGoalsInput(response_format="json")
    before = json.loads(await server.mfp_get_goals(params))
    after = json.loads(await server.mfp_get_goals(params))
    assert (before["goals"]["kilojoules"], before["daily_remaining"]["kilojoules"]) == (2000, None)
    assert (after["goals"]["kilojoules"], after["daily_remaining"]["kilojoules"]) == (1999, 0)


async def test_rejects_a_diary_for_the_wrong_date(client):
    client._get_document_for_url.return_value = diary_page("2025-02-03")
    with pytest.raises(RuntimeError, match="verify the date"):
        await server.mfp_get_diary(server.GetDiaryInput(date="2025-02-04"))
