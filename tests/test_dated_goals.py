"""Read the displayed allowance for one date, including MFP's own adjustments."""
import asyncio
import json
from datetime import date
from unittest.mock import Mock

import pytest
from lxml import html
from myfitnesspal import Client

from myfitnesspal_mcp import server


DAY = "2025-02-03"


def diary_page(unit="Kilojoules", goal="2,201", remaining="201", day=DAY):
    # A plausible base-goal row between totals and the adjusted goal must not
    # become the published goal. The macro also has a percentage for display.
    return html.fromstring(f"""
        <input id="date_selector" value="{day}">
        <table><tbody>
          <tr class="meal_header"><td>Lunch</td><td>{unit}</td><td>Carbs</td></tr>
          <tr><td><a data-food-entry-id="123">Fixture food</a></td><td>2,000</td><td>10</td></tr>
          <tr class="total"><td>Totals</td><td>2,000</td><td>10</td></tr>
          <tr class="total alt"><td>Base goal</td><td>2,000</td><td>90</td></tr>
          <tr class="total alt"><td>Your Daily Goal </td><td>{goal}</td>
              <td><span class="macro-value">100</span><span>50%</span></td></tr>
          <tr class="total remaining"><td>Remaining</td><td>{remaining}</td><td>90</td></tr>
        </tbody><tfoot><tr><td class="extra">You've earned 201 extra {unit} from exercise today</td></tr></tfoot></table>
    """)


@pytest.fixture
def client(monkeypatch):
    client = Client.__new__(Client)
    client.unit_aware = False
    monkeypatch.setattr(Client, "effective_username", "member")
    client._get_document_for_url = Mock(return_value=diary_page())
    client._get_notes = Mock(return_value="fixture note")
    client._get_water = Mock(return_value=250)
    # MFP can round the diary credit separately from logged exercise.
    client._get_exercises = Mock(return_value=[{"kilojoules burned": 200}])
    monkeypatch.setattr(server, "get_mfp_client", lambda: client)
    return client


def read(tool, day=DAY):
    fn, model = {"diary": (server.mfp_get_diary, server.GetDiaryInput),
                 "goals": (server.mfp_get_goals, server.GetGoalsInput)}[tool]
    return asyncio.run(fn(model(date=day, response_format="json")))


@pytest.mark.parametrize("tool", ["diary", "goals"])
@pytest.mark.parametrize("unit", ["Kilojoules", "Calories"])
def test_reads_labelled_rows_without_adding_exercise(client, tool, unit):
    client._get_document_for_url.return_value = diary_page(unit=unit)
    data = json.loads(read(tool))
    goals = data["daily_goals" if tool == "diary" else "goals"]
    assert goals == {unit.lower(): 2201, "carbohydrates": 100}
    assert data["daily_remaining"] == {unit.lower(): 201, "carbohydrates": 90}
    if tool == "diary":
        assert data["meals"]["lunch"]["entries"][0]["entry_id"] == "123"
        assert data["daily_totals"][unit.lower()] == 2000
        assert (data["water"], data["notes"]) == (250, "fixture note")
    client._get_document_for_url.assert_called_once_with(server.get_diary_page_url(client, date.fromisoformat(DAY)))
    client._get_exercises.assert_not_called()


@pytest.mark.parametrize("tool", ["diary", "goals"])
def test_zero_missing_and_negative_are_distinct(client, tool):
    client._get_document_for_url.return_value = diary_page(goal="0", remaining="−15")
    first = json.loads(read(tool))
    assert first["daily_goals" if tool == "diary" else "goals"]["kilojoules"] == 0
    assert first["daily_remaining"]["kilojoules"] == -15
    client._get_document_for_url.return_value = diary_page(goal="—", remaining="N/A")
    second = json.loads(read(tool))
    assert second["daily_goals" if tool == "diary" else "goals"]["kilojoules"] is None
    assert second["daily_remaining"]["kilojoules"] is None


@pytest.mark.parametrize("tool", ["diary", "goals"])
def test_rejects_a_page_for_a_different_date(client, tool):
    result = read(tool, "2025-02-04")
    assert "date" in result.lower()
    with pytest.raises(json.JSONDecodeError):
        json.loads(result)


def test_goals_refresh_and_missing_remaining_row(client):
    page = diary_page(goal="2,000")
    row = page.xpath('//tr[@class="total remaining"]')[0]
    row.getparent().remove(row)
    client._get_document_for_url.side_effect = [page, diary_page()]
    before = json.loads(read("goals"))
    after = json.loads(read("goals"))
    assert before["goals"]["kilojoules"] == 2000
    assert before["daily_remaining"] is None
    assert after["goals"]["kilojoules"] == 2201
    assert after["daily_remaining"]["kilojoules"] == 201
