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
    fn, model = {
        "diary": (server.mfp_get_diary, server.GetDiaryInput),
        "goals": (server.mfp_get_goals, server.GetGoalsInput),
    }[tool]
    return asyncio.run(fn(model(date=day, response_format="json")))


@pytest.mark.parametrize("unit", ["Kilojoules", "Calories"])
def test_diary_and_goals_agree_on_the_published_allowance(client, unit):
    client._get_document_for_url.return_value = diary_page(unit=unit)
    diary, goals = json.loads(read("diary")), json.loads(read("goals"))
    assert diary["daily_goals"] == goals["goals"] == {unit.lower(): 2201, "carbohydrates": 100}
    assert (
        diary["daily_remaining"]
        == goals["daily_remaining"]
        == {unit.lower(): 201, "carbohydrates": 90}
    )
    assert diary["meals"]["lunch"]["entries"][0]["entry_id"] == "123"
    assert diary["daily_totals"][unit.lower()] == 2000
    assert (diary["water"], diary["notes"]) == (250, "fixture note")
    expected = server.get_diary_page_url(client, date.fromisoformat(DAY))
    assert [call.args for call in client._get_document_for_url.call_args_list] == [
        (expected,),
        (expected,),
    ]
    client._get_exercises.assert_not_called()


def test_zero_missing_and_negative_are_distinct(client):
    client._get_document_for_url.return_value = diary_page(goal="0", remaining="−15")
    first = json.loads(read("goals"))
    assert first["goals"]["kilojoules"] == 0
    assert first["daily_remaining"]["kilojoules"] == -15
    client._get_document_for_url.return_value = diary_page(goal="—", remaining="N/A")
    second = json.loads(read("goals"))
    assert second["goals"]["kilojoules"] is None
    assert second["daily_remaining"]["kilojoules"] is None


def test_rejects_a_page_for_a_different_date(client):
    with pytest.raises(RuntimeError, match="Could not verify the date"):
        read("diary", "2025-02-04")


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


def test_diary_uses_displayed_daily_total_over_rounded_entry_sum(client):
    page = diary_page(goal="2,201", remaining="202")
    page.xpath('//tr[@class="total"]/td[2]')[0].text = "1,999"
    client._get_document_for_url.return_value = page
    data = json.loads(read("diary"))
    assert data["daily_totals"]["kilojoules"] == 1999
    assert data["daily_remaining"]["kilojoules"] == 202
    assert data["meals"]["lunch"]["entries"][0]["nutrition"]["kilojoules"] == 2000


def test_footer_summary_and_macro_value_with_multiple_classes(client):
    page = diary_page()
    for row in page.xpath('//tr[contains(@class,"total")]'):
        page.xpath("//tfoot")[0].append(row)
    page.xpath('//span[@class="macro-value"]')[0].set("class", "numeric macro-value")
    client._get_document_for_url.return_value = page
    result = json.loads(read("diary"))
    assert result["daily_goals"]["carbohydrates"] == 100


def test_missing_published_amount_is_not_replaced_with_zero(client):
    page = diary_page()
    page.xpath('//tr[@class="total"]/td[2]')[0].text = "—"
    client._get_document_for_url.return_value = page
    assert json.loads(read("diary"))["daily_totals"]["kilojoules"] is None


def test_reads_nested_meal_and_food_names_and_keeps_ids_on_their_rows(client):
    page = html.fromstring(f"""<input id="date_selector" value="{DAY}"><table>
        <tr class="active meal_header"><td><span>Après Ride</span></td><td><b>Calories</b></td></tr>
        <tr><td><a data-food-entry-id="21"><span>Soup, 1 bowl</span></a></td><td>125</td></tr>
        <tr><td><a data-food-entry-id="22">Tea, 1 cup</a></td><td>—</td>
            <td class="delete"><a href="/food/remove/99">Remove</a></td></tr>
        <tr class="bottom"></tr><tr class="total alt"><td>Your Daily Goal</td><td>1800</td></tr></table>""")
    client._get_document_for_url.return_value = page
    data = json.loads(read("diary"))
    meal = data["meals"]["après ride"]
    assert meal["entries"][0]["entry_id"] == "21"
    assert meal["entries"][0]["short_name"] == "Soup"
    assert "entry_id" not in meal["entries"][1]
    assert meal["entries"][1]["nutrition"]["calories"] is None
    assert meal["totals"]["calories"] is data["daily_totals"]["calories"] is None
    assert data["daily_goals"]["calories"] == 1800


def test_duplicate_meal_headers_do_not_silently_overwrite_foods(client):
    page = diary_page()
    from copy import deepcopy

    header = page.xpath('//tr[@class="meal_header"]')[0]
    header.addprevious(deepcopy(header))
    client._get_document_for_url.return_value = page
    with pytest.raises(RuntimeError, match="Could not identify a unique diary meal"):
        read("diary")


def test_later_meals_inherit_the_table_nutrient_headings(client):
    page = diary_page()
    footer = page.xpath('//tr[@class="total"]')[0]
    footer.addprevious(html.fromstring('<tr class="meal_header"><td colspan="3">Dinner</td></tr>'))
    footer.addprevious(html.fromstring("<tr><td>Soup, 1 bowl</td><td>130</td><td>12</td></tr>"))
    client._get_document_for_url.return_value = page
    dinner = json.loads(read("diary"))["meals"]["dinner"]
    assert (
        dinner["entries"][0]["nutrition"]
        == dinner["totals"]
        == {"kilojoules": 130, "carbohydrates": 12}
    )
