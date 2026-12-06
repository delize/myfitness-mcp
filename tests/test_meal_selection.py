"""Resolve meal writes from a dated diary and verify the saved entry."""

import json
from datetime import date
from unittest.mock import Mock

import pytest
from lxml import html
from myfitnesspal import Client

from myfitnesspal_mcp import server

DAY = date(2025, 2, 3)


def diary(lunch="", ride="", ride_name="Après Ride"):
    return html.fromstring(f"""<input id="date_selector" value="{DAY}"><table>
        <tr class="meal_header"><td>Lunch</td></tr>{lunch}
        <tr class="bottom"><td><a href="/food/add_to_diary?meal=2">Add</a></td></tr>
        <tr class="meal_header"><td>{ride_name}</td></tr>{ride}
        <tr class="bottom"><td><a href="/food/add_to_diary?meal=5">Add</a></td></tr></table>""")


def row(entry_id, food):
    return f'<tr><td><a data-food-entry-id="{entry_id}">{food}</a></td></tr>'


def form(entry_id, slot, quantity=1, weight="9"):
    options = "".join(
        f'<option value="{key}" {"selected" if key == slot else ""}>{name}</option>'
        for key, name in [("2", "Lunch"), ("5", "Après Ride")]
    )
    # MyFitnessPal can put today's date on a historical entry's edit form.
    return f"""<form id="edit_entry_form" action="/food/edit_entry/{entry_id}">
        <input name="authenticity_token" value="fixture">
        <input name="food_entry[id]" value="{entry_id}"><input name="food_entry[date]" value="2030-01-01">
        <input name="food_entry[quantity]" value="{quantity}">
        <select name="food_entry[meal_id]">{options}</select>
        <select name="food_entry[weight_id]"><option value="{weight}">bowl</option></select></form>"""


@pytest.fixture
def client(monkeypatch):
    member = Client.__new__(Client)
    member._user_metadata = {"username": "member"}
    member.session = Mock()
    member._get_document_for_url = Mock()
    monkeypatch.setattr(server, "get_mfp_client", lambda: member)
    return member


def prepare_add(client, saved_weight="9"):
    picker = html.fromstring('<input name="authenticity_token" value="fixture">')
    client._get_document_for_url.side_effect = [
        diary(),
        picker,
        diary(ride=row("101", "Soup, 1 bowl")),
    ]
    client.get_food_item_details = Mock(return_value=Mock(brand="", name="Soup"))
    client.session.post.side_effect = [
        Mock(
            text='<a class="search" data-external-id="41" data-original-id="72" data-weight-ids="9">Soup</a>'
        ),
        Mock(status_code=302),
    ]
    client.session.get.return_value.text = form("101", "5", weight=saved_weight)


def test_add_uses_the_configured_meal_id_on_the_requested_date(client):
    prepare_add(client)
    assert server.add_food_to_diary(client, "41", "après ride", DAY) == "Après Ride"
    data = client.session.post.call_args.kwargs["data"]
    assert (data["food_entry[meal_id]"], data["food_entry[date]"]) == ("5", DAY.isoformat())


def test_add_does_not_confirm_a_different_saved_serving(client):
    prepare_add(client, saved_weight="11")
    with pytest.raises(RuntimeError, match="Check your diary before retrying"):
        server.add_food_to_diary(client, "41", "Après Ride", DAY)
    assert client.session.post.call_count == 2  # One search and one add.


@pytest.mark.parametrize("requested, second_label", [("Missing", "Après Ride"), ("Lunch", "LUNCH")])
async def test_unknown_or_ambiguous_meal_cannot_write(client, requested, second_label):
    client._get_document_for_url.return_value = diary(ride_name=second_label)
    with pytest.raises(RuntimeError, match="Account meals"):
        await server.mfp_add_food_to_diary(
            server.AddFoodToDiaryInput(mfp_id="41", meal=requested, date=str(DAY))
        )
    client.session.post.assert_not_called()


def prepare_edit(client, saved_slot, saved_food):
    saved_row = row("101", saved_food)
    after = diary(lunch=saved_row) if saved_slot == "2" else diary(ride=saved_row)
    client._get_document_for_url.side_effect = [diary(lunch=row("100", "Soup, 1 bowl")), after]
    client.session.get.side_effect = [
        Mock(text=form("100", "2")),
        Mock(text=form("101", saved_slot, 2)),
    ]
    client.session.post.return_value.status_code = 302


@pytest.mark.parametrize("requested, slot", [("après ride", "5"), (None, "2")])
async def test_edit_confirms_the_replacement_in_the_selected_meal(client, requested, slot):
    prepare_edit(client, slot, "Soup, 2 bowls")
    params = server.UpdateFoodEntryInput(entry_id="100", date=str(DAY), meal=requested, quantity=2)
    result = json.loads(await server.mfp_update_food_entry(params))
    assert result["entry_id_changed"] and result["current_entry_id"] == "101"
    data = client.session.post.call_args.kwargs["data"]
    assert (data["food_entry[meal_id]"], data["food_entry[date]"]) == (slot, DAY.isoformat())


def test_an_unrelated_food_cannot_confirm_a_move(client):
    prepare_edit(client, "5", "Tea, 2 cups")
    with pytest.raises(RuntimeError, match="Check your diary before retrying"):
        server.update_food_entry(client, "100", DAY, meal="Après Ride", quantity=2)
    client.session.post.assert_called_once()
