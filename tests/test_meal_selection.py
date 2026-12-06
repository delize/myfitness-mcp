import asyncio
import json
from datetime import date
from unittest.mock import Mock

from lxml import html
import pytest

from myfitnesspal_mcp import server


DAY = date(2026, 3, 9)


def diary(rows, day=DAY):
    body = "".join(
        f'<tr class="meal_header"><td><span>{label}</span></td></tr>'
        f'<tr><td><a href="{url}">Add</a></td></tr>'
        for label, url in rows
    )
    return html.fromstring(f'<main><input id="date_selector" value="{day}"><table>{body}</table></main>')


def test_add_posts_and_reports_the_configured_meal(monkeypatch):
    client = Mock(BASE_URL_SECURE="https://example.test/", effective_username="tester")
    page = diary([("Breakfast", "/food/add_to_diary?meal=2"),
                  ("Après&nbsp;Ride", f"/user/tester/diary/add?date={DAY}&amp;meal=5")])
    picker = html.fromstring('<form><input name="authenticity_token" value="fixture"></form>')
    client._get_document_for_url.side_effect = [page, picker]
    client.get_food_item_details.return_value = Mock(brand="", name="Soup")
    client.session.post.side_effect = [
        Mock(text='<a class="search" data-external-id="41" data-original-id="72" data-weight-ids="9">'),
        Mock(status_code=302, headers={"Location": "/food/diary/tester"}),
    ]
    monkeypatch.setattr(server, "get_mfp_client", lambda: client)
    monkeypatch.setattr(server, "get_food_v2", lambda *args: {"description": "Soup"})
    result = json.loads(asyncio.run(server.mfp_add_food_to_diary(server.AddFoodToDiaryInput(
        mfp_id="41", meal="APRÈS  ride", date=DAY.isoformat()))))
    assert result["meal"] == "Après Ride"
    assert client._get_document_for_url.call_args_list[0].args[0].endswith(f"diary/tester?date={DAY}")
    search, add = client.session.post.call_args_list
    assert search.kwargs["data"]["meal_name"] == "Après Ride"
    assert add.kwargs["data"]["food_entry[meal_id]"] == "5"
    assert add.kwargs["data"]["food_entry[date]"] == DAY.isoformat()


@pytest.mark.parametrize("page, meal", [
    (diary([("Lunch", "/food/add_to_diary?meal=0")]), "Breakfast"),
    (diary([("Lunch", "/food/add_to_diary?meal=0")]), ""),
    (diary([("Lunch", "/food/add_to_diary?meal=0"), ("LUNCH", "/food/add_to_diary?meal=1")]), "Lunch"),
    (diary([("Lunch", "/food/add_to_diary?meal=0"), ("Snack", "/food/add_to_diary?meal=0")]), "Lunch"),
    (diary([("Lunch", "/food/add_to_diary?date=2001-01-01&amp;meal=0")]), "Lunch"),
    (diary([("Lunch", "/food/add_to_diary?meal=0")], day=date(2001, 1, 1)), "Lunch"),
    (diary([("Lunch", "/food/search?meal=3")]), "Lunch"),
    (html.fromstring("<form>Login</form>"), "Lunch"),
])
def test_unconfirmed_meal_refuses_to_write(page, meal):
    client = Mock(BASE_URL_SECURE="https://example.test/", effective_username="tester")
    client._get_document_for_url.return_value = page
    with pytest.raises(RuntimeError):
        server.add_food_to_diary(client, "41", meal, DAY)
    client.session.post.assert_not_called()


def test_snack_alias_prefers_exact_account_name():
    assert server._resolve_meal("snack", [("Snacks", "7")]) == ("Snacks", "7")
    assert server._resolve_meal("snacK", [("Snack", "4"), ("Snacks", "7")]) == ("Snack", "4")


@pytest.mark.parametrize("requested, expected", [("pré-workout", "4"), (None, "8"), ("unknown", None)])
def test_edit_uses_form_ids_and_retains_existing_selection(monkeypatch, requested, expected):
    form = html.fromstring("""<form action="/food/edit_entry/1">
        <select name="food_entry[meal_id]"><option value="8" selected>Lunch</option>
        <option value="4">Pré-workout</option></select>
        <select name="food_entry[weight_id]"><option value="12" selected>bowl</option></select></form>""")
    client = Mock(BASE_URL_SECURE="https://example.test/")
    client.session.post.return_value.status_code = 302
    monkeypatch.setattr(server, "get_edit_entry_form", lambda *args: ("https://example.test/edit", form))
    before = {"1": {"entry_id": "1", "meal": "Lunch"}}
    after = {"1": {"entry_id": "1", "meal": "Pré-workout" if requested else "Lunch"}}
    monkeypatch.setattr(server, "get_diary_entry_snapshots", Mock(side_effect=[before, after]))
    if expected is None:
        with pytest.raises(RuntimeError, match="Account meals"):
            server.update_food_entry(client, "1", DAY, meal=requested, quantity=2)
        client.session.post.assert_not_called()
    else:
        server.update_food_entry(client, "1", DAY, meal=requested, quantity=2)
        assert client.session.post.call_args.kwargs["data"]["food_entry[meal_id]"] == expected


def test_edit_reports_when_the_server_keeps_the_previous_meal(monkeypatch):
    form = html.fromstring("""<form action="/food/edit_entry/1">
        <select name="food_entry[meal_id]"><option value="3">During Ride</option></select>
        <select name="food_entry[weight_id]"><option value="9" selected>bowl</option></select></form>""")
    client = Mock(BASE_URL_SECURE="https://example.test/")
    client.session.post.return_value.status_code = 302
    monkeypatch.setattr(server, "get_edit_entry_form", lambda *args: ("https://example.test/edit", form))
    monkeypatch.setattr(server, "get_diary_entry_snapshots", lambda *args: {"1": {"entry_id": "1", "meal": "Lunch"}})
    with pytest.raises(RuntimeError, match="entry is in 'Lunch'"):
        server.update_food_entry(client, "1", DAY, meal="during ride")
    client.session.post.assert_called_once()
