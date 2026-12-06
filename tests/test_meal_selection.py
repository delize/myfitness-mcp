import asyncio
import json
from copy import deepcopy
from datetime import date
from unittest.mock import Mock

import pytest
from lxml import html

from myfitnesspal_mcp import server

DAY = date(2026, 3, 9)


def diary(rows, day=DAY):
    body = "".join(
        f'<tr class="meal_header"><td><span>{label}</span></td></tr>'
        f'<tr class="bottom"><td><a href="{url}">Add</a></td></tr>'
        for label, url in rows
    )
    return html.fromstring(
        f'<main><input id="date_selector" value="{day}"><table>{body}</table></main>'
    )


def edit_form(entry_id, meal, weight, quantity=1, day=DAY, choices=None):
    choices = choices or [(meal, "Meal")]
    options = "".join(
        f'<option value="{key}" {"selected" if key == meal else ""}>{name}</option>'
        for key, name in choices
    )
    return html.fromstring(f"""<form id="edit_entry_form" action="/food/edit_entry/{entry_id}">
        <input name="authenticity_token" value="fixture">
        <input name="food_entry[id]" value="{entry_id}"><input name="food_entry[date]" value="{day}">
        <input name="food_entry[quantity]" value="{quantity}">
        <select name="food_entry[meal_id]">{options}</select>
        <select name="food_entry[weight_id]"><option value="{weight}" selected>bowl</option></select></form>""")


@pytest.mark.parametrize("outcome", ["saved", "other meal", "wrong serving"])
def test_add_posts_and_confirms_the_configured_meal(monkeypatch, outcome):
    client = Mock(BASE_URL_SECURE="https://example.test/", effective_username="tester")
    page = diary(
        [
            ("Breakfast", "/food/add_to_diary?meal=2"),
            ("Après&nbsp;Ride", f"/user/tester/diary/add?date={DAY}&amp;meal=5"),
        ]
    )
    picker = html.fromstring('<form><input name="authenticity_token" value="fixture"></form>')
    after = deepcopy(page)
    header = after.xpath('//tr[@class="meal_header"]')[0 if outcome == "other meal" else 1]
    header.addnext(
        html.fromstring('<tr><td><a data-food-entry-id="100">Soup, 1 bowl</a></td></tr>')
    )
    client._get_document_for_url.side_effect = [page, picker, after]
    saved_form = edit_form(
        "100", "5", "10" if outcome == "wrong serving" else "9", day=date(2030, 1, 1)
    )
    monkeypatch.setattr(
        server, "get_edit_entry_form", lambda *args: ("https://example.test/edit", saved_form)
    )
    client.get_food_item_details.return_value = Mock(brand="", name="Soup")
    client.session.post.side_effect = [
        Mock(
            text='<a data-weight-ids="9,12" class="other search" data-original-id="72" data-external-id="41">Soup</a>'
        ),
        Mock(status_code=302, headers={"Location": "/food/diary/tester"}),
    ]
    monkeypatch.setattr(server, "get_mfp_client", lambda: client)
    monkeypatch.setattr(server, "get_food_v2", lambda *args: {"description": "Soup"})
    params = server.AddFoodToDiaryInput(mfp_id="41", meal="APRÈS  ride", date=DAY.isoformat())
    if outcome == "saved":
        assert json.loads(asyncio.run(server.mfp_add_food_to_diary(params)))["meal"] == "Après Ride"
    else:
        with pytest.raises(RuntimeError, match="Check your diary before retrying"):
            asyncio.run(server.mfp_add_food_to_diary(params))
    assert (
        client._get_document_for_url.call_args_list[0].args[0].endswith(f"diary/tester?date={DAY}")
    )
    search, add = client.session.post.call_args_list
    assert search.kwargs["data"]["meal_name"] == "Après Ride"
    assert add.kwargs["data"]["food_entry[meal_id]"] == "5"
    assert add.kwargs["data"]["food_entry[date]"] == DAY.isoformat()


@pytest.mark.parametrize(
    "page, meal",
    [
        (
            diary([("Lunch", "/food/add_to_diary?meal=0"), ("LUNCH", "/food/add_to_diary?meal=1")]),
            "Lunch",
        ),
        (
            diary([("Lunch", "/food/add_to_diary?meal=0"), ("Snack", "/food/add_to_diary?meal=0")]),
            "Lunch",
        ),
        (diary([("Lunch", "/food/add_to_diary?date=2001-01-01&amp;meal=0")]), "Lunch"),
        (diary([("Lunch", "/food/add_to_diary?meal=0")], day=date(2001, 1, 1)), "Lunch"),
        (diary([("Lunch", "/food/search?meal=3")]), "Lunch"),
    ],
)
def test_unconfirmed_meal_refuses_to_write(page, meal):
    client = Mock(BASE_URL_SECURE="https://example.test/", effective_username="tester")
    client._get_document_for_url.return_value = page
    with pytest.raises(RuntimeError):
        server.add_food_to_diary(client, "41", meal, DAY)
    client.session.post.assert_not_called()


def test_snack_alias_prefers_exact_account_name():
    assert server._resolve_meal("snack", [("Snacks", "7")]) == ("Snacks", "7")
    assert server._resolve_meal("snacK", [("Snack", "4"), ("Snacks", "7")]) == ("Snack", "4")


@pytest.mark.parametrize(
    "requested, expected", [("pré-workout", "4"), (None, "8"), ("unknown", None)]
)
def test_edit_uses_form_ids_and_retains_existing_selection(monkeypatch, requested, expected):
    choices = [("8", "Lunch"), ("4", "Pré-workout")]
    form = edit_form("1", "8", "12", choices=choices, day=date(2030, 1, 1))
    saved_form = edit_form(
        "1", expected or "8", "12", quantity=2, choices=choices, day=date(2030, 1, 1)
    )
    client = Mock(BASE_URL_SECURE="https://example.test/")
    client.session.post.return_value.status_code = 302
    monkeypatch.setattr(
        server,
        "get_edit_entry_form",
        Mock(side_effect=[("https://example.test/edit", f) for f in (form, saved_form)]),
    )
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
        assert client.session.post.call_args.kwargs["data"]["food_entry[date]"] == DAY.isoformat()


def test_edit_reports_when_the_server_keeps_the_previous_meal(monkeypatch):
    form = edit_form("1", "8", "9", choices=[("3", "During Ride"), ("8", "Lunch")])
    client = Mock(BASE_URL_SECURE="https://example.test/")
    client.session.post.return_value.status_code = 302
    monkeypatch.setattr(
        server, "get_edit_entry_form", lambda *args: ("https://example.test/edit", form)
    )
    monkeypatch.setattr(
        server, "get_diary_entry_snapshots", lambda *args: {"1": {"entry_id": "1", "meal": "Lunch"}}
    )
    with pytest.raises(RuntimeError, match="Check your diary before retrying"):
        server.update_food_entry(client, "1", DAY, meal="during ride")
    client.session.post.assert_called_once()


@pytest.mark.parametrize(
    "new, meal",
    [
        (
            {"2": {"entry_id": "2", "name": "Tea, 1 cup", "short_name": "Tea", "meal": "Dinner"}},
            "Dinner",
        ),
        (
            {"2": {"entry_id": "2", "name": "Soup, 1 bowl", "short_name": "Soup", "meal": "Snack"}},
            "Snacks",
        ),
    ],
)
def test_rewritten_id_needs_the_same_food_and_exact_destination(new, meal):
    original = {"entry_id": "1", "name": "Soup, 1 bowl", "short_name": "Soup", "meal": "Lunch"}
    assert server.find_replacement_entry({"1": original}, new, original, meal) is None


def test_only_one_new_matching_food_can_be_a_replacement():
    original = {"entry_id": "1", "name": "Soup, 1 bowl", "short_name": "Soup", "meal": "Lunch"}
    replacement = dict(original, entry_id="2", meal="Dinner", name="Soup, 2 bowls")
    unrelated = dict(replacement, entry_id="3", name="Soup mix, 1 cup", short_name="Soup mix")
    assert (
        server.find_replacement_entry(
            {"1": original}, {"2": replacement, "3": unrelated}, original, "Dinner"
        )
        == replacement
    )
    other_soup = dict(replacement, entry_id="3")
    assert (
        server.find_replacement_entry(
            {"1": original}, {"2": replacement, "3": other_soup}, original, "Dinner"
        )
        is None
    )


@pytest.mark.parametrize("change", ["wrong id", "unknown serving"])
def test_inconsistent_edit_form_cannot_post(monkeypatch, change):
    form = edit_form("3" if change == "wrong id" else "1", "4", "12")
    client = Mock(BASE_URL_SECURE="https://example.test/")
    monkeypatch.setattr(
        server, "get_edit_entry_form", lambda *args: ("https://example.test/edit", form)
    )
    monkeypatch.setattr(
        server, "get_diary_entry_snapshots", lambda *args: {"1": {"entry_id": "1", "meal": "Meal"}}
    )
    with pytest.raises(RuntimeError):
        server.update_food_entry(
            client, "1", DAY, weight_id="24" if change == "unknown serving" else None, quantity=2
        )
    client.session.post.assert_not_called()


def test_edit_reads_names_and_ids_from_one_page():
    from unittest.mock import patch

    from myfitnesspal import Client

    page = diary([("Mid&nbsp;Ride", "/food/add_to_diary?meal=3")])
    page.xpath('//tr[@class="meal_header"]')[0].addnext(
        html.fromstring('<tr><td><a data-food-entry-id="41"><b>Soup, 1 bowl</b></a></td></tr>')
    )
    client = Client.__new__(Client)
    client._get_document_for_url = Mock(return_value=page)
    with patch.object(Client, "effective_username", "fixture"):
        snapshot = server.get_diary_entry_snapshots(client, DAY)
    assert snapshot["41"]["short_name"] == "Soup"
    assert snapshot["41"]["meal"] == "mid ride"
    client._get_document_for_url.assert_called_once()


def test_mcp_reports_unconfirmed_meal_as_a_tool_error(monkeypatch):
    from mcp.shared.memory import create_connected_server_and_client_session

    client = Mock(BASE_URL_SECURE="https://example.test/", effective_username="fixture")
    client._get_document_for_url.return_value = diary([("Lunch", "/food/add_to_diary?meal=1")])
    monkeypatch.setattr(server, "get_mfp_client", lambda: client)

    async def request():
        async with create_connected_server_and_client_session(server.mcp) as session:
            return await session.call_tool(
                "mfp_add_food_to_diary",
                {"params": {"meal": "missing", "date": DAY.isoformat(), "mfp_id": "41"}},
            )

    result = asyncio.run(request())
    assert result.isError and "Account meals" in result.content[0].text
    client.session.post.assert_not_called()
