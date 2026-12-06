"""Read, update and verify MyFitnessPal's full-replacement weekly goals endpoint."""

from copy import deepcopy
from datetime import date, datetime
from math import isfinite
from threading import Lock
from zoneinfo import ZoneInfo, ZoneInfoNotFoundError

from requests import RequestException

WEEKDAYS = ("monday", "tuesday", "wednesday", "thursday", "friday", "saturday", "sunday")
_MACROS = ("carbohydrates", "protein", "fat")
_WRITE_LOCK = Lock()


def _goal_effective_date(client) -> date:
    zone = ((client.user_metadata or {}).get("location_preferences") or {}).get("time_zone")
    if zone:
        try:
            return datetime.now(ZoneInfo(zone)).date()
        except (ZoneInfoNotFoundError, ValueError):
            pass
    # Some accounts expose a display name instead of an IANA time zone.
    # The undated member diary selects the provider's current local day.
    document = client._get_document_for_url(f"{client.BASE_URL_SECURE}food/diary")
    selected = document.xpath("//input[@id='date_selector']/@value")
    if len(selected) != 1:
        raise ValueError("Could not determine today's date for the account")
    return date.fromisoformat(selected[0])


def _read_week(client, url, headers, today):
    response = client.session.get(
        url,
        params={"date": today.isoformat()},
        headers={**headers, "Cache-Control": "no-cache"},
        allow_redirects=False,
        timeout=30,
    )
    if response.status_code != 200:
        raise RuntimeError(f"Could not fetch nutrient goals: HTTP {response.status_code}")
    items = response.json().get("items") or []
    if len(items) != 1:
        raise ValueError("Could not identify a unique nutrient goal for the requested date")
    item = items[0]
    if (item.get("valid_from") and date.fromisoformat(item["valid_from"]) > today) or (
        item.get("valid_to") and date.fromisoformat(item["valid_to"]) < today
    ):
        raise ValueError("MyFitnessPal returned goals for a different date")

    days = [row.get("day_of_week") for row in item.get("daily_goals", [])]
    if len(days) != len(WEEKDAYS) or set(days) != set(WEEKDAYS):
        raise ValueError("Could not identify all seven distinct weekday goals")
    for row in [item.get("default_goal") or {}, *item["daily_goals"]]:
        energy = row.get("energy") or {}
        amounts = [energy.get("value"), *(row.get(key) for key in _MACROS)]
        if energy.get("unit") not in ("calories", "kilojoules") or any(
            type(v) not in (int, float) or not isfinite(v) or v < 0 for v in amounts
        ):
            raise ValueError("Could not verify energy and macro targets for the complete week")
    return item


def _apply(goal, overrides):
    if "calories" in overrides:
        energy = goal["energy"]
        previous = energy["value"]
        kcal = overrides["calories"]
        energy["value"] = round(kcal * 4.184) if energy["unit"] == "kilojoules" else kcal
        if overrides.keys() == {"calories"}:
            if previous == 0:
                raise ValueError(
                    "Cannot rescale macros from a zero energy goal. Supply explicit macro targets."
                )
            ratio = energy["value"] / previous
            for key in _MACROS:
                goal[key] = round(goal[key] * ratio)
    goal.update({key: overrides[key] for key in _MACROS if key in overrides})


def _matches(key, wanted, saved):
    if key == "energy":
        if wanted["unit"] != saved["unit"]:
            return False
        wanted, saved = wanted["value"], saved["value"]
    if key in ("energy", *_MACROS):
        return abs(wanted - saved) <= 0.5
    return wanted == saved


def _first_difference(expected, saved):
    if saved.get("valid_from") != expected["valid_from"]:
        return "effective date"
    actual = {row["day_of_week"]: row for row in saved["daily_goals"]}
    actual[None] = saved["default_goal"]
    for row in [expected["default_goal"], *expected["daily_goals"]]:
        day = row.get("day_of_week")
        for key, value in row.items():
            if key not in actual[day] or not _matches(key, value, actual[day][key]):
                return f"{day or 'default'} {key}"
    return None


def update_week(client, url, headers, day, overrides):
    """Serialize full replacements within this process and confirm the saved week."""
    with _WRITE_LOCK:
        today = _goal_effective_date(client)
        current = _read_week(client, url, headers, today)
        updated = deepcopy(current)
        for row in [updated["default_goal"], *updated["daily_goals"]]:
            if day is None or row.get("day_of_week") == day:
                _apply(row, overrides)
        if updated == current:
            return

        # MFP assigns these version and group fields when it saves a new week.
        updated["valid_from"] = today.isoformat()
        for key in ("valid_to", "default_group_id", "updated_at"):
            updated.pop(key, None)
        for row in updated["daily_goals"]:
            row.pop("group_id", None)
        try:
            response = client.session.post(
                url, headers=headers, json={"item": updated}, allow_redirects=False, timeout=30
            )
        except RequestException as exc:
            raise RuntimeError(
                "The write outcome is unknown. Check your goals before retrying."
            ) from exc
        if response.status_code not in (200, 201, 204):
            raise RuntimeError(
                f"Goal update returned HTTP {response.status_code}. Check your goals before retrying."
            )
        try:
            saved = _read_week(client, url, headers, today)
            difference = _first_difference(updated, saved)
        except Exception as exc:
            raise RuntimeError(
                "MyFitnessPal accepted the update, but the saved week could not be verified. "
                "Check your goals before retrying."
            ) from exc
        if difference:
            raise RuntimeError(
                f"MyFitnessPal accepted the update but the saved {difference} differs. "
                "Check your goals before retrying."
            )
