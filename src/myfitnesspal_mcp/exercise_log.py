"""Exercise energy as displayed on a dated MyFitnessPal exercise diary."""

import re
from datetime import date
from decimal import Decimal

_KJ_PER_KCAL = Decimal("4.184")
_ENERGY_UNITS = {"calories": "kcal", "kcal": "kcal", "kilojoules": "kJ", "kj": "kJ"}
_BURNED = {f"{label} burned": unit for label, unit in _ENERGY_UNITS.items()}
_SECTIONS = {"cardiovascular", "strength training"}
_NUMBER = re.compile(r"[+-]?(?:[0-9]+|[0-9]{1,3}(?:,[0-9]{3})+)(?:\.[0-9]+)?")


def _energy_number(text):
    # The library strips non-ASCII signs and converts unreadable cells to zero.
    text = text.strip().replace("−", "-")
    return Decimal(text.replace(",", "")) if _NUMBER.fullmatch(text) else None


def _entry(client, fields, cells, account_unit):
    links = cells[0].xpath(".//a[normalize-space(.)]")
    name = " ".join((links[0] if links else cells[0]).text_content().split())
    if not name:
        raise ValueError("Could not identify an exercise diary entry")
    metrics, energy = {}, {}
    for index, field in enumerate(fields[1:], 1):
        if not field:
            continue
        text = cells[index].text_content().strip() if index < len(cells) else ""
        if field in _BURNED:
            amount = _energy_number(text)
            metrics[field] = float(amount) if amount is not None else None
            if amount is not None:
                energy[_BURNED[field]] = amount
        else:
            metrics[field] = (
                client._get_numeric(text.replace("−", "-")) if re.search(r"[0-9]", text) else None
            )

    # A page with both display units describes one expenditure.
    unit = account_unit if account_unit in energy else next(iter(energy), None)
    kj = energy.get(unit)
    if unit == "kcal":
        kj *= _KJ_PER_KCAL
    # Two independently rounded whole-unit displays may differ by half a
    # kcal plus half a kJ. Beyond that neither value can verify the other.
    if (
        "kcal" in energy
        and "kJ" in energy
        and abs(energy["kcal"] * _KJ_PER_KCAL - energy["kJ"]) > (_KJ_PER_KCAL + 1) / 2
    ):
        kj = None
    return {
        "name": name,
        "nutrition_information": metrics,
        "energy_kj": float(kj) if kj is not None else None,
        "energy_kcal": round(float(kj / _KJ_PER_KCAL), 3) if kj is not None else None,
    }, kj


def read_exercise_log(client, target_date: date) -> dict:
    url = client._get_url_for_exercise(target_date, client.effective_username)
    document = client._get_document_for_url(url)
    if document.xpath("//input[@id='date_selector']/@value") != [target_date.isoformat()]:
        raise ValueError("Could not verify the date of the exercise diary")

    prefs = (client.user_metadata or {}).get("unit_preferences") or {}
    account_unit = _ENERGY_UNITS.get(str(prefs.get("energy", "")).casefold())
    sections, observed_units, seen = [], set(), set()
    total, complete = Decimal(0), True
    for table in document.xpath("//table[thead/tr and tbody]"):
        fields = [
            " ".join(cell.text_content().lower().split())
            for cell in table.xpath("./thead/tr[1]/td | ./thead/tr[1]/th")
        ]
        if not fields or (
            "table0" not in table.classes
            and fields[0] not in _SECTIONS
            and not any(f in _BURNED for f in fields)
        ):
            continue
        group = fields[0]
        if group in seen:
            raise ValueError("Ambiguous exercise diary tables")
        seen.add(group)
        observed_units.update(_BURNED[f] for f in fields if f in _BURNED)
        entries = []
        for row in table.xpath("./tbody/tr"):
            if not {"bottom", "spacer", "total"}.isdisjoint(row.classes):
                break
            cells = row.findall("td")
            if not cells:
                raise ValueError("Could not read an exercise diary row")
            entry, kj = _entry(client, fields, cells, account_unit)
            entries.append(entry)
            if kj is None:
                complete = False
            else:
                total += kj
        sections.append({"name": group, "entries": entries})

    complete = complete and _SECTIONS.issubset(seen)
    if not account_unit and len(observed_units) == 1:
        account_unit = observed_units.pop()
    return {
        "date": target_date.isoformat(),
        "exercises": sections,
        "account_energy_unit": account_unit,
        "total_kilojoules_burned": round(float(total), 3) if complete else None,
        "total_calories_burned": round(float(total / _KJ_PER_KCAL), 3) if complete else None,
    }
