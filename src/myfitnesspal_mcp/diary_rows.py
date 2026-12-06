"""Parse meal entries and their stable IDs from the same dated food diary."""

import re

from myfitnesspal.entry import Entry

_MEAL_HEADER = "contains(concat(' ', normalize-space(@class), ' '), ' meal_header ')"
_NUMBER = re.compile(r"[+-]?(?:[0-9]+|[0-9]{1,3}(?:,[0-9]{3})+)(?:\.[0-9]+)?")


def nutrient_fields(client, header):
    fields = []
    for cell in header.xpath("./td | ./th")[1:]:
        # Classic headers append a unit in a child element to a plain text label.
        text = (cell.text or "").strip() or cell.text_content().strip()
        fields.append(client._get_full_name(text) if text else "")
    return fields


def nutrient_amounts(fields, cells):
    result = {}
    for i, field in enumerate(fields):
        if not field:
            continue
        text = ""
        if i < len(cells):
            cell = cells[i]
            macro = cell.xpath(
                ".//span[contains(concat(' ', normalize-space(@class), ' '), ' macro-value ')]"
            )
            text = (macro[0] if macro else cell).text_content().strip().replace("−", "-")
        result[field] = float(text.replace(",", "")) if _NUMBER.fullmatch(text) else None
    return result


def dated_meal_headers(document, target_date):
    if document.xpath("//input[@id='date_selector']/@value") != [target_date.isoformat()]:
        raise ValueError("Could not verify the date of the food diary")
    tables = document.xpath(f"//tr[{_MEAL_HEADER}]/ancestor::table[1]")
    if len(tables) != 1:
        raise ValueError("Could not identify the food diary table")

    rows = tables[0].xpath("./tbody/tr | ./tr | ./tfoot/tr")
    headers = [row for row in rows if "meal_header" in row.classes]
    if not headers:
        raise ValueError("Could not identify the diary meal headers")
    return tables[0], headers


def diary_row_id(row):
    ids = row.xpath(".//a[@data-food-entry-id]/@data-food-entry-id")
    for href in row.xpath(".//td[contains(@class, 'delete')]//a/@href"):
        match = re.search(r"/food/remove/([0-9]+)(?:[?#]|$)", href)
        if match:
            ids.append(match[1])
    distinct = set(ids)
    return distinct.pop() if len(distinct) == 1 else None


def _add_amounts(total, values):
    for field, value in values.items():
        previous = total.get(field, 0)
        total[field] = previous + value if previous is not None and value is not None else None


def read_meals(client, headers, format_entry):
    meals, totals = {}, {}
    # The member diary renders the nutrient headings only in its first meal.
    fields = nutrient_fields(client, headers[0])
    for header in headers:
        name = " ".join(header[0].text_content().lower().split())
        if not name or name in meals:
            raise ValueError("Could not identify a unique diary meal")
        entries, meal_totals = [], {}
        for row in header.itersiblings("tr"):
            if not {"meal_header", "bottom", "spacer", "total"}.isdisjoint(row.classes):
                break
            cells = row.findall("td")
            if not cells:
                raise ValueError("Could not read a food diary entry")
            links = cells[0].xpath(".//a[normalize-space(.)]")
            entry_name = (links[0] if links else cells[0]).text_content().strip()
            if not entry_name:
                raise ValueError("Could not identify a food diary entry")
            values = nutrient_amounts(fields, cells[1:])
            entries.append(format_entry(Entry(entry_name, values), entry_id=diary_row_id(row)))
            _add_amounts(meal_totals, values)
        meals[name] = {"entries": entries, "totals": meal_totals}
        _add_amounts(totals, meal_totals)
    return meals, totals
