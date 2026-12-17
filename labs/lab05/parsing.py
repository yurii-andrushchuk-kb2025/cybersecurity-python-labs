"""Синтаксичний розбір HTML-сторінок у первинні записи для ЛР №5."""

from __future__ import annotations

from typing import Any

from bs4 import BeautifulSoup, Tag

CONTAINER_SELECTOR = "main#measurements"
CARD_SELECTOR = "article.measurement"


class PageStructureError(ValueError):
    """Помилка структури HTML-сторінки (відсутній контейнер або картки)."""


def _attr_to_str(tag: Tag | None, attr_name: str) -> str:
    """Повернути значення HTML-атрибута як очищений рядок."""
    if tag is None:
        return ""
    value = tag.get(attr_name)
    if value is None:
        return ""
    if isinstance(value, list):
        return " ".join(str(item) for item in value).strip()
    return str(value).strip()


def _child_text(card: Tag, selector: str) -> str:
    """Повернути текст першого дочірнього елемента за CSS-селектором."""
    element = card.select_one(selector)
    if element is None:
        return ""
    return element.get_text(" ", strip=True)


def parse_page(html: str, source_file: str) -> list[dict[str, Any]]:
    """Виділити первинні записи карток з тексту HTML-сторінки.

    Шукає контейнер ``main#measurements`` та картки ``article.measurement``
    усередині нього. Не читає файли і не виконує числового аналізу.
    """
    soup = BeautifulSoup(html, "html.parser")
    container = soup.select_one(CONTAINER_SELECTOR)
    if container is None:
        raise PageStructureError(
            f"На сторінці '{source_file}' відсутній контейнер "
            f"'{CONTAINER_SELECTOR}'."
        )

    cards = container.select(CARD_SELECTOR)
    if not cards:
        raise PageStructureError(
            f"У контейнері '{CONTAINER_SELECTOR}' сторінки '{source_file}' "
            f"не знайдено жодної картки '{CARD_SELECTOR}'."
        )

    records: list[dict[str, Any]] = []
    for index, card in enumerate(cards, start=1):
        time_tag = card.select_one("time")
        records.append(
            {
                "source_file": source_file,
                "card_index": index,
                "record_id": _attr_to_str(card, "data-id"),
                "observed_at": _attr_to_str(time_tag, "datetime"),
                "group": _child_text(card, ".group"),
                "x": _child_text(card, ".x"),
                "y": _child_text(card, ".y"),
            }
        )
    return records
