"""Маршрути API для роботи із записами реєстру вразливостей."""

import logging
import sqlite3
from typing import Optional

from fastapi import APIRouter, Body, HTTPException, Path, Query, Response
from fastapi import status as http_status

from labs.lab03 import repository
from labs.lab03.config import (
    BULK_MAX_ITEMS,
    BULK_MIN_ITEMS,
    VALUE_MAX,
    VALUE_MIN,
)
from labs.lab03.schemas import (
    RecordCreate,
    RecordRead,
    RecordReplace,
    StatusType,
)

logger = logging.getLogger(__name__)

router = APIRouter(prefix="/records", tags=["Записи"])


@router.get(
    "",
    response_model=list[RecordRead],
    summary="Отримати список записів із фільтрами",
    description=(
        "Повертає записи, відсортовані за зростанням id, "
        "з підтримкою фільтрації та пагінації."
    ),
)
def get_records(
    category_id: Optional[int] = Query(
        default=None,
        gt=0,
        description="Фільтр за ідентифікатором категорії.",
    ),
    status: Optional[StatusType] = Query(
        default=None,
        description="Фільтр за станом опрацювання.",
    ),
    min_value: Optional[float] = Query(
        default=None,
        ge=VALUE_MIN,
        le=VALUE_MAX,
        allow_inf_nan=False,
        description="Мінімальна оцінка небезпеки (value >= min_value).",
    ),
    q: Optional[str] = Query(
        default=None,
        min_length=1,
        max_length=120,
        description="Буквальний підрядок у назві (з урахуванням регістру).",
    ),
    limit: int = Query(
        default=20,
        ge=1,
        le=100,
        description="Максимальна кількість записів (1–100).",
    ),
    offset: int = Query(
        default=0,
        ge=0,
        description="Кількість пропущених записів.",
    ),
) -> list[RecordRead]:
    """Повернути відфільтрований список записів."""
    try:
        items = repository.list_records(
            category_id=category_id,
            status=status,
            min_value=min_value,
            q=q,
            limit=limit,
            offset=offset,
        )
        return [RecordRead(**item) for item in items]
    except sqlite3.Error:
        logger.exception("Помилка SQLite під час отримання списку записів.")
        raise HTTPException(
            status_code=http_status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail="Внутрішня помилка бази даних.",
        )


@router.get(
    "/{record_id}",
    response_model=RecordRead,
    summary="Отримати один запис",
    description="Повертає запис за його ідентифікатором разом із категорією.",
    responses={404: {"description": "Запис не знайдено."}},
)
def get_record(
    record_id: int = Path(
        ...,
        gt=0,
        description="Додатний ідентифікатор запису.",
    ),
) -> RecordRead:
    """Повернути один запис за ідентифікатором."""
    try:
        item = repository.get_record(record_id)
        return RecordRead(**item)
    except repository.NotFoundError as exc:
        raise HTTPException(
            status_code=http_status.HTTP_404_NOT_FOUND,
            detail=str(exc),
        )
    except sqlite3.Error:
        logger.exception("Помилка SQLite під час читання запису.")
        raise HTTPException(
            status_code=http_status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail="Внутрішня помилка бази даних.",
        )


@router.post(
    "",
    response_model=RecordRead,
    status_code=http_status.HTTP_201_CREATED,
    summary="Створити запис",
    description="Додає новий запис про знахідку вебаудиту.",
    responses={
        404: {"description": "Вказану категорію не знайдено."},
        409: {"description": "Запис із таким кодом уже існує."},
    },
)
def create_record(payload: RecordCreate) -> RecordRead:
    """Створити новий запис."""
    try:
        item = repository.create_record(payload.model_dump())
        return RecordRead(**item)
    except repository.NotFoundError as exc:
        raise HTTPException(
            status_code=http_status.HTTP_404_NOT_FOUND,
            detail=str(exc),
        )
    except repository.ConflictError as exc:
        raise HTTPException(
            status_code=http_status.HTTP_409_CONFLICT,
            detail=str(exc),
        )
    except sqlite3.Error:
        logger.exception("Помилка SQLite під час створення запису.")
        raise HTTPException(
            status_code=http_status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail="Внутрішня помилка бази даних.",
        )


@router.post(
    "/bulk",
    response_model=list[RecordRead],
    status_code=http_status.HTTP_201_CREATED,
    summary="Пакетне створення записів",
    description=(
        "Атомарно додає від 1 до 100 записів у межах однієї транзакції. "
        "У разі помилки жоден елемент не зберігається."
    ),
    responses={
        404: {
            "description": (
                "Один із записів посилається на неіснуючу категорію."
            )
        },
        409: {
            "description": (
                "Виявлено дублікат коду в базі або всередині пакета."
            )
        },
    },
)
def bulk_create_records(
    payload: list[RecordCreate] = Body(
        ...,
        min_length=BULK_MIN_ITEMS,
        max_length=BULK_MAX_ITEMS,
        description="JSON-масив записів (від 1 до 100 елементів).",
    ),
) -> list[RecordRead]:
    """Створити пакет записів в одній транзакції."""
    try:
        items = repository.bulk_create_records(
            [record.model_dump() for record in payload]
        )
        return [RecordRead(**item) for item in items]
    except repository.NotFoundError as exc:
        raise HTTPException(
            status_code=http_status.HTTP_404_NOT_FOUND,
            detail=str(exc),
        )
    except repository.ConflictError as exc:
        raise HTTPException(
            status_code=http_status.HTTP_409_CONFLICT,
            detail=str(exc),
        )
    except sqlite3.Error:
        logger.exception("Помилка SQLite під час пакетного додавання.")
        raise HTTPException(
            status_code=http_status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail="Внутрішня помилка бази даних.",
        )


@router.put(
    "/{record_id}",
    response_model=RecordRead,
    summary="Повністю замінити запис",
    description=(
        "Оновлює всі змінювані поля наявного запису зі збереженням id."
    ),
    responses={
        404: {"description": "Запис або вказану категорію не знайдено."},
        409: {"description": "Запис із таким кодом уже існує."},
    },
)
def replace_record(
    payload: RecordReplace,
    record_id: int = Path(
        ...,
        gt=0,
        description="Додатний ідентифікатор запису.",
    ),
) -> RecordRead:
    """Повністю оновити змінювані поля запису."""
    try:
        item = repository.replace_record(record_id, payload.model_dump())
        return RecordRead(**item)
    except repository.NotFoundError as exc:
        raise HTTPException(
            status_code=http_status.HTTP_404_NOT_FOUND,
            detail=str(exc),
        )
    except repository.ConflictError as exc:
        raise HTTPException(
            status_code=http_status.HTTP_409_CONFLICT,
            detail=str(exc),
        )
    except sqlite3.Error:
        logger.exception("Помилка SQLite під час оновлення запису.")
        raise HTTPException(
            status_code=http_status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail="Внутрішня помилка бази даних.",
        )


@router.delete(
    "/{record_id}",
    status_code=http_status.HTTP_204_NO_CONTENT,
    summary="Видалити запис",
    description="Видаляє запис за його ідентифікатором.",
    responses={404: {"description": "Запис не знайдено."}},
)
def delete_record(
    record_id: int = Path(
        ...,
        gt=0,
        description="Додатний ідентифікатор запису.",
    ),
) -> Response:
    """Видалити запис за ідентифікатором."""
    try:
        repository.delete_record(record_id)
        return Response(status_code=http_status.HTTP_204_NO_CONTENT)
    except repository.NotFoundError as exc:
        raise HTTPException(
            status_code=http_status.HTTP_404_NOT_FOUND,
            detail=str(exc),
        )
    except sqlite3.Error:
        logger.exception("Помилка SQLite під час видалення запису.")
        raise HTTPException(
            status_code=http_status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail="Внутрішня помилка бази даних.",
        )
