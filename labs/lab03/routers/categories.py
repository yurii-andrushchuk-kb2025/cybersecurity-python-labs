"""Маршрути API для роботи з категоріями."""

import logging
import sqlite3

from fastapi import APIRouter, HTTPException, Path, Response, status

from labs.lab03 import repository
from labs.lab03.schemas import CategoryCreate, CategoryRead

logger = logging.getLogger(__name__)

router = APIRouter(prefix="/categories", tags=["Категорії"])


@router.get(
    "",
    response_model=list[CategoryRead],
    summary="Отримати список категорій",
    description="Повертає всі категорії, відсортовані за зростанням id.",
)
def get_categories() -> list[CategoryRead]:
    """Повернути список категорій."""
    try:
        items = repository.list_categories()
        return [CategoryRead(**item) for item in items]
    except sqlite3.Error:
        logger.exception("Помилка SQLite під час отримання категорій.")
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail="Внутрішня помилка бази даних.",
        )


@router.post(
    "",
    response_model=CategoryRead,
    status_code=status.HTTP_201_CREATED,
    summary="Створити категорію",
    description="Додає нову категорію компонента вебзастосунку.",
    responses={
        409: {"description": "Категорія з такою назвою вже існує."},
    },
)
def create_category(payload: CategoryCreate) -> CategoryRead:
    """Створити нову категорію."""
    try:
        item = repository.create_category(payload.name)
        return CategoryRead(**item)
    except repository.ConflictError as exc:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail=str(exc),
        )
    except sqlite3.Error:
        logger.exception("Помилка SQLite під час створення категорії.")
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail="Внутрішня помилка бази даних.",
        )


@router.delete(
    "/{category_id}",
    status_code=status.HTTP_204_NO_CONTENT,
    summary="Видалити порожню категорію",
    description="Видаляє категорію, якщо вона не містить пов'язаних записів.",
    responses={
        404: {"description": "Категорію не знайдено."},
        409: {
            "description": (
                "Категорія містить записи і не може бути видалена."
            )
        },
    },
)
def delete_category(
    category_id: int = Path(
        ...,
        gt=0,
        description="Додатний ідентифікатор категорії.",
    ),
) -> Response:
    """Видалити порожню категорію за ідентифікатором."""
    try:
        repository.delete_category(category_id)
        return Response(status_code=status.HTTP_204_NO_CONTENT)
    except repository.NotFoundError as exc:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=str(exc),
        )
    except repository.ConflictError as exc:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail=str(exc),
        )
    except sqlite3.Error:
        logger.exception("Помилка SQLite під час видалення категорії.")
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail="Внутрішня помилка бази даних.",
        )
