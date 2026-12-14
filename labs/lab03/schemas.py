"""Pydantic-моделі запитів і відповідей для API ЛР №3."""

from typing import Literal

from pydantic import BaseModel, ConfigDict, Field

from labs.lab03.config import VALUE_MAX, VALUE_MIN

StatusType = Literal["new", "in_progress", "done"]


class PingResponse(BaseModel):
    """Модель відповіді для перевірки доступності API."""

    status: str


class StudentResponse(BaseModel):
    """Модель відповіді з даними студента."""

    student_name: str
    group_name: str
    variant_number: int


class CategoryCreate(BaseModel):
    """Модель запиту для створення категорії."""

    model_config = ConfigDict(
        str_strip_whitespace=True,
        extra="forbid",
    )

    name: str = Field(
        min_length=2,
        max_length=40,
        description="Назва компонента вебзастосунку.",
    )


class CategoryRead(BaseModel):
    """Модель відповіді для категорії."""

    id: int
    name: str


class SeedCategory(CategoryCreate):
    """Модель категорії у файлі початкових даних."""

    id: int = Field(gt=0)


class RecordCreate(BaseModel):
    """Модель запиту для створення запису про знахідку."""

    model_config = ConfigDict(
        str_strip_whitespace=True,
        extra="forbid",
    )

    code: str = Field(
        min_length=3,
        max_length=40,
        description="Унікальний код знахідки, наприклад V01-01.",
    )
    title: str = Field(
        min_length=3,
        max_length=120,
        description="Назва знахідки вебаудиту.",
    )
    category_id: int = Field(
        gt=0,
        description="Ідентифікатор категорії (компонента).",
    )
    value: float = Field(
        ge=VALUE_MIN,
        le=VALUE_MAX,
        allow_inf_nan=False,
        description="Навчальна оцінка небезпеки (0–10, score).",
    )
    status: StatusType = Field(
        description="Стан опрацювання знахідки.",
    )


class RecordReplace(RecordCreate):
    """Модель запиту для повної заміни змінюваних полів запису."""


class RecordRead(RecordCreate):
    """Модель відповіді для запису разом із назвою категорії."""

    id: int
    category_name: str


class SeedData(BaseModel):
    """Модель структури файлу початкових даних seed.json."""

    model_config = ConfigDict(extra="forbid")

    categories: list[SeedCategory]
    records: list[RecordCreate]
