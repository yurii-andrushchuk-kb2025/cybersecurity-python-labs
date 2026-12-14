"""Головний модуль FastAPI-застосунку для лабораторної роботи №3."""

from collections.abc import AsyncIterator
from contextlib import asynccontextmanager

from fastapi import FastAPI

from labs.lab03.config import DOMAIN_DESCRIPTION, DOMAIN_TITLE
from labs.lab03.database import initialize_database
from labs.lab03.routers import categories, records
from labs.lab03.schemas import PingResponse, StudentResponse
from shared import student


@asynccontextmanager
async def lifespan(_app: FastAPI) -> AsyncIterator[None]:
    """Ініціалізувати таблиці SQLite під час запуску застосунку."""
    initialize_database()
    yield


app = FastAPI(
    title=DOMAIN_TITLE,
    description=DOMAIN_DESCRIPTION,
    version="1.0.0",
    lifespan=lifespan,
)

app.include_router(categories.router)
app.include_router(records.router)


@app.get(
    "/ping",
    response_model=PingResponse,
    tags=["Службові"],
    summary="Перевірка доступності API",
)
def ping() -> PingResponse:
    """Повернути статус доступності сервісу."""
    return PingResponse(status="ok")


@app.get(
    "/student",
    response_model=StudentResponse,
    tags=["Службові"],
    summary="Дані студента",
)
def get_student() -> StudentResponse:
    """Повернути ПІБ, групу та номер варіанта з модуля shared.student."""
    return StudentResponse(
        student_name=student.STUDENT_NAME,
        group_name=student.GROUP_NAME,
        variant_number=student.VARIANT_NUMBER,
    )
