# Лабораторна робота №3 — Реєстр вразливостей вебзастосунку (Варіант 1)

Web API на **FastAPI** та **SQLite** (без ORM, безпосередньо через `sqlite3`) для обліку знахідок перевірки вебзастосунку.

## Предметна область та обмеження варіанта 1

- **Предметна область:** Реєстр вразливостей вебзастосунку.
- **Категорії:** `web`, `api`, `database` (компоненти вебзастосунку).
- **Поле `value`:** навчальна оцінка небезпеки (`float`, діапазон `0–10` включно, одиниця вимірювання `score`).
- **Поріг високої небезпеки:** `7.0`.
- **Поле `status`:** стан опрацювання (`new`, `in_progress`, `done`).

## Встановлення залежностей

Виконуйте команди з кореня репозиторію `cybersecurity-python-labs` (Python 3.10+):

```bash
pip install -r requirements.txt
```

## Ініціалізація бази та початкове заповнення

```bash
python -m labs.lab03.database
python -m labs.lab03.seed
```

Повторний запуск `python -m labs.lab03.seed` на непорожній базі не змінює дані та не додає дублікатів.

## Запуск API

```bash
uvicorn labs.lab03.main:app --reload --host 127.0.0.1 --port 8000
```

- Інтерактивна документація Swagger UI: `http://127.0.0.1:8000/docs`
- OpenAPI-схема: `http://127.0.0.1:8000/openapi.json`

## Приклади запитів

```bash
# Перевірка доступності та дані студента
curl -i "http://127.0.0.1:8000/ping"
curl -i "http://127.0.0.1:8000/student"
curl -i "http://127.0.0.1:8000/categories"

# Список записів із фільтрами та пагінацією
curl -i "http://127.0.0.1:8000/records?category_id=1&status=new&limit=5&offset=0"

# Створення запису
curl -i -X POST "http://127.0.0.1:8000/records" \
  -H "Content-Type: application/json" \
  -d '{"code":"V01-TEST","title":"Навчальна знахідка","category_id":1,"value":7.5,"status":"new"}'

# Пакетне створення (атомарна транзакція)
curl -i -X POST "http://127.0.0.1:8000/records/bulk" \
  -H "Content-Type: application/json" \
  -d '[{"code":"V01-ROLLBACK","title":"Перший елемент","category_id":1,"value":4.0,"status":"new"},{"code":"V01-01","title":"Дублікат коду","category_id":2,"value":5.0,"status":"new"}]'
```

## Перевірка стилю коду

```bash
ruff check labs/lab03
ruff format --check labs/lab03
ruff check .
ruff format --check .
```
