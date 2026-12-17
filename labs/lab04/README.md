# Лабораторна робота №4 — Інтеграція із зовнішніми Web API та автоматизоване тестування Python-коду

- **Студент:** Андрущук Юрій Андрійович (`КБ-206`)
- **Варіант:** `1` (імпортується з `shared/student.py`)
- **Правило відбору варіанта 1:** `score >= 7.0` і `cvssData["attackVector"] == "NETWORK"` (мережевий вектор атаки).

## Встановлення залежностей

Виконуйте команди з кореня репозиторію `cybersecurity-python-labs` у віртуальному середовищі Python 3.12+:

```bash
pip install -r requirements.txt
```

## Запуск утиліти

### Локальний режим (без звернень до мережі)

```bash
python -m labs.lab04.main --cve CVE-2099-10001 --input labs/lab04/data/nvd_sample.json
```

### Режим запиту до NVD CVE API 2.0

```bash
python -m labs.lab04.main --cve CVE-2021-44228
```

За потреби ключ API можна передати через змінну середовища `NVD_API_KEY` (передається у заголовку `apiKey`, не в URL і не зберігається у файлах репозиторію):

```bash
NVD_API_KEY="your-key" python -m labs.lab04.main --cve CVE-2021-44228
```

## Формат JSON-звіту

Успішний запуск виводить у `stdout` один JSON-об'єкт (код завершення `0`) із полями:
`cve_id`, `variant`, `description`, `vuln_status`, `cvss_version`, `score`, `score_source`, `vector`, `rule` (`threshold`, `field`, `expected`), `observed`, `decision` (`not_found`, `rejected`, `insufficient_data`, `review`, `other`).

Помилки мережі, HTTP, читання файла або структури даних виводяться у `stderr` з кодом завершення `1`; помилки аргументів CLI або номера варіанта — з кодом `2`.

## Перевірка тестами та стилем коду

```bash
python -m pytest labs/lab04/tests -q
ruff check labs/lab04
ruff format --check labs/lab04
```
