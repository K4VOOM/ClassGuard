# ClassGuard

ClassGuard — початковий прототип системи для керування комп'ютерним класом. Поточна версія містить спільний модуль формування та перевірки UDP-пакетів автопошуку.

## Поточний стан

- Реалізовано модуль discovery-протоколу `common.protocol`.
- Пакет містить назву застосунку, версію протоколу, технічний `class_id`, порт і timestamp.
- `class_id` є ASCII-кодом довжиною 1–64 символи: літери, цифри, `.`, `_` або `-`.
- Реалізовані строгі перевірки типів порту й часу та обмеження розміру пакета.
- Доступні 45 pytest-тестів для правильних і некоректних пакетів.
- Налаштовані lint- і test-перевірки GitHub Actions для Ubuntu та Windows.

На цьому етапі ще не реалізовані GUI вчителя, агент Windows, WebSocket-з'єднання, скриншоти, Telegram-бот і системні команди.

## Формат discovery-пакета

```json
{
  "app": "ClassGuard",
  "proto": 1,
  "class_id": "10-A-informatics",
  "port": 45454,
  "ts": 1765100000
}
```

Пакет кодується компактним UTF-8 JSON. Максимальний розмір — 1500 байт.

## Вимоги

- Python 3.14 для поточного CI-контексту.
- Залежності розробки: pytest і Ruff.

## Локальний запуск перевірок

```bash
python -m pip install -r requirements-dev.txt
python -m ruff check .
python -m pytest
```

## Структура проєкту

```text
common/
  protocol.py
test/
  test_protocol.py
docs/
  plane.md
.github/workflows/ci.yml
pyproject.toml
requirements-dev.txt
```

Докладніший опис поточного протоколу та наступних етапів розробки: [docs/plane.md](docs/plane.md).
