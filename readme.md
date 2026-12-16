# 🔐 Система аутентификации

Веб-приложение с регистрацией и входом, хешированием пароля на клиенте, серверными сессиями в HttpOnly-куках и контейнеризацией (Flask + Nginx).

---

## 🛠️ Технологии

- **Frontend:** HTML, CSS, JavaScript (отдаётся Nginx)
- **Backend:** Python, Flask
- **БД:** SQLite
- **Хеширование:** PBKDF2 (Web Crypto API)
- **Проверка пароля:** zxcvbn (JS)
- **Контейнеризация:** Docker, Docker Compose, Nginx (reverse proxy)

---

## 📁 Структура


```
case1/
├── backend/
│   ├── app.py
│   ├── requirements.txt
│   ├── Dockerfile
│   └── users.db
├── frontend/
│   ├── index.html
│   ├── nginx.conf
│   └── Dockerfile
├── tests/
│   ├── __init__.py
│   ├── conftest.py
│   └── test_auth.py
├── docker-compose.yml
├── .dockerignore
├── .gitignore
├── pytest.ini
└── readme.md
```

---

## 🚀 Запуск

### Через Docker (рекомендуется)

```bash
docker compose up --build
```

```bash
.\venv\Scripts\activate
pip install -r backend/requirements.txt
python backend/app.py
```

Открыть: http://localhost:8080

---

## 🔄 Как работает

### Регистрация

**Клиент:**
1. Ввод логина и двух паролей
2. zxcvbn проверяет силу (оценка ≥ 3)
3. Генерация соли (16 байт)
4. PBKDF2(password + salt) — 100 000 итераций
5. Отправка `{username, passwordHash, salt}`

**Сервер:**
1. Проверка уникальности логина
2. Сохранение в таблицу `users`

### Вход

**Клиент:**
1. Запрос `challenge + salt + timestamp`
2. PBKDF2(password + salt)
3. Отправка `{username, passwordHash, challenge, timestamp}`

**Сервер:** 
1. Проверка блокировки (Brute-force protection)
2. Проверка timestamp (< 2 минут)
3. Проверка challenge (существует, не использован)
4. Пометка challenge использованным
5. Сравнение хешей через `secrets.compare_digest`
6. При успехе — создание сессии (sessions) и установка HttpOnly-куки `session_id`

### Сессии
* После успешного входа сервер генерирует непрозрачный токен (64 hex-символа) и сохраняет его в таблице sessions.
* Клиенту устанавливается кука session_id с флагами HttpOnly (защита от XSS) и SameSite=Lax (защита от CSRF).
* Время жизни сессии — 1 час.
* Маршруты `/api/profile` и `/api/logout` защищены декоратором `@login_required`.

### SHA256:
    Входные данные 
    --> Добавление паддинга 
    --> Разбивка на блоки по 512 бит 
    --> Инициализация 8 констант 
    --> Для каждого блока 
    --> 64 раунда преобразований 
    --> Сложение с предыдущим хешем 
    --> Финальный хеш 256 бит
    
## 🗄️ База данных

### `users` 
- `id` — первичный ключ
- `username` — логин (уникальный)
- `password_hash` — PBKDF2-хеш (64 hex)
- `salt` — соль (32 hex)
- `created_at` — дата регистрации
- `failed_attempts` — счётчик неудачных попыток входа
- `lockout_until` — время блокировки после 5 неудач

### `challenges`
- `id` — первичный ключ
- `username` — кому выдан
- `challenge` — случайная строка (64 hex)
- `created_at` — когда создан
- `used` — 0/1

### `sessions`
- `id` — токен сессии (64 hex, первичный ключ)
- `user_id` — ссылка на users.id
- `created_at` — дата создания
- `expires_at` — время истечения (UTC)
- `ip_address` — IP клиента

### `sqlite_sequence`
- Служебная таблица SQLite (создаётся автоматически).
- Хранит последний использованный номер `AUTOINCREMENT` для таблиц `users` и `challenges`.
- Используется СУБД для генерации следующих `id`.

---

### 🔒 Защита

| Механизм | От чего |
|----------|---------|
| PBKDF2 + соль | Взлом при утечке БД |
| Хеш на клиенте | Перехват пароля |
| Challenge | Replay Attack |
| Timestamp 2 мин | Старые запросы |
| zxcvbn | Слабые пароли |
| HttpOnly-кука | Кража токена через XSS |
| SameSite=Lax | CSRF-атаки |
| Блокировка после 5 попыток | Brute-force |
| Параметризованные SQL-запросы | SQL-инъекции |
| Volume для `users.db` | Потеря данных при перезапуске контейнера |

### 🐳 Docker

Проект разделён на два контейнера:
- **frontend** — Nginx, раздаёт `index.html` и проксирует `/api/*` в backend
- **backend** — Flask + SQLite, слушает порт 5000 внутри сети Docker

Nginx настроен через `frontend/nginx.conf` как reverse proxy, поэтому браузер работает с единым origin `http://localhost:8080` — куки сессии работают корректно без CORS-костылей.

Для сохранения базы данных используется volume `./backend:/app`, поэтому `users.db` не теряется при перезапуске контейнеров.