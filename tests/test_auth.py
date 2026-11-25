"""
Тесты для системы аутентификации.

Покрываемые сценарии:
1. Запрос challenge без username 
2. Запрос challenge для существующего пользователя Positive
3. Challenge уникален (два запроса → разные) Positive
4. Вход без challenge
5. Вход без timestamp
6. Вход с просроченным timestamp (>5 мин)
7. Повторное использование challenge
"""

import time


# ============================================
# ТЕСТ 1: Запрос challenge без username
# ============================================

def test_get_challenge_without_username(client):
    """
    GET /api/get-challenge без параметра username.
    Ожидаем: 400, success = False, сообщение об ошибке.
    """
    response = client.get('/api/get-challenge')

    assert response.status_code == 400
    data = response.get_json()
    assert data['success'] is False
    assert 'обязательно' in data['message'].lower()


# ============================================
# ТЕСТ 2: Запрос challenge для существующего пользователя
# ============================================

def test_get_challenge_for_existing_user(client, registered_user):
    """
    GET /api/get-challenge?username=testuser.
    Ожидаем: 200, есть salt, challenge, timestamp, expiresIn.
    """
    response = client.get(f"/api/get-challenge?username={registered_user['username']}")

    assert response.status_code == 200
    data = response.get_json()

    assert data['success'] is True
    assert 'salt' in data
    assert 'challenge' in data
    assert 'timestamp' in data
    assert 'expiresIn' in data

    # Проверяем значения
    assert data['salt'] == registered_user['salt']
    assert len(data['challenge']) == 64   # 32 байта = 64 hex-символа
    assert data['expiresIn'] == 120
    assert isinstance(data['timestamp'], int)
    # Timestamp должен быть примерно "сейчас"
    assert abs(data['timestamp'] - int(time.time())) < 5


# ============================================
# ТЕСТ 3: Challenge уникален (два запроса → разные)
# ============================================

def test_challenge_is_unique(client, registered_user):
    """
    Два запроса challenge → два РАЗНЫХ challenge.
    Ожидаем: разные строки, обе сохранены в БД.
    """
    username = registered_user['username']

    # Первый запрос
    r1 = client.get(f"/api/get-challenge?username={username}")
    challenge_1 = r1.get_json()['challenge']

    # Второй запрос
    r2 = client.get(f"/api/get-challenge?username={username}")
    challenge_2 = r2.get_json()['challenge']

    # Проверки
    assert challenge_1 != challenge_2
    assert len(challenge_1) == 64
    assert len(challenge_2) == 64


# ============================================
# ТЕСТ 4: Вход без challenge
# ============================================

def test_login_without_challenge(client, registered_user):
    """
    POST /api/login без поля challenge.
    Ожидаем: 400, success = False.
    """
    response = client.post('/api/login', json={
        'username': registered_user['username'],
        'passwordHash': registered_user['passwordHash'],
        'timestamp': int(time.time())
        # challenge отсутствует
    })

    assert response.status_code == 400
    data = response.get_json()
    assert data['success'] is False
    assert 'обязательны' in data['message'].lower()


# ============================================
# ТЕСТ 5: Вход без timestamp
# ============================================

def test_login_without_timestamp(client, registered_user):
    """
    POST /api/login без поля timestamp.
    Ожидаем: 400, success = False.
    """
    response = client.post('/api/login', json={
        'username': registered_user['username'],
        'passwordHash': registered_user['passwordHash'],
        'challenge': 'x' * 64
        # timestamp отсутствует
    })

    assert response.status_code == 400
    data = response.get_json()
    assert data['success'] is False
    assert 'обязательны' in data['message'].lower()


# ============================================
# ТЕСТ 6: Вход с просроченным timestamp (>5 мин)
# ============================================

def test_login_with_expired_timestamp(client, registered_user):
    """
    POST /api/login с timestamp, которому больше 5 минут.
    Ожидаем: 401, success = False, сообщение "устарел".
    """
    # Получаем валидный challenge
    r = client.get(f"/api/get-challenge?username={registered_user['username']}")
    challenge_data = r.get_json()

    # Подделываем timestamp: 10 минут назад
    expired_timestamp = int(time.time()) - 600  # 600 сек = 10 минут

    response = client.post('/api/login', json={
        'username': registered_user['username'],
        'passwordHash': registered_user['passwordHash'],
        'challenge': challenge_data['challenge'],
        'timestamp': expired_timestamp
    })

    assert response.status_code == 401
    data = response.get_json()
    assert data['success'] is False
    assert 'устарел' in data['message'].lower()


# ============================================
# ТЕСТ 7: Повторное использование challenge
# ============================================

def test_challenge_reuse_rejected(client, registered_user):
    """
    Первый вход с challenge успешен (даже с неправильным паролем,
    так как цель — проверить, что challenge помечен использованным).
    Второй вход с ТЕМ ЖЕ challenge → отказ.

    Проверяем именно защиту от Replay Attack.
    """
    username = registered_user['username']

    # Получаем challenge
    r = client.get(f"/api/get-challenge?username={username}")
    challenge_data = r.get_json()

    challenge = challenge_data['challenge']
    timestamp = challenge_data['timestamp']

    # Первый вход (правильный хеш)
    response_1 = client.post('/api/login', json={
        'username': username,
        'passwordHash': registered_user['passwordHash'],
        'challenge': challenge,
        'timestamp': timestamp
    })

    # Первый вход должен пройти успешно
    assert response_1.status_code == 200
    assert response_1.get_json()['success'] is True

    # Второй вход с ТЕМ ЖЕ challenge (Replay Attack)
    response_2 = client.post('/api/login', json={
        'username': username,
        'passwordHash': registered_user['passwordHash'],
        'challenge': challenge,  # тот же!
        'timestamp': timestamp    # тот же!
    })

    # Должен быть отказ
    assert response_2.status_code == 401
    data_2 = response_2.get_json()
    assert data_2['success'] is False
    assert 'использован' in data_2['message'].lower()

    import time
import pytest

# ============================================
# ТЕСТ 8: Успешный логин создает куку и сессию
# ============================================
def test_login_creates_session_and_cookie(client, registered_user):
    username = registered_user['username']
    
    # 1. Получаем challenge
    r = client.get(f"/api/get-challenge?username={username}")
    challenge_data = r.get_json()
    
    # 2. Логинимся
    response = client.post('/api/login', json={
        'username': username,
        'passwordHash': registered_user['passwordHash'],
        'challenge': challenge_data['challenge'],
        'timestamp': challenge_data['timestamp']
    })
    
    assert response.status_code == 200
    data = response.get_json()
    assert data['success'] is True
    
    # 3. Проверяем, что кука установилась
    # Flask test client автоматически сохраняет куки в response.headers
    cookies = response.headers.getlist('Set-Cookie')
    assert any('session_id=' in cookie for cookie in cookies)
    # Проверяем, что кука HttpOnly (флаг HttpOnly)
    assert any('HttpOnly' in cookie for cookie in cookies)

# ============================================
# ТЕСТ 9: Доступ к /api/profile с кукой и без
# ============================================
def test_profile_access(client, registered_user):
    username = registered_user['username']
    
    # 1. Без куки — отказ
    response_no_cookie = client.get('/api/profile')
    assert response_no_cookie.status_code == 401
    
    # 2. Логинимся, чтобы получить куку
    r = client.get(f"/api/get-challenge?username={username}")
    challenge_data = r.get_json()
    client.post('/api/login', json={
        'username': username,
        'passwordHash': registered_user['passwordHash'],
        'challenge': challenge_data['challenge'],
        'timestamp': challenge_data['timestamp']
    })
    
    # 3. С кукой — успех (test_client запоминает куки между запросами)
    response_with_cookie = client.get('/api/profile')
    assert response_with_cookie.status_code == 200
    assert response_with_cookie.get_json()['user']['username'] == username

# ============================================
# ТЕСТ 10: Logout удаляет сессию
# ============================================
def test_logout(client, registered_user):
    username = registered_user['username']
    
    # Логинимся
    r = client.get(f"/api/get-challenge?username={username}")
    challenge_data = r.get_json()
    client.post('/api/login', json={
        'username': username,
        'passwordHash': registered_user['passwordHash'],
        'challenge': challenge_data['challenge'],
        'timestamp': challenge_data['timestamp']
    })
    
    # Проверяем, что профиль доступен
    assert client.get('/api/profile').status_code == 200
    
    # Выходим
    logout_response = client.post('/api/logout')
    assert logout_response.status_code == 200
    
    # Проверяем, что профиль больше недоступен (кука удалена)
    assert client.get('/api/profile').status_code == 401

# ============================================
# ТЕСТ 11: Блокировка после 5 неудачных попыток
# ============================================
def test_bruteforce_lockout(client, registered_user):
    username = registered_user['username']
    
    # Делаем 5 неудачных попыток
    for i in range(5):
        r = client.get(f"/api/get-challenge?username={username}")
        challenge_data = r.get_json()
        
        # Неверный пароль
        response = client.post('/api/login', json={
            'username': username,
            'passwordHash': '0' * 64,  # заведомо неверный хеш
            'challenge': challenge_data['challenge'],
            'timestamp': challenge_data['timestamp']
        })
        assert response.status_code == 401
    
    # 6-я попытка (даже с правильным паролем) должна быть заблокирована
    r = client.get(f"/api/get-challenge?username={username}")
    challenge_data = r.get_json()
    
    response_locked = client.post('/api/login', json={
        'username': username,
        'passwordHash': registered_user['passwordHash'],
        'challenge': challenge_data['challenge'],
        'timestamp': challenge_data['timestamp']
    })
    
    # Ожидаем 429 (Too Many Requests)
    assert response_locked.status_code == 429
    assert 'заблокирован' in response_locked.get_json()['message'].lower()