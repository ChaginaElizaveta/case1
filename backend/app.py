from flask import Flask, request, jsonify
from flask_cors import CORS
import sqlite3
import secrets
import time
from datetime import datetime, timedelta, timezone
from functools import wraps
import logging
logging.basicConfig(level=logging.INFO, format='%(asctime)s - %(levelname)s - %(message)s')

app = Flask(__name__)
CORS(app)

# ============================================
# БАЗА ДАННЫХ
# ============================================

def get_db():
    conn = sqlite3.connect('users.db')
    conn.row_factory = sqlite3.Row
    return conn

def init_db():
    conn = get_db()
    cursor = conn.cursor()

    # Таблица пользователей
    cursor.execute('''
        CREATE TABLE IF NOT EXISTS users (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            username TEXT UNIQUE NOT NULL,
            password_hash TEXT NOT NULL,
            salt TEXT NOT NULL,
            created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
            failed_attempts INTEGER DEFAULT 0,
            lockout_until TIMESTAMP
        )
    ''')

    # Таблица для защиты от Replay Attack
    cursor.execute('''
        CREATE TABLE IF NOT EXISTS challenges (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            username TEXT NOT NULL,
            challenge TEXT UNIQUE NOT NULL,
            created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
            used INTEGER DEFAULT 0
        )
    ''')

    cursor.execute('''
        CREATE TABLE IF NOT EXISTS sessions (
            id TEXT PRIMARY KEY,
            user_id INTEGER NOT NULL,
            created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
            expires_at TIMESTAMP NOT NULL,
            ip_address TEXT,
            FOREIGN KEY (user_id) REFERENCES users (id) ON DELETE CASCADE
        )
    ''')

     # Индекс для быстрого поиска сессий по user_id
    cursor.execute('CREATE INDEX IF NOT EXISTS idx_sessions_user_id ON sessions(user_id)')

    conn.commit()
    conn.close()
    print('✅ База данных инициализирована')

def cleanup_old_challenges():
    """Удаляет challenges старше 5 минут"""
    conn = get_db()
    cursor = conn.cursor()
    cursor.execute('''
        DELETE FROM challenges
        WHERE created_at < datetime('now', '-2 minutes')
    ''')
    conn.commit()
    conn.close()


def cleanup_sessions():
    """Удаляет просроченные сессии из БД"""
    conn = get_db()
    cursor = conn.cursor()
    # Удаляем сессии, у которых expires_at меньше текущего времени UTC
    cursor.execute('''
        DELETE FROM sessions
        WHERE expires_at < datetime('now')
    ''')
    conn.commit()
    conn.close()


# Константы для сессий
SESSION_LIFETIME_HOURS = 1
SESSION_LIFETIME_SECONDS = SESSION_LIFETIME_HOURS * 3600

def create_session(user_id, ip_address=None):
    """
    Создает новую сессию для пользователя.
    
    :param user_id: ID пользователя (int)
    :param ip_address: IP-адрес клиента (str, опционально)
    :return: строковый токен сессии (str)
    """
    session_id = secrets.token_hex(32)  # 64 hex-символа
    
    # Вычисляем время истечения в UTC
    expires_at = datetime.utcnow() + timedelta(hours=SESSION_LIFETIME_HOURS)
    expires_at_str = expires_at.strftime('%Y-%m-%d %H:%M:%S')
    
    conn = get_db()
    cursor = conn.cursor()
    cursor.execute('''
        INSERT INTO sessions (id, user_id, expires_at, ip_address)
        VALUES (?, ?, ?, ?)
    ''', (session_id, user_id, expires_at_str, ip_address))
    conn.commit()
    conn.close()
    
    return session_id


def get_session(session_id):
    """
    Проверяет сессию и возвращает данные пользователя.
    
    :param session_id: токен сессии (str)
    :return: dict с данными сессии и пользователя, или None
    """
    if not session_id:
        return None
    
    conn = get_db()
    cursor = conn.cursor()
    
    # Ищем сессию вместе с данными пользователя (JOIN)
    cursor.execute('''
        SELECT 
            s.id AS session_id,
            s.user_id,
            s.expires_at,
            s.ip_address,
            u.username
        FROM sessions s
        JOIN users u ON s.user_id = u.id
        WHERE s.id = ?
    ''', (session_id,))
    
    row = cursor.fetchone()
    
    if not row:
        conn.close()
        return None
    
    # Проверяем, не истекла ли сессия
    expires_at = datetime.strptime(row['expires_at'], '%Y-%m-%d %H:%M:%S')
    if datetime.utcnow() > expires_at:
        # Сессия просрочена — удаляем её
        cursor.execute('DELETE FROM sessions WHERE id = ?', (session_id,))
        conn.commit()
        conn.close()
        return None
    
    conn.close()
    
    # Возвращаем словарь с данными
    return {
        'session_id': row['session_id'],
        'user_id': row['user_id'],
        'username': row['username'],
        'expires_at': row['expires_at'],
        'ip_address': row['ip_address']
    }


def delete_session(session_id):
    """
    Удаляет сессию (логаут).
    
    :param session_id: токен сессии (str)
    :return: bool — была ли сессия удалена
    """
    if not session_id:
        return False
    
    conn = get_db()
    cursor = conn.cursor()
    cursor.execute('DELETE FROM sessions WHERE id = ?', (session_id,))
    deleted = cursor.rowcount > 0
    conn.commit()
    conn.close()
    
    return deleted

def login_required(f):
    @wraps(f)
    def decorated_function(*args, **kwargs):
        session_id = request.cookies.get('session_id')
        if not session_id:
            return jsonify({'success': False, 'message': 'Требуется авторизация'}), 401
        
        session_data = get_session(session_id)
        if not session_data:
            return jsonify({'success': False, 'message': 'Сессия недействительна или истекла'}), 401
        
        # Передаем данные сессии в функцию маршрута через kwargs
        return f(session_data=session_data, *args, **kwargs)
    return decorated_function


# ============================================
# МАРШРУТЫ
# ============================================

# @app.route('/')
# def index():
#     return render_template('index.html')

@app.route('/api/register', methods=['POST'])
def register():
    """
    Регистрация нового пользователя.
    Принимает: username, passwordHash, salt.
    Пароль открытым текстом НЕ принимается.
    """
    data = request.json
    username = data.get('username')
    password_hash = data.get('passwordHash')
    salt = data.get('salt')

    if not username or not password_hash or not salt:
        return jsonify({'success': False, 'message': 'Все поля обязательны'}), 400

    if len(username) < 3:
        return jsonify({'success': False, 'message': 'Логин минимум 3 символа'}), 400

    if len(password_hash) != 64 or len(salt) != 32:
        return jsonify({'success': False, 'message': 'Некорректные данные'}), 400

    conn = get_db()
    cursor = conn.cursor()

    cursor.execute('SELECT id FROM users WHERE username = ?', (username,))
    if cursor.fetchone():
        conn.close()
        return jsonify({'success': False, 'message': 'Имя уже занято'}), 409

    cursor.execute('''
        INSERT INTO users (username, password_hash, salt)
        VALUES (?, ?, ?)
    ''', (username, password_hash, salt))

    conn.commit()
    conn.close()

    return jsonify({'success': True, 'message': 'Регистрация успешна!'}), 201

@app.route('/api/get-challenge', methods=['GET'])
def get_challenge():
    """Выдаёт challenge + salt + timestamp для входа"""
    username = request.args.get('username')

    if not username:
        return jsonify({'success': False, 'message': 'Имя пользователя обязательно'}), 400

    cleanup_old_challenges()
    cleanup_sessions()

    conn = get_db()
    cursor = conn.cursor()

    cursor.execute('SELECT salt FROM users WHERE username = ?', (username,))
    user = cursor.fetchone()

    if not user:
        conn.close()
        return jsonify({'success': False, 'message': 'Пользователь не найден'}), 404

    challenge = secrets.token_hex(32)
    cursor.execute('''
        INSERT INTO challenges (username, challenge)
        VALUES (?, ?)
    ''', (username, challenge))
    conn.commit()
    conn.close()

    timestamp = int(time.time())

    return jsonify({
        'success': True,
        'salt': user['salt'],
        'challenge': challenge,
        'timestamp': timestamp,
        'expiresIn': 120
    })

@app.route('/api/login', methods=['POST'])
def login():
    """Аутентификация пользователя с защитой от Brute-force и Replay Attack"""
    data = request.json
    username = data.get('username')
    password_hash = data.get('passwordHash')
    challenge = data.get('challenge')
    timestamp = data.get('timestamp')

    # 1. Проверка наличия всех полей
    if not all([username, password_hash, challenge, timestamp]):
        return jsonify({'success': False, 'message': 'Все поля обязательны'}), 400

    conn = get_db()
    cursor = conn.cursor()

    # 2. Проверка на блокировку (Brute-force protection)
    cursor.execute('SELECT failed_attempts, lockout_until FROM users WHERE username = ?', (username,))
    user_lock = cursor.fetchone()
    
    if user_lock and user_lock['lockout_until']:
        lockout_time = datetime.strptime(user_lock['lockout_until'], '%Y-%m-%d %H:%M:%S')
        if datetime.now(timezone.utc) < lockout_time.replace(tzinfo=timezone.utc):
            conn.close()
            return jsonify({'success': False, 'message': 'Слишком много попыток. Аккаунт временно заблокирован.'}), 429

    # 3. Проверка timestamp (защита от старых запросов)
    current_time = int(time.time())
    if abs(current_time - int(timestamp)) > 120:
        conn.close()
        return jsonify({'success': False, 'message': 'Запрос устарел'}), 401

    # 4. Проверка challenge (защита от Replay Attack)
    cursor.execute('''
        SELECT id, used FROM challenges
        WHERE challenge = ? AND username = ?
    ''', (challenge, username))

    challenge_row = cursor.fetchone()

    if not challenge_row:
        conn.close()
        return jsonify({'success': False, 'message': 'Недействительный challenge'}), 401

    if challenge_row['used']:
        conn.close()
        return jsonify({'success': False, 'message': 'Challenge уже использован!'}), 401

    # Помечаем challenge использованным СРАЗУ, до проверки пароля
    cursor.execute('UPDATE challenges SET used = 1 WHERE id = ?', (challenge_row['id'],))
    conn.commit()

    # 5. Проверка пароля
    cursor.execute('''
        SELECT id, username, password_hash
        FROM users
        WHERE username = ?
    ''', (username,))

    user = cursor.fetchone()

    if not user or not secrets.compare_digest(user['password_hash'], password_hash):
        # Неудачная попытка входа
        if user:
            new_attempts = (user_lock['failed_attempts'] if user_lock else 0) + 1
            if new_attempts >= 5:
                # Блокируем на 15 минут
                lockout_until = datetime.now(timezone.utc) + timedelta(minutes=15)
                cursor.execute('UPDATE users SET failed_attempts = ?, lockout_until = ? WHERE id = ?',
                               (new_attempts, lockout_until.strftime('%Y-%m-%d %H:%M:%S'), user['id']))
            else:
                cursor.execute('UPDATE users SET failed_attempts = ? WHERE id = ?', (new_attempts, user['id']))
            conn.commit()
        conn.close()
        return jsonify({'success': False, 'message': 'Неверный логин или пароль'}), 401

    # 6. Успешный вход — сбрасываем счетчик неудачных попыток
    cursor.execute('UPDATE users SET failed_attempts = 0, lockout_until = NULL WHERE id = ?', (user['id'],))
    conn.commit()
    
    # 7. Создаём сессию и ставим куку
    ip_address = request.remote_addr
    session_id = create_session(user['id'], ip_address=ip_address)

    response = jsonify({
        'success': True,
        'message': 'Вход выполнен успешно!',
        'user': {
            'id': user['id'],
            'username': user['username']
        }
    })

    # Ставим HttpOnly-куку
    response.set_cookie(
        'session_id',
        session_id,
        max_age=SESSION_LIFETIME_SECONDS,
        httponly=True,
        secure=False,  # В продакшене (HTTPS) — True!
        samesite='Lax'
    )

    conn.close()
    return response, 200


@app.route('/api/logout', methods=['POST'])
def logout():
    """Удаляет сессию и очищает куку"""
    session_id = request.cookies.get('session_id')

    if session_id:
        delete_session(session_id)

    response = jsonify({'success': True, 'message': 'Выход выполнен'})
    response.delete_cookie('session_id')

    return response, 200

@app.route('/api/profile', methods=['GET'])
@login_required
def profile(session_data):
    """
    Возвращает данные текущего пользователя.
    Защищён декоратором @login_required.
    """
    return jsonify({
        'success': True,
        'user': {
            'id': session_data['user_id'],
            'username': session_data['username']
        }
    }), 200

@app.route('/favicon.ico')
def favicon():
    return '', 204


# ============================================
# ЗАПУСК
# ============================================

if __name__ == '__main__':
    print('\n' + '=' * 60)
    print('🚀 ЗАПУСК СЕРВЕРА')
    print('=' * 60)
    init_db()
    print('🌐 Откройте: http://localhost:8080')
    print('=' * 60 + '\n')
    app.run(host='0.0.0.0', port=5000, debug=True, use_reloader=False)