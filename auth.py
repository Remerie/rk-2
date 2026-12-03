import hashlib
import hmac
import re
import secrets
import sqlite3
from contextlib import contextmanager
from pathlib import Path

DB_PATH = Path(__file__).resolve().parent / 'storage' / 'users.sqlite3'
ITERATIONS = 600_000


@contextmanager
def connect(path=DB_PATH):
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    db = sqlite3.connect(path, timeout=10)
    try:
        with db:
            db.execute('''CREATE TABLE IF NOT EXISTS users (
                id INTEGER PRIMARY KEY, login TEXT NOT NULL UNIQUE,
                email TEXT NOT NULL UNIQUE, salt BLOB NOT NULL,
                password_hash BLOB NOT NULL, iterations INTEGER NOT NULL)''')
            yield db
    finally:
        db.close()


def digest(password, salt, iterations=ITERATIONS):
    return hashlib.pbkdf2_hmac('sha256', password.encode('utf-8'), salt, iterations)


def register(login, email, password, confirmation, path=DB_PATH):
    login, email = login.strip().casefold(), email.strip().casefold()
    if not re.fullmatch(r'[\w.-]{3,40}', login):
        return False, 'Логин: от 3 до 40 букв, цифр, точек, дефисов или подчёркиваний.'
    if len(email) > 254 or not re.fullmatch(r'[^\s@]+@[^\s@]+\.[^\s@]+', email):
        return False, 'Укажите корректный e-mail.'
    if not 8 <= len(password) <= 256:
        return False, 'Пароль должен содержать от 8 до 256 символов.'
    if password != confirmation:
        return False, 'Пароли не совпадают.'
    salt = secrets.token_bytes(32)
    try:
        with connect(path) as db:
            db.execute('INSERT INTO users (login,email,salt,password_hash,iterations) VALUES (?,?,?,?,?)',
                       (login,email,salt,digest(password,salt),ITERATIONS))
    except sqlite3.IntegrityError:
        return False, 'Логин или e-mail уже используется.'
    return True, 'Аккаунт создан. Войдите с указанным логином и паролем.'


def authenticate(login, password, path=DB_PATH):
    if not password or len(password) > 256:
        return None
    login = login.strip().casefold()
    with connect(path) as db:
        row = db.execute('SELECT login,salt,password_hash,iterations FROM users WHERE login=?', (login,)).fetchone()
    if row is None:
        digest(password, b'\x00' * 32)
        return None
    name,salt,expected,iterations = row
    return name if hmac.compare_digest(digest(password,salt,iterations),expected) else None


def render_auth():
    import streamlit as st
    _, middle, _ = st.columns([1, 2, 1])
    with middle:
        st.markdown('<div class="eyebrow">Панель мониторинга аналитики</div>', unsafe_allow_html=True)
        st.title('Доступ к аналитике')
        st.caption('Войдите или создайте локальную учётную запись.')
        login_tab, register_tab = st.tabs(['Вход','Регистрация'])
        with login_tab:
            with st.form('login_form', clear_on_submit=True):
                login = st.text_input('Логин', max_chars=40)
                password = st.text_input('Пароль', type='password', max_chars=256)
                submit = st.form_submit_button('Войти', type='primary', use_container_width=True)
            if submit:
                try:
                    user = authenticate(login,password)
                    if user:
                        st.session_state['user'] = user
                        st.session_state['nav'] = 'Настройки'
                        st.rerun()
                    st.error('Неверный логин или пароль.')
                except (sqlite3.Error,OSError):
                    st.error('Не удалось открыть локальную базу учётных записей.')
        with register_tab:
            with st.form('register_form', clear_on_submit=True):
                name = st.text_input('Логин', max_chars=40)
                email = st.text_input('E-mail', max_chars=254)
                secret = st.text_input('Пароль', type='password', max_chars=256)
                confirm = st.text_input('Подтверждение пароля', type='password', max_chars=256)
                submit_reg = st.form_submit_button('Создать аккаунт', type='primary', use_container_width=True)
            if submit_reg:
                try:
                    success,message = register(name,email,secret,confirm)
                    (st.success if success else st.error)(message)
                except (sqlite3.Error,OSError):
                    st.error('Не удалось сохранить учётную запись.')
