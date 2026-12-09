import base64
import hashlib
import json
import os
import secrets
import sqlite3
import tkinter as tk
from datetime import datetime, timedelta, timezone
from pathlib import Path
from tkinter import messagebox, simpledialog

from cryptography.fernet import Fernet, InvalidToken
from cryptography.hazmat.primitives.kdf.scrypt import Scrypt
from phe import paillier

ROOT = Path(__file__).resolve().parent
DATA = ROOT / 'private_data'
DB = DATA / 'election.sqlite3'
KEYFILE = DATA / 'encrypted_private_key.json'
CANDIDATES = ('Кандидат А', 'Кандидат Б', 'Кандидат В')
MAX_VOTERS = 5
HOURS_OPEN = 8


def connection():
    DATA.mkdir(exist_ok=True)
    conn = sqlite3.connect(DB, timeout=30)
    conn.row_factory = sqlite3.Row
    conn.execute('PRAGMA foreign_keys=ON')
    conn.execute('PRAGMA journal_mode=WAL')
    return conn


def utc_now():
    return datetime.now(timezone.utc)


def derive_fernet(password, salt):
    raw = Scrypt(salt=salt, length=32, n=2**14, r=8, p=1).derive(password.encode('utf-8'))
    return Fernet(base64.urlsafe_b64encode(raw))


def voter_digest(voter_id, pepper):
    return hashlib.sha256((pepper + ':' + voter_id.strip()).encode('utf-8')).hexdigest()


def setup():
    if DB.exists() or KEYFILE.exists():
        raise RuntimeError('Има съществуващи данни. Не се допуска частична повторна инициализация.')
    DATA.mkdir(exist_ok=True)
    password = simpledialog.askstring('Настройка', 'Създай администраторска парола (поне 12 символа):', show='*')
    if not password or len(password) < 12:
        raise RuntimeError('Необходима е парола с поне 12 символа.')
    public, private = paillier.generate_paillier_keypair(n_length=2048)
    salt = os.urandom(16)
    secret = json.dumps({'p': str(private.p), 'q': str(private.q)}).encode('utf-8')
    encrypted = derive_fernet(password, salt).encrypt(secret)
    KEYFILE.write_text(json.dumps({
        'salt': base64.b64encode(salt).decode(),
        'encrypted': encrypted.decode()
    }), encoding='utf-8')
    try:
        with connection() as conn:
            conn.executescript('''
                CREATE TABLE settings (id INTEGER PRIMARY KEY CHECK(id=1),
                    public_n TEXT NOT NULL, created_at TEXT NOT NULL,
                    closes_at TEXT NOT NULL, max_voters INTEGER NOT NULL,
                    pepper TEXT NOT NULL, closed INTEGER NOT NULL DEFAULT 0);
                CREATE TABLE voters (voter_hash TEXT PRIMARY KEY, voted INTEGER NOT NULL DEFAULT 0);
                CREATE TABLE ballots (receipt TEXT PRIMARY KEY, encrypted_vector TEXT NOT NULL,
                    created_at TEXT NOT NULL);
            ''')
            now = utc_now()
            conn.execute('INSERT INTO settings VALUES (1,?,?,?,?,?,0)',
                (str(public.n), now.isoformat(), (now + timedelta(hours=HOURS_OPEN)).isoformat(),
                 MAX_VOTERS, secrets.token_hex(32)))
    except Exception:
        KEYFILE.unlink(missing_ok=True)
        DB.unlink(missing_ok=True)
        raise


def settings(conn):
    return conn.execute('SELECT * FROM settings WHERE id=1').fetchone()


def refresh_closed(conn):
    row = settings(conn)
    count = conn.execute('SELECT COUNT(*) FROM ballots').fetchone()[0]
    if not row['closed'] and (count >= row['max_voters'] or utc_now() >= datetime.fromisoformat(row['closes_at'])):
        conn.execute('UPDATE settings SET closed=1 WHERE id=1')
    return bool(settings(conn)['closed'])


def load_private(password, n):
    payload = json.loads(KEYFILE.read_text(encoding='utf-8'))
    try:
        plain = derive_fernet(password, base64.b64decode(payload['salt'])).decrypt(payload['encrypted'])
    except (InvalidToken, ValueError):
        raise ValueError('Невалидна администраторска парола.') from None
    parts = json.loads(plain)
    public = paillier.PaillierPublicKey(int(n))
    return paillier.PaillierPrivateKey(public, int(parts['p']), int(parts['q']))


def register_voters(root):
    with connection() as conn:
        if refresh_closed(conn):
            messagebox.showerror('Отказ', 'Изборите вече са приключили.', parent=root)
            return
        raw = simpledialog.askstring('Регистър', 'Въведи тестов идентификатор на избирател:', parent=root)
        if not raw or not raw.strip():
            return
        digest = voter_digest(raw, settings(conn)['pepper'])
        try:
            conn.execute('INSERT INTO voters(voter_hash) VALUES (?)', (digest,))
            messagebox.showinfo('Успех', 'Тестовият избирател е регистриран.', parent=root)
        except sqlite3.IntegrityError:
            messagebox.showwarning('Дубликат', 'Избирателят вече е регистриран.', parent=root)


def vote(root):
    voter_id = simpledialog.askstring('Гласуване', 'Въведи своя тестов идентификатор:', parent=root)
    if not voter_id:
        return
    with connection() as conn:
        if refresh_closed(conn):
            messagebox.showwarning(
                'Гласуването е приключило',
                'Изборите вече са приключили.',
                parent=root
            )
            return

        row = settings(conn)
        digest = voter_digest(voter_id, row['pepper'])
        voter = conn.execute(
            'SELECT voted FROM voters WHERE voter_hash=?',
            (digest,)
        ).fetchone()

    if voter is None:
        messagebox.showwarning(
            'Нерегистриран избирател',
            'Този идентификатор не е регистриран.',
            parent=root
        )
        return

    if voter['voted']:
        messagebox.showwarning(
            'Вече сте гласували',
            'Този избирател вече е гласувал. Повторно гласуване не е разрешено.',
            parent=root
        )
        return
    window = tk.Toplevel(root)
    window.title('Президентски избори — бюлетина')
    window.geometry('390x290')
    window.resizable(False, False)
    choice = tk.IntVar(value=-1)
    tk.Label(window, text='Избери един кандидат:', font=('Arial', 13, 'bold')).pack(pady=15)
    for i, candidate in enumerate(CANDIDATES):
        tk.Radiobutton(window, text=candidate, variable=choice, value=i).pack(anchor='w', padx=50, pady=4)

    def submit():
        selected = choice.get()
        if selected not in range(len(CANDIDATES)):
            messagebox.showwarning('Избор', 'Избери кандидат.', parent=window)
            return
        if not messagebox.askyesno('Потвърждение', 'Да подадем ли криптираната бюлетина?', parent=window):
            return
        try:
            with connection() as conn:
                conn.execute('BEGIN IMMEDIATE')
                if refresh_closed(conn):
                    raise ValueError('Гласуването е приключило.')
                row = settings(conn)
                digest = voter_digest(voter_id, row['pepper'])
                voter = conn.execute('SELECT voted FROM voters WHERE voter_hash=?', (digest,)).fetchone()
                if voter is None:
                    raise ValueError('Избирателят не е регистриран.')
                if voter['voted']:
                    raise ValueError('Този избирател вече е гласувал.')
                pub = paillier.PaillierPublicKey(int(row['public_n']))
                vector = [pub.encrypt(int(i == selected)) for i in range(len(CANDIDATES))]
                serialized = json.dumps([{'c': str(x.ciphertext()), 'e': x.exponent} for x in vector])
                receipt = secrets.token_hex(32)
                conn.execute('INSERT INTO ballots VALUES (?,?,?)', (receipt, serialized, utc_now().isoformat()))
                conn.execute('UPDATE voters SET voted=1 WHERE voter_hash=? AND voted=0', (digest,))
                refresh_closed(conn)
            window.destroy()
            root.withdraw()
            messagebox.showinfo('Разписка — запази я!',
                'Бюлетината е записана. Запази разписката на сигурно място:\n\n' + receipt,
                parent=root)
            root.destroy()
        except (ValueError, sqlite3.Error) as exc:
            messagebox.showerror('Грешка', str(exc), parent=window)

    tk.Button(window, text='Подай криптиран глас', command=submit, width=25).pack(pady=18)
    window.transient(root)
    window.grab_set()
    root.wait_window(window)


def verify(root):
    receipt = simpledialog.askstring('Проверка', 'Въведи разписката (64 шестнадесетични символа):', parent=root)
    if not receipt:
        return
    with connection() as conn:
        found = conn.execute('SELECT 1 FROM ballots WHERE receipt=?', (receipt.strip().lower(),)).fetchone()
    messagebox.showinfo('Резултат от проверката',
        'Криптираната бюлетина присъства в локалния регистър.' if found else
        'Не е открита бюлетина с такава разписка.', parent=root)
    root.destroy()


def admin(root):
    with connection() as conn:
        if not refresh_closed(conn):
            messagebox.showwarning('Заключено', 'Администраторският режим е достъпен само след приключване.', parent=root)
            return
        row = settings(conn)
        n = int(row['public_n'])
    password = simpledialog.askstring('Администратор', 'Въведи администраторската парола:', show='*', parent=root)
    if password is None:
        return
    try:
        private = load_private(password, n)
    except (ValueError, KeyError, OSError) as exc:
        messagebox.showerror('Отказ', str(exc), parent=root)
        return
    with connection() as conn:
        ballots = conn.execute('SELECT encrypted_vector FROM ballots').fetchall()
    totals = [private.public_key.encrypt(0) for _ in CANDIDATES]
    for ballot in ballots:
        values = json.loads(ballot['encrypted_vector'])
        if len(values) != len(CANDIDATES):
            raise ValueError('Невалиден размер на криптирана бюлетина.')
        for i, item in enumerate(values):
            encrypted = paillier.EncryptedNumber(private.public_key, int(item['c']), int(item['e']))
            totals[i] += encrypted
    results = [private.decrypt(x) for x in totals]
    text = '\n'.join(f'{name}: {count}' for name, count in zip(CANDIDATES, results))
    root.withdraw()
    messagebox.showinfo('Окончателни резултати', f'Общо бюлетини: {len(ballots)}\n\n{text}', parent=root)
    root.destroy()


def main():
    root = tk.Tk()
    root.title('Президентски избори — учебна система')
    root.geometry('470x370')
    root.resizable(False, False)
    tk.Label(root, text='ПРЕЗИДЕНТСКИ ИЗБОРИ', font=('Arial', 17, 'bold')).pack(pady=(22, 8))
    tk.Label(root, text='Локална учебна демонстрация — не за реални избори').pack(pady=(0, 15))
    if not DB.exists() and not KEYFILE.exists():
        if not messagebox.askyesno('Първо стартиране', 'Няма избори. Да се създаде тестова конфигурация?', parent=root):
            root.destroy()
            return
        try:
            setup()
        except Exception as exc:
            messagebox.showerror('Грешка при настройката', str(exc), parent=root)
            root.destroy()
            return
    elif not DB.exists() or not KEYFILE.exists():
        messagebox.showerror('Повредена конфигурация', 'Липсва файл от съществуваща конфигурация.', parent=root)
        root.destroy()
        return
    for label, fn in (
        ('1. Гласуване', vote),
        ('2. Проверка на глас', verify),
        ('3. Администратор / резултати', admin),
        ('4. Регистрация на тестов избирател', register_voters),
    ):
        tk.Button(root, text=label, width=37, command=lambda f=fn: f(root)).pack(pady=5)
    tk.Button(root, text='5. Изход', width=37, command=root.destroy).pack(pady=5)
    root.mainloop()


if __name__ == '__main__':
    main()
