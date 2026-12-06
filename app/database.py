
import sqlite3
from pathlib import Path

BASE_DIR = Path(__file__).resolve().parents[1]

DATABASE_DIR = BASE_DIR / "database"
DATABASE_DIR.mkdir(exist_ok=True)

DATABASE_FILE = DATABASE_DIR / "zero_trust.db"


def get_connection():
    connection = sqlite3.connect(DATABASE_FILE)
    connection.row_factory = sqlite3.Row
    return connection


def initialize_database():
    connection = get_connection()

    try:
        cursor = connection.cursor()

        cursor.execute("""
            CREATE TABLE IF NOT EXISTS users (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                username TEXT UNIQUE NOT NULL,
                password_hash TEXT NOT NULL,
                role TEXT NOT NULL DEFAULT 'user',
                is_active INTEGER NOT NULL DEFAULT 1
            )
        """)

        cursor.execute("""
            CREATE TABLE IF NOT EXISTS sessions (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                session_token TEXT UNIQUE NOT NULL,
                username TEXT NOT NULL,
                device_id TEXT,
                created_at TEXT NOT NULL,
                expires_at TEXT NOT NULL,
                is_active INTEGER NOT NULL DEFAULT 1
            )
        """)

        cursor.execute("""
            CREATE TABLE IF NOT EXISTS policies (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                policy_name TEXT UNIQUE NOT NULL,
                resource TEXT NOT NULL,
                action TEXT NOT NULL,
                minimum_role TEXT NOT NULL,
                max_risk_score INTEGER NOT NULL,
                is_active INTEGER NOT NULL DEFAULT 1
            )
        """)

        cursor.execute("""
            CREATE TABLE IF NOT EXISTS audit_logs (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                timestamp TEXT NOT NULL,
                event_type TEXT NOT NULL,
                username TEXT,
                resource TEXT,
                decision TEXT NOT NULL,
                reason_code TEXT,
                details TEXT
            )
        """)
         # Add device posture tracking to existing sessions
        session_columns = [
            row["name"]
            for row in cursor.execute(
                "PRAGMA table_info(sessions)"
            ).fetchall()
        ]

        if "device_posture" not in session_columns:
            cursor.execute(
                "ALTER TABLE sessions ADD COLUMN device_posture TEXT"
            )
        connection.commit()

    finally:
        connection.close()


def create_user(username, password_hash, role="user"):
    connection = get_connection()

    try:
        connection.execute(
            """
            INSERT INTO users (username, password_hash, role)
            VALUES (?, ?, ?)
            """,
            (username, password_hash, role)
        )
        connection.commit()
        return True

    except sqlite3.IntegrityError:
        return False

    finally:
        connection.close()


def get_user_by_username(username):
    connection = get_connection()

    try:
        user = connection.execute(
            "SELECT * FROM users WHERE username = ?",
            (username,)
        ).fetchone()

        return dict(user) if user else None

    finally:
        connection.close()


def update_user_status(username, is_active):
    connection = get_connection()

    try:
        cursor = connection.execute(
            "UPDATE users SET is_active = ? WHERE username = ?",
            (int(is_active), username)
        )

        connection.commit()
        return cursor.rowcount > 0

    finally:
        connection.close()


def get_active_policies():
    connection = get_connection()

    try:
        policies = connection.execute(
            "SELECT * FROM policies WHERE is_active = 1"
        ).fetchall()

        return [dict(policy) for policy in policies]

    finally:
        connection.close()


def create_policy(
    policy_name,
    resource,
    action,
    minimum_role,
    max_risk_score
):
    connection = get_connection()

    try:
        connection.execute(
            """
            INSERT INTO policies (
                policy_name,
                resource,
                action,
                minimum_role,
                max_risk_score,
                is_active
            )
            VALUES (?, ?, ?, ?, ?, 1)
            """,
            (
                policy_name,
                resource,
                action,
                minimum_role,
                max_risk_score
            )
        )

        connection.commit()
        return True

    except sqlite3.IntegrityError:
        return False

    finally:
        connection.close()


def initialize_default_policies():
    default_policies = [
        ("User Read Policy", "profile", "read", "user", 30),
        ("Admin Dashboard Policy", "admin_dashboard", "read", "admin", 40),
        ("User Profile Update Policy", "profile", "update", "user", 20)
    ]

    for policy in default_policies:
        create_policy(*policy)
