
import secrets
from datetime import datetime, timedelta, timezone

from app.database import get_connection


SESSION_DURATION_HOURS = 1


def create_session(username, device_id=None):
    token = secrets.token_urlsafe(32)

    created_at = datetime.now(timezone.utc)
    expires_at = created_at + timedelta(
        hours=SESSION_DURATION_HOURS
    )

    connection = get_connection()

    try:
        connection.execute(
            """
            INSERT INTO sessions (
                session_token,
                username,
                device_id,
                created_at,
                expires_at,
                is_active
            )
            VALUES (?, ?, ?, ?, ?, 1)
            """,
            (
                token,
                username,
                device_id,
                created_at.isoformat(),
                expires_at.isoformat()
            )
        )

        connection.commit()

        return {
            "session_token": token,
            "username": username,
            "expires_at": expires_at.isoformat()
        }

    finally:
        connection.close()
        
def update_session_posture(token, device_posture):
    connection = get_connection()

    try:
        connection.execute(
            """
            UPDATE sessions
            SET device_posture = ?
            WHERE session_token = ?
            AND is_active = 1
            """,
            (device_posture, token)
        )

        connection.commit()

    finally:
        connection.close()

def validate_session(token):
    connection = get_connection()

    try:
        session = connection.execute(
            """
            SELECT * FROM sessions
            WHERE session_token = ?
            AND is_active = 1
            """,
            (token,)
        ).fetchone()

        if session is None:
            return None

        expires_at = datetime.fromisoformat(
            session["expires_at"]
        )

        if expires_at <= datetime.now(timezone.utc):
            connection.execute(
                """
                UPDATE sessions
                SET is_active = 0
                WHERE session_token = ?
                """,
                (token,)
            )

            connection.commit()
            return None

        return dict(session)

    finally:
        connection.close()


def revoke_session(token):
    connection = get_connection()

    try:
        cursor = connection.execute(
            """
            UPDATE sessions
            SET is_active = 0
            WHERE session_token = ?
            AND is_active = 1
            """,
            (token,)
        )

        connection.commit()
        return cursor.rowcount > 0

    finally:
        connection.close()
