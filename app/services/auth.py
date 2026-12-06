
import os
import hashlib
import secrets

from dotenv import load_dotenv

from app.database import (
    create_user,
    get_user_by_username
)

load_dotenv(override=True)


def hash_password(password):
    salt = secrets.token_hex(16)

    password_hash = hashlib.pbkdf2_hmac(
        "sha256",
        password.encode("utf-8"),
        salt.encode("utf-8"),
        600000
    ).hex()

    return f"{salt}${password_hash}"


def verify_password(password, stored_hash):
    try:
        salt, expected_hash = stored_hash.split("$")

        actual_hash = hashlib.pbkdf2_hmac(
            "sha256",
            password.encode("utf-8"),
            salt.encode("utf-8"),
            600000
        ).hex()

        return secrets.compare_digest(
            actual_hash,
            expected_hash
        )

    except (ValueError, AttributeError):
        return False


def authenticate_user(username, password):

    user = get_user_by_username(username)

    # Migrate the existing admin account on its first successful login
    if user is None:
        admin_username = os.getenv("ADMIN_USERNAME")
        admin_password = os.getenv("ADMIN_PASSWORD")

        if (
            username != admin_username
            or password != admin_password
            or not admin_password
        ):
            return False

        password_hash = hash_password(password)

        create_user(
            username,
            password_hash,
            role="admin"
        )

        user = get_user_by_username(username)

    if user is None or not user["is_active"]:
        return False

    return verify_password(
        password,
        user["password_hash"]
    )
