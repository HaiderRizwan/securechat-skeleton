"""MySQL user store for registration/login with salted SHA‑256 hashes."""

from __future__ import annotations

import os
from dataclasses import dataclass
from typing import Optional

import pymysql
from dotenv import load_dotenv

from app.common.utils import sha256_hex


load_dotenv(override=False)


@dataclass
class UserRecord:
    email: str
    username: str
    salt: bytes
    pwd_hash: str


def _get_conn():
    return pymysql.connect(
        host=os.getenv("DB_HOST", "127.0.0.1"),
        port=int(os.getenv("DB_PORT", "3306")),
        user=os.getenv("DB_USER", "scuser"),
        password=os.getenv("DB_PASSWORD", "scpass"),
        database=os.getenv("DB_NAME", "securechat"),
        autocommit=True,
    )


def init_schema() -> None:
    """Create the ``users`` table if it does not exist."""

    conn = _get_conn()
    try:
        with conn.cursor() as cur:
            cur.execute(
                """
                CREATE TABLE IF NOT EXISTS users (
                    email      VARCHAR(255) NOT NULL,
                    username   VARCHAR(64)  NOT NULL UNIQUE,
                    salt       VARBINARY(16) NOT NULL,
                    pwd_hash   CHAR(64)     NOT NULL,
                    PRIMARY KEY(username)
                ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;
                """
            )
    finally:
        conn.close()


def store_user(email: str, username: str, salt: bytes, password: str) -> None:
    """Insert a new user with random ``salt`` and plaintext ``password``.

    The function derives ``hex(SHA256(salt || password))`` and stores only
    the hex string, never the password itself.
    """

    pwd_hash = sha256_hex(salt + password.encode("utf-8"))

    conn = _get_conn()
    try:
        with conn.cursor() as cur:
            cur.execute(
                "INSERT INTO users (email, username, salt, pwd_hash) VALUES (%s, %s, %s, %s)",
                (email, username, salt, pwd_hash),
            )
    finally:
        conn.close()


def get_user(username: str) -> Optional[UserRecord]:
    """Retrieve a user by username, or ``None`` if not found."""

    conn = _get_conn()
    try:
        with conn.cursor() as cur:
            cur.execute("SELECT email, username, salt, pwd_hash FROM users WHERE username=%s", (username,))
            row = cur.fetchone()
            if not row:
                return None
            email, uname, salt, pwd_hash = row
            return UserRecord(email=email, username=uname, salt=salt, pwd_hash=pwd_hash)
    finally:
        conn.close()


def verify_password(username: str, password: str) -> bool:
    """Check whether the supplied plaintext password matches the stored hash."""

    rec = get_user(username)
    if rec is None:
        return False

    candidate = sha256_hex(rec.salt + password.encode("utf-8"))

    # constant‑time comparison to avoid timing leaks
    if len(candidate) != len(rec.pwd_hash):
        return False
    result = 0
    for x, y in zip(candidate.encode("ascii"), rec.pwd_hash.encode("ascii")):
        result |= x ^ y
    return result == 0


if __name__ == "__main__":
    import argparse

    parser = argparse.ArgumentParser(description="SecureChat DB helper")
    parser.add_argument("--init", action="store_true", help="Initialise users table")
    args = parser.parse_args()

    if args.init:
        init_schema()
        print("Initialised users table.")

