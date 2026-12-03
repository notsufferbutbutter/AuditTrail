"""API keys: create and verify. All SQL is parameterised.

Only a hash of the secret is stored; the plaintext key is shown exactly once at creation.
Events and alerts are handled by backend/audit/postgres.py.
"""
import hashlib
import hmac
import secrets
from dataclasses import dataclass
from datetime import datetime
from uuid import UUID

import psycopg

ENVIRONMENTS = ("dev", "stg", "prod")
# Same work for unknown key IDs as for known ones, so response time does not reveal valid IDs.
_DUMMY_HASH = "0" * 64


@dataclass(frozen=True)
class KeyScope:
    """What a verified API key is allowed to do: write events for one app in one environment."""
    application_id: UUID
    environment: str
    key_id: str


@dataclass(frozen=True)
class NewApiKey:
    key_id: str
    plaintext: str  # shown to the user exactly once, never stored


def _hash(secret: str) -> str:
    # The secret is 256 random bits, so a fast hash is enough (no password stretching needed).
    return hashlib.sha256(secret.encode()).hexdigest()


def _split_key(presented: str) -> tuple[str, str] | None:
    key_id, sep, secret = presented.partition(".")
    if not sep or not key_id.startswith("at_") or len(key_id) > 50 or not 20 <= len(secret) <= 100:
        return None
    return key_id, secret


class ApiKeyRepository:
    def __init__(self, conn: psycopg.Connection):
        self.conn = conn

    def create(self, application_id: UUID, environment: str, expires_at: datetime | None = None) -> NewApiKey:
        if environment not in ENVIRONMENTS:
            raise ValueError("environment must be dev, stg or prod")
        key_id = "at_" + secrets.token_hex(8)
        secret = secrets.token_urlsafe(32)
        self.conn.execute(
            """INSERT INTO api_keys (application_id, environment, key_id, key_hash, expires_at)
               VALUES (%s, %s, %s, %s, %s)""",
            (application_id, environment, key_id, _hash(secret), expires_at))
        return NewApiKey(key_id=key_id, plaintext=f"{key_id}.{secret}")

    def verify(self, presented: str | None) -> KeyScope | None:
        """Return the key's scope, or None for unknown, wrong, revoked or expired keys."""
        parts = _split_key(presented or "")
        key_id, secret = parts if parts else ("", "")
        row = None
        if parts:
            row = self.conn.execute(
                """SELECT application_id, environment, key_hash,
                          status = 'active' AND (expires_at IS NULL OR expires_at > now()) AS usable
                   FROM api_keys WHERE key_id = %s""", (key_id,)).fetchone()
        stored = row[2] if row else _DUMMY_HASH
        matches = hmac.compare_digest(_hash(secret), stored)
        if row and matches and row[3]:
            return KeyScope(application_id=row[0], environment=row[1], key_id=key_id)
        return None
