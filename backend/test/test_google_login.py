"""Google Identity Platform login: ID tokens signed with a test key, Google is not contacted."""

import time
from types import SimpleNamespace

import jwt
import pytest
from cryptography.hazmat.primitives.asymmetric import rsa
from fastapi import HTTPException
from fastapi.testclient import TestClient

from backend.auth.google import GoogleIdentityTokens
from backend.config import Settings
from backend.main import create_app

PROJECT = "audittrail-517923"
ORIGIN = "https://audittrail-api.example.run.app"
settings = Settings(origin=ORIGIN, auth_provider="google", google_project_id=PROJECT,
                    google_api_key="public-web-key")


@pytest.fixture(scope="module")
def key():
    return rsa.generate_private_key(public_exponent=65537, key_size=2048)


@pytest.fixture
def google(key):
    tokens = GoogleIdentityTokens(settings)
    tokens.keys.get_signing_key_from_jwt = lambda *_: SimpleNamespace(key=key.public_key())
    return tokens


def make_token(key, **overrides):
    now = int(time.time())
    claims = {"iss": f"https://securetoken.google.com/{PROJECT}", "aud": PROJECT, "sub": "uid-1",
              "auth_time": now - 20, "iat": now - 10, "exp": now + 600,
              "email": "admin@example.com", "email_verified": True, "roles": ["Admin"]}
    claims.update(overrides)
    return jwt.encode(claims, key, algorithm="RS256")


def test_valid_token_gives_email_and_roles(google, key):
    identity = google.identity(make_token(key))
    assert identity.email == "admin@example.com" and identity.roles == {"Admin"}


def test_user_without_claim_has_no_roles(google, key):
    token = make_token(key)
    claims = jwt.decode(token, options={"verify_signature": False})
    claims.pop("roles")
    assert google.identity(jwt.encode(claims, key, algorithm="RS256")).roles == frozenset()


@pytest.mark.parametrize("override", [
    {"aud": "other-project"},
    {"iss": "https://securetoken.google.com/other-project"},
    {"exp": int(time.time()) - 60},
    {"email_verified": False},
])
def test_invalid_tokens_are_rejected(google, key, override):
    with pytest.raises(HTTPException) as err:
        google.identity(make_token(key, **override))
    assert err.value.status_code == 401


def test_token_signed_by_other_key_is_rejected(google):
    other = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    with pytest.raises(HTTPException):
        google.identity(make_token(other))


def test_auth_config_tells_browser_to_use_google():
    with TestClient(create_app(settings), base_url=ORIGIN) as client:
        config = client.get("/api/auth/config").json()
    assert config == {"provider": "google", "apiKey": "public-web-key",
                      "authDomain": f"{PROJECT}.firebaseapp.com", "projectId": PROJECT}


def test_google_provider_needs_project_and_key():
    with pytest.raises(ValueError):
        Settings(origin=ORIGIN, auth_provider="google")
