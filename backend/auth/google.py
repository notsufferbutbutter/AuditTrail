"""Validate Google Identity Platform ID tokens used at login (Google Cloud variant of entra.py).

The browser signs in with Google (Identity Platform popup) and sends the ID token once to
/api/auth/login. Like with Entra, we check signature, issuer, audience and expiry on every
request. The admin role is a custom claim ("roles": ["Admin"]) set with
`python -m backend.admin grant-admin --email ...`.
"""

import jwt
from fastapi import HTTPException
from jwt import PyJWKClient

from backend.auth.entra import Identity
from backend.config import Settings

GOOGLE_JWKS = "https://www.googleapis.com/service_accounts/v1/jwk/securetoken@system.gserviceaccount.com"
REQUIRED_CLAIMS = ["exp", "iat", "iss", "aud", "sub", "auth_time"]


class GoogleIdentityTokens:
    def __init__(self, settings: Settings):
        self.settings = settings
        self.keys = PyJWKClient(GOOGLE_JWKS, timeout=10)

    def identity(self, token: str) -> Identity:
        project = self.settings.google_project_id
        try:
            key = self.keys.get_signing_key_from_jwt(token).key
            claims = jwt.decode(
                token,
                key,
                algorithms=["RS256"],
                audience=project,
                issuer=f"https://securetoken.google.com/{project}",
                options={"require": REQUIRED_CLAIMS},
            )
            if not claims["sub"] or claims.get("email_verified") is not True or not claims.get("email"):
                raise jwt.InvalidTokenError("Verified e-mail required")
            roles = claims.get("roles", [])
            return Identity(email=claims["email"],
                            roles=frozenset(roles) if isinstance(roles, list) else frozenset())
        except jwt.PyJWKClientConnectionError:
            raise HTTPException(status_code=503, detail="Google sign-in is temporarily unavailable") from None
        except (jwt.PyJWTError, ValueError, TypeError, KeyError):
            raise HTTPException(status_code=401, detail="Invalid Google ID token",
                                headers={"WWW-Authenticate": "Bearer"}) from None
