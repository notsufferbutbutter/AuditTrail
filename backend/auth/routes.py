"""Browser login, session, and logout endpoints."""

from fastapi import APIRouter, Depends, HTTPException, Request, Response

from backend.auth.dependencies import User, current_user, same_origin
from backend.auth.sessions import COOKIE

router = APIRouter(prefix="/api/auth", tags=["authentication"])


@router.get("/config")
def auth_config(request: Request):
    """Public settings the browser needs to start the login (no secrets)."""
    config = request.app.state.settings
    if config.auth_provider == "google":
        return {
            "provider": "google",
            "apiKey": config.google_api_key,
            "authDomain": config.google_auth_domain or f"{config.google_project_id}.firebaseapp.com",
            "projectId": config.google_project_id,
        }
    return {
        "provider": "entra",
        "clientId": config.frontend_client_id,
        "authority": f"https://login.microsoftonline.com/{config.tenant_id}",
        "scope": config.api_scope,
        "redirectUri": config.origin + "/redirect.html",
    }


@router.post("/login", response_model=User, dependencies=[Depends(same_origin)])
def login(request: Request, response: Response) -> User:
    """Exchange a Microsoft access token or Google ID token for our own session cookie."""
    scheme, _, token = request.headers.get("authorization", "").partition(" ")
    if scheme.lower() != "bearer" or not token:
        raise HTTPException(
            status_code=401,
            detail="Sign-in token required",
            headers={"WWW-Authenticate": "Bearer"},
        )
    identity = request.app.state.identity_provider.identity(token)
    config = request.app.state.settings
    session_token = request.app.state.sessions.create(token)
    response.set_cookie(
        COOKIE,
        session_token,
        max_age=config.session_seconds,
        path="/",
        secure=config.secure_cookie,
        httponly=True,
        samesite="lax",
    )
    return User(email=identity.email, roles=sorted(identity.roles))


@router.get("/session", response_model=User)
def session(user: User = Depends(current_user)) -> User:
    return user


@router.post("/logout", status_code=204, dependencies=[Depends(same_origin)])
def logout(request: Request, response: Response) -> None:
    request.app.state.sessions.revoke(request.cookies.get(COOKIE))
    response.delete_cookie(COOKIE, path="/")
