"""Admin tasks, run with an admin/owner login (not the app login).

Register an application + source service and create an API key for it:
    python -m backend.admin register --app "Demo Shop" --source auth-service --env dev

The API key is printed exactly once. Only its hash is stored, so copy it now.

Google Cloud only: give a user who has signed in once the admin role (custom claim):
    python -m backend.admin grant-admin --email person@example.com
Run it in Cloud Shell as project owner; the user signs out and in again afterwards.
"""
import argparse
import json

from backend.db import connect
from backend.repositories import ApiKeyRepository


def register(app_name: str, source_id: str, environment: str) -> str:
    with connect() as conn:
        row = conn.execute("SELECT id FROM applications WHERE name = %s", (app_name,)).fetchone()
        app_id = row[0] if row else conn.execute(
            "INSERT INTO applications (name) VALUES (%s) RETURNING id", (app_name,)).fetchone()[0]
        conn.execute(
            """INSERT INTO services (application_id, source_id, name) VALUES (%s, %s, %s)
               ON CONFLICT (application_id, source_id) DO NOTHING""",
            (app_id, source_id, source_id))
        key = ApiKeyRepository(conn).create(app_id, environment)
        conn.commit()
    print(f"application_id: {app_id}")
    print(f"API key (shown once, store it safely): {key.plaintext}")
    return key.plaintext


IDENTITY_TOOLKIT = "https://identitytoolkit.googleapis.com/v1/projects/{project}/accounts:{action}"


def set_admin(email: str, admin: bool = True) -> None:
    """Set or clear the "roles": ["Admin"] custom claim of an Identity Platform user."""
    import google.auth
    from google.auth.transport.requests import AuthorizedSession

    credentials, project = google.auth.default(scopes=["https://www.googleapis.com/auth/cloud-platform"])
    session = AuthorizedSession(credentials)
    headers = {"x-goog-user-project": project}
    found = session.post(IDENTITY_TOOLKIT.format(project=project, action="lookup"),
                         json={"email": [email]}, headers=headers, timeout=10)
    found.raise_for_status()
    users = found.json().get("users") or []
    if not users:
        raise SystemExit(f"No user {email}: sign in once in the dashboard first.")
    claims = {"roles": ["Admin"]} if admin else {}
    updated = session.post(IDENTITY_TOOLKIT.format(project=project, action="update"),
                           json={"localId": users[0]["localId"], "customAttributes": json.dumps(claims)},
                           headers=headers, timeout=10)
    updated.raise_for_status()
    print(f"{email}: admin {'granted' if admin else 'revoked'} (sign out and in again)")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = parser.add_subparsers(dest="command", required=True)
    reg = sub.add_parser("register", help="register application/source and create an API key")
    reg.add_argument("--app", required=True)
    reg.add_argument("--source", required=True)
    reg.add_argument("--env", choices=["dev", "stg", "prod"], default="dev")
    for name, text in (("grant-admin", "Google Cloud: give a user the Admin role"),
                       ("revoke-admin", "Google Cloud: remove the Admin role")):
        cmd = sub.add_parser(name, help=text)
        cmd.add_argument("--email", required=True)
    args = parser.parse_args()
    if args.command == "register":
        register(args.app, args.source, args.env)
    else:
        set_admin(args.email, admin=args.command == "grant-admin")
