import os
from dataclasses import dataclass
from urllib.parse import urlsplit


@dataclass(frozen=True)
class Settings:
    # Public address of the app, e.g. https://audittrail.azurewebsites.net (no trailing slash).
    origin: str
    # These IDs are public identifiers, not secrets.
    tenant_id: str = "0765b62a-fce8-4923-8bf6-390ec4b8308e"
    frontend_client_id: str = "0cb0559f-af7b-4744-a42f-181a5b118aa6"
    backend_client_id: str = "072934a6-6fa6-4a83-b2ef-ed86d55e6803"
    session_seconds: int = 3600
    # App role that may read audit data (Entra app role / Google custom claim "roles").
    admin_role: str = "Admin"
    # Login provider: "entra" (Azure) or "google" (Google Cloud Identity Platform).
    auth_provider: str = "entra"
    # Google Identity Platform: public web settings (no secrets).
    google_project_id: str | None = None
    google_api_key: str | None = None
    google_auth_domain: str | None = None
    log_analytics_endpoint: str | None = None
    log_analytics_dcr_id: str | None = None
    log_analytics_stream_name: str = "Custom-AuditTrail_CL"
    # Shared secret for the monitoring webhook (Azure Monitor or Google Cloud Monitoring).
    # Lives in a Container App secret / Secret Manager. None = webhook off.
    monitor_webhook_token: str | None = None
    # Where the minimal audit record for cloud-side analysis goes:
    # "azure" = Azure Monitor Logs Ingestion API (needs endpoint + DCR),
    # "stdout" = one JSON line per event; Cloud Run forwards it to Cloud Logging.
    # None = derived: "azure" when the Log Analytics endpoint is set.
    log_sink: str | None = None

    def __post_init__(self):
        parts = urlsplit(self.origin)
        if parts.scheme not in ("http", "https") or not parts.netloc or parts.path:
            raise ValueError("APP_ORIGIN must look like https://example.com (no path, no trailing slash)")
        if bool(self.log_analytics_endpoint) != bool(self.log_analytics_dcr_id):
            raise ValueError(
                "Set both LOG_ANALYTICS_ENDPOINT and LOG_ANALYTICS_DCR_ID to enable Log Analytics"
            )
        if self.monitor_webhook_token is not None and len(self.monitor_webhook_token) < 32:
            raise ValueError("MONITOR_WEBHOOK_TOKEN must be at least 32 characters long")
        if self.auth_provider not in ("entra", "google"):
            raise ValueError("AUTH_PROVIDER must be 'entra' or 'google'")
        if self.auth_provider == "google" and not (self.google_project_id and self.google_api_key):
            raise ValueError("AUTH_PROVIDER=google needs GOOGLE_PROJECT_ID and GOOGLE_API_KEY")
        if self.log_sink not in (None, "azure", "stdout"):
            raise ValueError("LOG_SINK must be 'azure' or 'stdout'")
        if self.log_sink == "azure" and not self.log_analytics_configured:
            raise ValueError("LOG_SINK=azure needs LOG_ANALYTICS_ENDPOINT and LOG_ANALYTICS_DCR_ID")
        if self.log_analytics_endpoint:
            endpoint = urlsplit(self.log_analytics_endpoint)
            if endpoint.scheme != "https" or not endpoint.netloc:
                raise ValueError("LOG_ANALYTICS_ENDPOINT must be an HTTPS URL")

    @property
    def log_analytics_configured(self) -> bool:
        return bool(self.log_analytics_endpoint and self.log_analytics_dcr_id)

    @property
    def effective_log_sink(self) -> str | None:
        if self.log_sink:
            return self.log_sink
        return "azure" if self.log_analytics_configured else None

    @property
    def api_scope(self) -> str:
        return f"api://{self.backend_client_id}/access_as_user"

    @property
    def secure_cookie(self) -> bool:
        return self.origin.startswith("https://")

    @classmethod
    def from_env(cls) -> "Settings":
        if "APP_ORIGIN" not in os.environ:
            raise ValueError("Missing required environment variable: APP_ORIGIN")
        return cls(
            origin=os.environ["APP_ORIGIN"],
            tenant_id=os.getenv("ENTRA_TENANT_ID", cls.tenant_id),
            frontend_client_id=os.getenv("ENTRA_FRONTEND_CLIENT_ID", cls.frontend_client_id),
            backend_client_id=os.getenv("ENTRA_BACKEND_CLIENT_ID", cls.backend_client_id),
            session_seconds=int(os.getenv("SESSION_SECONDS", "3600")),
            log_analytics_endpoint=os.getenv("LOG_ANALYTICS_ENDPOINT") or None,
            log_analytics_dcr_id=os.getenv("LOG_ANALYTICS_DCR_ID") or None,
            log_analytics_stream_name=os.getenv(
                "LOG_ANALYTICS_STREAM_NAME",
                "Custom-AuditTrail_CL",
            ),
            # MONITOR_WEBHOOK_TOKEN is the cloud-neutral name; the Azure name still works.
            monitor_webhook_token=(os.getenv("MONITOR_WEBHOOK_TOKEN")
                                   or os.getenv("AZURE_MONITOR_WEBHOOK_TOKEN") or None),
            log_sink=os.getenv("LOG_SINK") or None,
            auth_provider=os.getenv("AUTH_PROVIDER", "entra"),
            google_project_id=os.getenv("GOOGLE_PROJECT_ID") or None,
            google_api_key=os.getenv("GOOGLE_API_KEY") or None,
            google_auth_domain=os.getenv("GOOGLE_AUTH_DOMAIN") or None,
        )
