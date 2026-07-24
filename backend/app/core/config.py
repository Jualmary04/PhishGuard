import os
from pydantic_settings import BaseSettings
from typing import List

class Settings(BaseSettings):
    PROJECT_NAME: str = "PhishGuard AI 2.0 Enterprise API"
    API_V1_STR: str = "/api/v1"
    
    # JWT & Auth Configurations
    SECRET_KEY: str = os.getenv("JWT_SECRET", "supersecretjwtkeyforphishguardai2026!")
    ALGORITHM: str = "HS256"
    ACCESS_TOKEN_EXPIRE_MINUTES: int = 60 * 24 * 7  # 7 Days
    
    # Database Configuration (SQLite default with Postgres compatibility)
    DATABASE_URL: str = os.getenv("DATABASE_URL", "sqlite:///./phishguard.db")
    
    # OpenAI GPT-4o Configuration (Explainable AI Engine)
    OPENAI_API_KEY: str = os.getenv("OPENAI_API_KEY", "")
    
    # Google OAuth 2.0 Configuration for Gmail Integration
    GOOGLE_CLIENT_ID: str = os.getenv("GOOGLE_CLIENT_ID", "simulated-google-client-id.apps.googleusercontent.com")
    GOOGLE_CLIENT_SECRET: str = os.getenv("GOOGLE_CLIENT_SECRET", "simulated-google-client-secret")
    GOOGLE_REDIRECT_URI: str = os.getenv("GOOGLE_REDIRECT_URI", "http://localhost:5173/auth/gmail/callback")
    
    # Threat Intelligence API Keys (Default to simulated/public feeds when unset)
    VIRUSTOTAL_API_KEY: str = os.getenv("VIRUSTOTAL_API_KEY", "")
    URLHAUS_API_KEY: str = os.getenv("URLHAUS_API_KEY", "")
    ABUSEIPDB_API_KEY: str = os.getenv("ABUSEIPDB_API_KEY", "")
    ALIENVAULT_OTX_KEY: str = os.getenv("ALIENVAULT_OTX_KEY", "")
    
    # Legacy / Direct IMAP Configuration
    GMAIL_IMAP_ENABLED: bool = os.getenv("GMAIL_IMAP_ENABLED", "false").lower() in ("true", "1", "t")
    GMAIL_IMAP_EMAIL: str = os.getenv("GMAIL_IMAP_EMAIL", "")
    GMAIL_IMAP_PASSWORD: str = os.getenv("GMAIL_IMAP_PASSWORD", "")
    GMAIL_IMAP_SERVER: str = os.getenv("GMAIL_IMAP_SERVER", "imap.gmail.com")
    GMAIL_IMAP_PORT: int = int(os.getenv("GMAIL_IMAP_PORT", "993"))
    GMAIL_POLL_INTERVAL_SEC: int = int(os.getenv("GMAIL_POLL_INTERVAL_SEC", "30"))
    
    # CORS Origins
    BACKEND_CORS_ORIGINS: List[str] = [
        "http://localhost:5173",
        "http://localhost:5174",
        "http://localhost:8000",
        "http://127.0.0.1:5173",
        "http://127.0.0.1:5174",
        "http://127.0.0.1:8000",
    ]
    
    # File Triage & Sandbox Config
    UPLOAD_DIR: str = os.path.join(os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__)))), "uploads")
    ATTACHMENT_SANDBOX_DIR: str = os.path.join(UPLOAD_DIR, "sandbox")
    MAX_FILE_SIZE_MB: int = 25

    class Config:
        case_sensitive = True
        env_file = ".env"
        extra = "ignore"

settings = Settings()

# Ensure directories exist
os.makedirs(settings.UPLOAD_DIR, exist_ok=True)
os.makedirs(settings.ATTACHMENT_SANDBOX_DIR, exist_ok=True)
