from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware
from sqlalchemy.orm import Session
from datetime import datetime, timedelta
import random

from app.core.config import settings
from app.core.database import engine, Base, SessionLocal
from app.routers import auth, gmail_oauth, scan, cases, dashboard, reports, search
from app.models import models
from app.core.security import get_password_hash

# Create tables
Base.metadata.create_all(bind=engine)

app = FastAPI(
    title=settings.PROJECT_NAME,
    openapi_url=f"{settings.API_V1_STR}/openapi.json",
    docs_url="/docs"
)

# CORS Middleware
app.add_middleware(
    CORSMiddleware,
    allow_origins=settings.BACKEND_CORS_ORIGINS,
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

# Bind routers
app.include_router(auth.router, prefix=settings.API_V1_STR)
app.include_router(gmail_oauth.router, prefix=settings.API_V1_STR)
app.include_router(scan.router, prefix=settings.API_V1_STR)
app.include_router(cases.router, prefix=settings.API_V1_STR)
app.include_router(dashboard.router, prefix=settings.API_V1_STR)
app.include_router(reports.router, prefix=settings.API_V1_STR)
app.include_router(search.router, prefix=settings.API_V1_STR)

@app.on_event("startup")
def startup_event():
    from app.services.startup_validator import StartupValidator
    StartupValidator.run_audit()
    from app.services.gmail_listener import start_gmail_listener
    start_gmail_listener()

@app.on_event("shutdown")
def shutdown_event():
    from app.services.gmail_listener import stop_gmail_listener
    stop_gmail_listener()

@app.get("/")
def root():
    return {"status": "PhishGuard AI 2.0 Enterprise API is operational", "docs": "/docs"}

# Seed initial data if database is empty
def seed_data():
    db = SessionLocal()
    try:
        user_count = db.query(models.User).count()
        if user_count == 0:
            print("Seeding initial PhishGuard AI 2.0 SOC profiles and enterprise telemetry...")
            # Seed only active administrator, analyst, and lead accounts (no mock emails/cases/incidents)
            admin = models.User(
                email="admin@phishguard.ai",
                hashed_password=get_password_hash("AdminPass123!"),
                full_name="Sarah Connor (Security Director)",
                role="Administrator",
                is_active=True,
                is_verified=True
            )
            analyst = models.User(
                email="analyst@phishguard.ai",
                hashed_password=get_password_hash("AnalystPass123!"),
                full_name="John Doe (Senior SOC Analyst)",
                role="SOC Analyst",
                is_active=True,
                is_verified=True
            )
            lead = models.User(
                email="lead@phishguard.ai",
                hashed_password=get_password_hash("LeadPass123!"),
                full_name="Alex Mercer (Threat Incident Lead)",
                role="Team Lead",
                is_active=True,
                is_verified=True
            )
            db.add_all([admin, analyst, lead])
            db.commit()
            db.refresh(admin)
            db.refresh(analyst)
            
            audit1 = models.AuditLog(user_id=admin.id, action="PhishGuard AI 2.0 System Initialized", target_type="System", target_id=1)
            db.add(audit1)
            db.commit()
            print("Database initialized with default security roles.")
    finally:
        db.close()

seed_data()
