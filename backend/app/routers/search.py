from fastapi import APIRouter, Depends, Query
from sqlalchemy.orm import Session
from typing import List, Dict, Any
from app.core.database import get_db
from app.models import models
from app.schemas import schemas
from app.routers.auth import get_current_active_user

router = APIRouter(prefix="/search", tags=["search"])

@router.get("")
def global_search(
    q: str = Query(..., min_length=1),
    db: Session = Depends(get_db),
    current_user: models.User = Depends(get_current_active_user)
):
    """Global search across Emails, Cases, and IOC databases."""
    term = f"%{q}%"
    
    # 1. Search Emails
    emails = db.query(models.Email).filter(
        (models.Email.subject.like(term)) |
        (models.Email.sender.like(term)) |
        (models.Email.sender_email.like(term)) |
        (models.Email.body.like(term))
    ).limit(20).all()
    
    # 2. Search Cases
    cases = db.query(models.Case).filter(
        (models.Case.title.like(term)) |
        (models.Case.description.like(term)) |
        (models.Case.status.like(term)) |
        (models.Case.severity.like(term))
    ).limit(20).all()
    
    # 3. Search IOCs
    iocs = db.query(models.IOC).filter(
        (models.IOC.value.like(term)) |
        (models.IOC.ioc_type.like(term)) |
        (models.IOC.verdict.like(term))
    ).limit(20).all()
    
    # Return formatted results
    return {
        "query": q,
        "results": {
            "emails": [
                {
                    "id": e.id,
                    "subject": e.subject,
                    "sender": e.sender,
                    "risk_score": e.risk_score,
                    "classification": e.risk_classification,
                    "created_at": e.created_at
                } for e in emails
            ],
            "cases": [
                {
                    "id": c.id,
                    "title": c.title,
                    "severity": c.severity,
                    "status": c.status,
                    "assignee": c.assignee.full_name if c.assignee else "Unassigned",
                    "updated_at": c.updated_at
                } for c in cases
            ],
            "iocs": [
                {
                    "id": i.id,
                    "email_id": i.email_id,
                    "ioc_type": i.ioc_type,
                    "value": i.value,
                    "verdict": i.verdict
                } for i in iocs
            ]
        }
    }
