from fastapi import APIRouter, Depends, HTTPException, Query, status
from sqlalchemy.orm import Session
from typing import List, Dict, Any
from app.core.database import get_db
from app.models import models
from app.schemas import schemas
from app.routers.auth import get_current_active_user
from app.services.gmail_oauth_service import GmailOAuthService

router = APIRouter(prefix="/gmail", tags=["gmail-oauth"])

@router.get("/auth-url", response_model=schemas.GmailOAuthURLResponse)
def get_google_oauth_url(current_user: models.User = Depends(get_current_active_user)):
    url = GmailOAuthService.get_auth_url(current_user.id)
    return {"auth_url": url}

@router.get("/callback", response_model=schemas.GmailAccountResponse)
def google_oauth_callback(
    code: str = Query(...),
    state: str = Query(...),
    db: Session = Depends(get_db)
):
    try:
        user_id = int(state)
    except ValueError:
        raise HTTPException(status_code=400, detail="Invalid state parameter")
        
    acc = GmailOAuthService.handle_oauth_callback(db, user_id, code)
    return acc

@router.get("/profile")
def get_gmail_profile(
    db: Session = Depends(get_db),
    current_user: models.User = Depends(get_current_active_user)
):
    """GET /gmail/profile: Retrieve authenticated profile via users.getProfile."""
    return GmailOAuthService.get_profile(db, current_user.id)

@router.get("/messages")
def get_gmail_messages(
    db: Session = Depends(get_db),
    current_user: models.User = Depends(get_current_active_user)
):
    """GET /gmail/messages: List messages via users.messages.list."""
    return GmailOAuthService.list_messages(db, current_user.id)

@router.get("/messages/{id}")
def get_gmail_message_detail(
    id: str,
    db: Session = Depends(get_db),
    current_user: models.User = Depends(get_current_active_user)
):
    """GET /gmail/messages/{id}: Retrieve detailed message via users.messages.get."""
    return GmailOAuthService.get_message_detail(db, current_user.id, id)

@router.post("/sync")
def trigger_gmail_sync(
    db: Session = Depends(get_db),
    current_user: models.User = Depends(get_current_active_user)
):
    """POST /gmail/sync: Trigger real-time inbox synchronization & auto-labeling."""
    return GmailOAuthService.sync_account_emails(db, current_user.id)

@router.get("/history")
def get_gmail_history(
    db: Session = Depends(get_db),
    current_user: models.User = Depends(get_current_active_user)
):
    """GET /gmail/history: Retrieve mailbox history updates via users.history.list."""
    return GmailOAuthService.get_history(db, current_user.id)

@router.get("/labels")
def get_gmail_labels(
    db: Session = Depends(get_db),
    current_user: models.User = Depends(get_current_active_user)
):
    """GET /gmail/labels: List all Gmail labels via users.labels.list."""
    return GmailOAuthService.list_labels(db, current_user.id)

@router.get("/accounts", response_model=List[schemas.GmailAccountResponse])
def get_connected_gmail_accounts(
    db: Session = Depends(get_db),
    current_user: models.User = Depends(get_current_active_user)
):
    return db.query(models.GmailAccount).filter(
        models.GmailAccount.user_id == current_user.id,
        models.GmailAccount.is_active == True
    ).all()

@router.delete("/accounts/{account_id}")
def disconnect_gmail_account(
    account_id: int,
    db: Session = Depends(get_db),
    current_user: models.User = Depends(get_current_active_user)
):
    acc = db.query(models.GmailAccount).filter(
        models.GmailAccount.id == account_id,
        models.GmailAccount.user_id == current_user.id
    ).first()
    if not acc:
        raise HTTPException(status_code=404, detail="Gmail account not found")
        
    acc.is_active = False
    db.commit()
    
    # Audit log
    audit = models.AuditLog(
        user_id=current_user.id,
        action=f"Gmail Account Disconnected ({acc.email_address})",
        target_type="GmailAccount",
        target_id=acc.id
    )
    db.add(audit)
    db.commit()
    
    return {"status": "Disconnected successfully"}
