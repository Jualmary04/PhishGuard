from fastapi import APIRouter, Depends, HTTPException, status
from sqlalchemy.orm import Session
from typing import List, Optional
from datetime import datetime
from app.core.database import get_db
from app.models import models
from app.schemas import schemas
from app.routers.auth import get_current_active_user

router = APIRouter(prefix="/cases", tags=["case-management"])

@router.get("", response_model=List[schemas.CaseResponse])
def get_cases(
    status_filter: Optional[str] = None,
    severity_filter: Optional[str] = None,
    assignee_id_filter: Optional[int] = None,
    db: Session = Depends(get_db),
    current_user: models.User = Depends(get_current_active_user)
):
    query = db.query(models.Case)
    if status_filter:
        query = query.filter(models.Case.status == status_filter)
    if severity_filter:
        query = query.filter(models.Case.severity == severity_filter)
    if assignee_id_filter:
        query = query.filter(models.Case.assignee_id == assignee_id_filter)
    return query.order_by(models.Case.updated_at.desc()).all()

@router.post("", response_model=schemas.CaseResponse, status_code=status.HTTP_201_CREATED)
def create_case(
    case_in: schemas.CaseCreate,
    db: Session = Depends(get_db),
    current_user: models.User = Depends(get_current_active_user)
):
    # Verify email exists
    email = db.query(models.Email).filter(models.Email.id == case_in.email_id).first()
    if not email:
        raise HTTPException(status_code=404, detail="Target email not found")
        
    # Check if a case already exists for this email
    existing_case = db.query(models.Case).filter(models.Case.email_id == case_in.email_id).first()
    if existing_case:
        # Re-use or alert
        raise HTTPException(status_code=400, detail="A case already exists for this email threat.")
        
    new_case = models.Case(
        email_id=case_in.email_id,
        title=case_in.title,
        description=case_in.description or f"Investigation request for threat: '{email.subject}'",
        severity=case_in.severity,
        assignee_id=case_in.assignee_id,
        created_by_id=current_user.id,
        status="Open"
    )
    db.add(new_case)
    db.commit()
    db.refresh(new_case)
    
    # Audit log
    audit = models.AuditLog(
        user_id=current_user.id,
        action="Case Opened",
        target_type="Case",
        target_id=new_case.id
    )
    db.add(audit)
    db.commit()
    
    return new_case

@router.get("/{id}", response_model=schemas.CaseResponse)
def get_case_by_id(
    id: int,
    db: Session = Depends(get_db),
    current_user: models.User = Depends(get_current_active_user)
):
    case = db.query(models.Case).filter(models.Case.id == id).first()
    if not case:
        raise HTTPException(status_code=404, detail="Case not found")
    return case

@router.put("/{id}", response_model=schemas.CaseResponse)
def update_case(
    id: int,
    case_up: schemas.CaseUpdate,
    db: Session = Depends(get_db),
    current_user: models.User = Depends(get_current_active_user)
):
    case = db.query(models.Case).filter(models.Case.id == id).first()
    if not case:
        raise HTTPException(status_code=404, detail="Case not found")
        
    if case_up.status is not None:
        case.status = case_up.status
    if case_up.severity is not None:
        case.severity = case_up.severity
    if case_up.assignee_id is not None:
        if case_up.assignee_id == 0:  # Code for unassigned
            case.assignee_id = None
        else:
            # Check assignee exists
            assignee = db.query(models.User).filter(models.User.id == case_up.assignee_id).first()
            if not assignee:
                raise HTTPException(status_code=404, detail="Assigned analyst not found")
            case.assignee_id = case_up.assignee_id
            
    case.updated_at = datetime.utcnow()
    db.commit()
    db.refresh(case)
    
    # Audit log
    audit = models.AuditLog(
        user_id=current_user.id,
        action=f"Case Updated (Status: {case.status}, Severity: {case.severity})",
        target_type="Case",
        target_id=case.id
    )
    db.add(audit)
    db.commit()
    
    return case

@router.post("/{id}/notes", response_model=schemas.CaseNoteResponse)
def add_case_note(
    id: int,
    note_in: schemas.CaseNoteCreate,
    db: Session = Depends(get_db),
    current_user: models.User = Depends(get_current_active_user)
):
    case = db.query(models.Case).filter(models.Case.id == id).first()
    if not case:
        raise HTTPException(status_code=404, detail="Case not found")
        
    new_note = models.CaseNote(
        case_id=case.id,
        author_id=current_user.id,
        note_text=note_in.note_text
    )
    db.add(new_note)
    db.commit()
    db.refresh(new_note)
    
    # Audit log
    audit = models.AuditLog(
        user_id=current_user.id,
        action="Case Note Added",
        target_type="Case",
        target_id=case.id
    )
    db.add(audit)
    db.commit()
    
    return new_note
