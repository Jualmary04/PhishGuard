from fastapi import APIRouter, Depends, HTTPException, Query, status
from fastapi.responses import StreamingResponse
from sqlalchemy.orm import Session
from io import BytesIO
from app.core.database import get_db
from app.models import models
from app.routers.auth import get_current_active_user
from app.services.report_generator import ReportGeneratorService

router = APIRouter(prefix="/reports", tags=["reports"])

@router.get("/{email_id}")
def export_email_report(
    email_id: int,
    format: str = Query("pdf", pattern="^(pdf|json|csv)$"),
    db: Session = Depends(get_db),
    current_user: models.User = Depends(get_current_active_user)
):
    email = db.query(models.Email).filter(models.Email.id == email_id).first()
    if not email:
        raise HTTPException(status_code=404, detail="Email record not found")
        
    case = db.query(models.Case).filter(models.Case.email_id == email_id).first()
    
    # Save Report generation to database audit log
    audit = models.AuditLog(
        user_id=current_user.id,
        action=f"Report Exported (Format: {format.upper()})",
        target_type="Email",
        target_id=email_id
    )
    db.add(audit)
    db.commit()

    if format == "json":
        json_content = ReportGeneratorService.generate_json_report(email, case)
        return StreamingResponse(
            BytesIO(json_content.encode("utf-8")),
            media_type="application/json",
            headers={"Content-Disposition": f"attachment; filename=phishguard_report_{email_id}.json"}
        )
        
    elif format == "csv":
        csv_content = ReportGeneratorService.generate_iocs_csv(email.iocs)
        return StreamingResponse(
            BytesIO(csv_content.encode("utf-8")),
            media_type="text/csv",
            headers={"Content-Disposition": f"attachment; filename=phishguard_iocs_{email_id}.csv"}
        )
        
    else:  # PDF
        pdf_bytes = ReportGeneratorService.generate_pdf_report(email, case)
        return StreamingResponse(
            BytesIO(pdf_bytes),
            media_type="application/pdf",
            headers={"Content-Disposition": f"attachment; filename=phishguard_report_{email_id}.pdf"}
        )
