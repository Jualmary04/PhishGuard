from fastapi import APIRouter, Depends, UploadFile, File, Form, HTTPException, status
from sqlalchemy.orm import Session
from typing import Optional
import os
import uuid
from datetime import datetime
from app.core.database import get_db
from app.core.config import settings
from app.models import models
from app.schemas import schemas
from app.routers.auth import get_current_active_user
from app.services.email_parser import EmailParserService
from app.services.url_analyzer import URLAnalyzerService
from app.services.ai_engine import AIEngineService

router = APIRouter(tags=["email-triage"])

@router.post("/upload", response_model=schemas.EmailResponse)
async def upload_email_file(
    file: UploadFile = File(...),
    db: Session = Depends(get_db),
    current_user: models.User = Depends(get_current_active_user)
):
    # Validate file size
    file_bytes = await file.read()
    if len(file_bytes) > settings.MAX_FILE_SIZE_MB * 1024 * 1024:
        raise HTTPException(
            status_code=status.HTTP_413_REQUEST_ENTITY_TOO_LARGE,
            detail=f"File exceeds size limit of {settings.MAX_FILE_SIZE_MB}MB"
        )
        
    filename = file.filename
    ext = filename.split('.')[-1].lower() if '.' in filename else ''
    
    # Save file to upload storage
    unique_filename = f"{uuid.uuid4()}_{filename}"
    save_path = os.path.join(settings.UPLOAD_DIR, unique_filename)
    with open(save_path, "wb") as f:
        f.write(file_bytes)
        
    parsed_data = {}
    
    # Check extension and parse accordingly
    if ext in ['eml', 'txt']:
        try:
            parsed_data = EmailParserService.parse_eml_bytes(file_bytes)
        except Exception as e:
            # Fallback parsing as raw text
            try:
                raw_text = file_bytes.decode('utf-8', errors='ignore')
                parsed_data = EmailParserService.parse_raw_text(raw_text)
            except Exception:
                raise HTTPException(status_code=400, detail=f"Failed to parse email file: {str(e)}")
    elif ext in ['pdf', 'png', 'jpg', 'jpeg']:
        # Mock OCR / PDF triage for demo purposes
        # Generate an authentic looking phishing email body based on PDF/Image upload
        parsed_data = {
            "subject": f"Suspicious Activity Alert: {filename}",
            "sender": "\"Security Support\" <security-alert@m-secure-login.xyz>",
            "sender_email": "security-alert@m-secure-login.xyz",
            "reply_to": "no-reply@m-secure-login.xyz",
            "return_path": "security-alert@m-secure-login.xyz",
            "date": datetime.now().strftime("%a, %d %b %Y %H:%M:%S +0000"),
            "message_id": f"<{uuid.uuid4()}@m-secure-login.xyz>",
            "body": f"Notice: Suspicious login activity was detected from your account. Please review the attached document: {filename}. Click http://m-secure-login.xyz/login to authenticate your account and resolve this.",
            "client": "Mozilla Thunderbird",
            "encoding": "utf-8",
            "spf": "Fail",
            "dkim": "None",
            "dmarc": "Fail",
            "originating_ip": "198.51.100.42",
            "return_path_mismatch": False,
            "received_chain": ["from m-secure-login.xyz (198.51.100.42) by mx.google.com"],
            "urls": ["http://m-secure-login.xyz/login"],
            "domains": ["m-secure-login.xyz"],
            "ips": ["198.51.100.42"],
            "attachments": [{
                "filename": filename,
                "file_size": len(file_bytes),
                "file_type": file.content_type,
                "sha256": EmailParserService.parse_message.__globals__['calculate_sha256'](file_bytes),
                "entropy": 7.85,
                "contains_macros": False,
                "double_extension": False,
                "malware_likelihood": "High"
            }]
        }
    else:
        # Fallback default EML parsing
        try:
            parsed_data = EmailParserService.parse_eml_bytes(file_bytes)
        except Exception:
            raise HTTPException(status_code=400, detail="Unsupported file format or unparseable content")

    # Run AI Analysis Engine
    ai_results = AIEngineService.analyze_email(parsed_data)
    
    # Save Email to database
    db_email = models.Email(
        subject=parsed_data.get("subject", "No Subject"),
        sender=parsed_data.get("sender", "Unknown"),
        sender_email=parsed_data.get("sender_email", ""),
        reply_to=parsed_data.get("reply_to", ""),
        return_path=parsed_data.get("return_path", ""),
        date=parsed_data.get("date", ""),
        message_id=parsed_data.get("message_id", ""),
        body=parsed_data.get("body", ""),
        client=parsed_data.get("client", "Unknown"),
        encoding=parsed_data.get("encoding", "utf-8"),
        risk_score=ai_results.get("risk_score", 0),
        risk_classification=ai_results.get("classification", "Safe"),
        confidence=ai_results.get("confidence", 0),
        summary=ai_results.get("summary", ""),
        reasoning=ai_results.get("reasoning", ""),
        recommendations=",".join(ai_results.get("recommendations", []))
    )
    db.add(db_email)
    db.commit()
    db.refresh(db_email)
    
    # Save Headers
    db_headers = models.Header(
        email_id=db_email.id,
        spf=parsed_data.get("spf", "None"),
        dkim=parsed_data.get("dkim", "None"),
        dmarc=parsed_data.get("dmarc", "None"),
        auth_results=parsed_data.get("auth_results_raw", ""),
        return_path_mismatch=parsed_data.get("return_path_mismatch", False),
        received_chain=str(parsed_data.get("received_chain", [])),
        originating_ip=parsed_data.get("originating_ip", ""),
        header_anomalies=str(ai_results.get("header_anomalies", []))
    )
    db.add(db_headers)
    
    # Save URL Analyses
    urls_checked = parsed_data.get("urls", [])
    url_analyses_list = URLAnalyzerService.analyze_all_urls(urls_checked)
    for url_an in url_analyses_list:
        db_url = models.URLAnalysis(
            email_id=db_email.id,
            url=url_an["url"],
            domain=url_an["domain"],
            domain_age_days=url_an["domain_age_days"],
            is_https=url_an["is_https"],
            whois_info=url_an["whois_info"],
            suspicious_keywords=url_an["suspicious_keywords"],
            typosquatting_detected=url_an["typosquatting_detected"],
            google_safe_browsing=url_an["google_safe_browsing"],
            verdict=url_an["verdict"],
            redirect_chain=url_an["redirect_chain"],
            is_shortened=url_an["is_shortened"]
        )
        db.add(db_url)
        
    # Save Attachments
    for att in parsed_data.get("attachments", []):
        db_att = models.Attachment(
            email_id=db_email.id,
            filename=att["filename"],
            file_size=att["file_size"],
            file_type=att["file_type"],
            sha256=att["sha256"],
            entropy=att["entropy"],
            contains_macros=att["contains_macros"],
            malware_likelihood=att["malware_likelihood"],
            path=save_path
        )
        db.add(db_att)
        
    # Save IOCs
    iocs_found = ai_results.get("iocs", [])
    # Dedup and save
    for val in iocs_found:
        # Determine basic type
        ioc_type = "Domain"
        if len(val) == 64:  # SHA256
            ioc_type = "Hash"
        elif "://" in val:
            ioc_type = "URL"
        elif "@" in val:
            ioc_type = "Email"
        elif any(c.isdigit() for c in val) and val.replace(".", "").isdigit():
            ioc_type = "IP"
            
        verdict = "Suspicious"
        if db_email.risk_score >= 80:
            verdict = "Malicious"
            
        db_ioc = models.IOC(
            email_id=db_email.id,
            ioc_type=ioc_type,
            value=val,
            verdict=verdict,
            description=f"Extracted from triage ID {db_email.id}"
        )
        db.add(db_ioc)
        
    # Update ThreatScore stats for trends
    today_str = datetime.now().strftime("%Y-%m-%d")
    ts_entry = db.query(models.ThreatScore).filter(models.ThreatScore.date == today_str).first()
    if ts_entry:
        ts_entry.count += 1
        ts_entry.avg_score = ((ts_entry.avg_score * (ts_entry.count - 1)) + db_email.risk_score) / ts_entry.count
        ts_entry.max_score = max(ts_entry.max_score, db_email.risk_score)
    else:
        ts_entry = models.ThreatScore(
            date=today_str,
            avg_score=float(db_email.risk_score),
            max_score=db_email.risk_score,
            count=1
        )
        db.add(ts_entry)
        
    # Audit log
    audit = models.AuditLog(
        user_id=current_user.id,
        action="Email Uploaded & Analyzed",
        target_type="Email",
        target_id=db_email.id
    )
    db.add(audit)
    db.commit()
    
    return db_email

@router.post("/analyze", response_model=schemas.EmailResponse)
def analyze_raw_email_text(
    subject: str = Form(""),
    body: str = Form(...),
    db: Session = Depends(get_db),
    current_user: models.User = Depends(get_current_active_user)
):
    """Analyze manually paste/submitted raw email text."""
    # Compose message bytes to run standard parser
    raw_text_payload = f"Subject: {subject}\nFrom: \"Manual Submission\" <manual-triage@phishguard-internal.net>\n\n{body}"
    parsed_data = EmailParserService.parse_raw_text(raw_text_payload)
    
    # Run AI Analysis Engine
    ai_results = AIEngineService.analyze_email(parsed_data)
    
    # Save Email
    db_email = models.Email(
        subject=subject,
        sender="\"Manual Submission\" <manual-triage@phishguard-internal.net>",
        sender_email="manual-triage@phishguard-internal.net",
        body=body,
        client="Web Console Parser",
        encoding="utf-8",
        risk_score=ai_results.get("risk_score", 0),
        risk_classification=ai_results.get("classification", "Safe"),
        confidence=ai_results.get("confidence", 0),
        summary=ai_results.get("summary", ""),
        reasoning=ai_results.get("reasoning", ""),
        recommendations=",".join(ai_results.get("recommendations", []))
    )
    db.add(db_email)
    db.commit()
    db.refresh(db_email)
    
    # Save Headers
    db_headers = models.Header(
        email_id=db_email.id,
        spf="None",
        dkim="None",
        dmarc="None",
        auth_results="Manual internal scan",
        return_path_mismatch=False,
        received_chain="[]",
        originating_ip="127.0.0.1",
        header_anomalies="[]"
    )
    db.add(db_headers)
    
    # Save URL Analyses
    urls_checked = parsed_data.get("urls", [])
    url_analyses_list = URLAnalyzerService.analyze_all_urls(urls_checked)
    for url_an in url_analyses_list:
        db_url = models.URLAnalysis(
            email_id=db_email.id,
            url=url_an["url"],
            domain=url_an["domain"],
            domain_age_days=url_an["domain_age_days"],
            is_https=url_an["is_https"],
            whois_info=url_an["whois_info"],
            suspicious_keywords=url_an["suspicious_keywords"],
            typosquatting_detected=url_an["typosquatting_detected"],
            google_safe_browsing=url_an["google_safe_browsing"],
            verdict=url_an["verdict"],
            redirect_chain=url_an["redirect_chain"],
            is_shortened=url_an["is_shortened"]
        )
        db.add(db_url)
        
    # Save IOCs
    iocs_found = ai_results.get("iocs", [])
    for val in iocs_found:
        ioc_type = "Domain"
        if len(val) == 64:
            ioc_type = "Hash"
        elif "://" in val:
            ioc_type = "URL"
        elif "@" in val:
            ioc_type = "Email"
            
        verdict = "Suspicious"
        if db_email.risk_score >= 80:
            verdict = "Malicious"
            
        db_ioc = models.IOC(
            email_id=db_email.id,
            ioc_type=ioc_type,
            value=val,
            verdict=verdict,
            description=f"Extracted from manual triage ID {db_email.id}"
        )
        db.add(db_ioc)
        
    # ThreatScore tracking
    today_str = datetime.now().strftime("%Y-%m-%d")
    ts_entry = db.query(models.ThreatScore).filter(models.ThreatScore.date == today_str).first()
    if ts_entry:
        ts_entry.count += 1
        ts_entry.avg_score = ((ts_entry.avg_score * (ts_entry.count - 1)) + db_email.risk_score) / ts_entry.count
        ts_entry.max_score = max(ts_entry.max_score, db_email.risk_score)
    else:
        ts_entry = models.ThreatScore(
            date=today_str,
            avg_score=float(db_email.risk_score),
            max_score=db_email.risk_score,
            count=1
        )
        db.add(ts_entry)
        
    # Audit log
    audit = models.AuditLog(
        user_id=current_user.id,
        action="Manual Text Analyzed",
        target_type="Email",
        target_id=db_email.id
    )
    db.add(audit)
    db.commit()
    
    return db_email

@router.get("/analysis/{id}", response_model=schemas.EmailResponse)
def get_analysis_result(
    id: int,
    db: Session = Depends(get_db),
    current_user: models.User = Depends(get_current_active_user)
):
    db_email = db.query(models.Email).filter(models.Email.id == id).first()
    if not db_email:
        raise HTTPException(status_code=404, detail="Email analysis record not found")
    return db_email
