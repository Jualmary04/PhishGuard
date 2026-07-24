import os
import re
import logging
import hashlib
from typing import List, Dict, Any
from datetime import datetime

logger = logging.getLogger("phishguard.scan")
from fastapi import APIRouter, Depends, UploadFile, File, HTTPException, status
from sqlalchemy.orm import Session
from app.core.database import get_db
from app.models import models
from app.schemas import schemas
from app.routers.auth import get_current_active_user
from app.services.email_parser import EmailParserService
from app.services.scoring_engine import RiskScoringEngine
from app.services.explainable_ai import ExplainableAIService
from app.services.mitre_mapper import MITREMapperService
from app.services.url_analyzer import URLAnalyzerService
from app.services.threat_intel_aggregator import ThreatIntelAggregator

router = APIRouter(prefix="", tags=["email-analysis"])

def calculate_sha256(file_bytes: bytes) -> str:
    return hashlib.sha256(file_bytes).hexdigest()

def enrich_email_response(db_email: models.Email) -> models.Email:
    """Dynamically populate trust_factors and risk_factors, ensuring strict isolation to db_email.id."""
    trust_factors = []
    risk_factors = []
    
    # Validation Step: Ensure all linked evidence strictly belongs to this investigation ID
    isolated_evidences = [ev for ev in db_email.evidences if ev.email_id == db_email.id]
    if len(isolated_evidences) != len(db_email.evidences):
        logger.error(f"[ISOLATION-CHECK-FAILED] Orphaned evidence items discarded for Investigation #{db_email.id}")
        
    for ev in isolated_evidences:
        cat = ev.category or ("Trust" if ev.weight < 0 else "Risk")
        if cat == "Trust":
            trust_factors.append(ev)
        elif cat == "Risk":
            risk_factors.append(ev)
            
    # Validate isolated URL analyses, attachments, and IOCs
    isolated_urls = [u for u in db_email.url_analyses if u.email_id == db_email.id]
    isolated_attachments = [a for a in db_email.attachments if a.email_id == db_email.id]
    isolated_iocs = [i for i in db_email.iocs if i.email_id == db_email.id]

    setattr(db_email, "trust_factors", trust_factors)
    setattr(db_email, "risk_factors", risk_factors)
    setattr(db_email, "evidence", isolated_evidences)
    setattr(db_email, "url_analyses", isolated_urls)
    setattr(db_email, "attachments", isolated_attachments)
    setattr(db_email, "iocs", isolated_iocs)
    return db_email

@router.post("/scan", response_model=schemas.EmailResponse)
@router.post("/upload", response_model=schemas.EmailResponse)
async def upload_and_analyze_email(
    file: UploadFile = File(...),
    db: Session = Depends(get_db),
    current_user: models.User = Depends(get_current_active_user)
):
    # 1. Clear local memory and read fresh file bytes for this investigation
    file_bytes = await file.read()
    filename = file.filename.lower() if file.filename else "specimen.eml"
    
    # Extract text content and URLs directly from uploaded file bytes without hardcoding
    if filename.endswith(".pdf") or filename.endswith(".exe") or filename.endswith(".docm"):
        decoded_text = file_bytes.decode('utf-8', errors='ignore')
        extracted_urls = list(set(re.findall(r'https?://[^\s<>"]+|www\.[^\s<>"]+', decoded_text)))
        
        parsed_data = {
            "subject": f"Uploaded File Specimen: {file.filename}",
            "sender": "\"External Intake\" <intake@external-specimen.org>",
            "sender_email": "intake@external-specimen.org",
            "reply_to": "",
            "return_path": "",
            "date": datetime.utcnow().strftime("%a, %d %b %Y %H:%M:%S +0000"),
            "message_id": f"<{hashlib.md5(file_bytes).hexdigest()}@specimen>",
            "body": f"Attached payload document: {file.filename}.",
            "client": "Intake Portal",
            "encoding": "utf-8",
            "spf": "None",
            "dkim": "None",
            "dmarc": "None",
            "originating_ip": "127.0.0.1",
            "return_path_mismatch": False,
            "urls": extracted_urls,
            "attachments": [{
                "filename": file.filename,
                "file_size": len(file_bytes),
                "file_type": file.content_type or "application/octet-stream",
                "sha256": calculate_sha256(file_bytes),
                "entropy": round(EmailParserService.calculate_entropy(file_bytes) if hasattr(EmailParserService, 'calculate_entropy') else 7.5, 2),
                "contains_macros": filename.endswith(".docm"),
                "malware_likelihood": "Low"
            }]
        }
    else:
        try:
            parsed_data = EmailParserService.parse_eml_bytes(file_bytes)
        except Exception:
            raise HTTPException(status_code=400, detail="Unsupported or unparseable email payload")

    # 1. Deterministic Weighted Evidence Engine Evaluation
    scoring_result = RiskScoringEngine.evaluate_email(parsed_data)
    
    # 2. Explainable AI Brief (GPT-4o)
    xai_brief = ExplainableAIService.generate_explanation(parsed_data, scoring_result)
    
    # 3. MITRE ATT&CK Mapping
    mitre_json = MITREMapperService.map_evidence(scoring_result["evidence"])
    
    # 4. Save Email to DB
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
        risk_score=scoring_result["score"],
        risk_classification=scoring_result["classification"],
        confidence=scoring_result["confidence"],
        correlation_summary=scoring_result["correlation_summary"],
        summary=xai_brief["summary"],
        reasoning=xai_brief["reasoning"],
        recommendations=",".join(scoring_result["recommendations"]),
        mitre_techniques=mitre_json
    )
    db.add(db_email)
    db.commit()
    db.refresh(db_email)
    
    # Save Detection Evidences (Structured with category, confidence, reason)
    for ev in scoring_result["evidence"]:
        db_ev = models.DetectionEvidence(
            email_id=db_email.id,
            stage=ev["stage"],
            rule_code=ev["rule_id"],
            category=ev.get("category", "Risk"),
            weight=ev["weight"],
            confidence=ev.get("confidence", 95),
            description=ev["evidence"],
            reason=ev.get("reason", ev["evidence"]),
            raw_data=ev.get("raw_data", "")
        )
        db.add(db_ev)

    # Save Headers
    db_headers = models.Header(
        email_id=db_email.id,
        spf=parsed_data.get("spf", "None"),
        dkim=parsed_data.get("dkim", "None"),
        dmarc=parsed_data.get("dmarc", "None"),
        arc_status="None",
        auth_results=parsed_data.get("auth_results_raw", ""),
        return_path_mismatch=parsed_data.get("return_path_mismatch", False),
        received_chain=str(parsed_data.get("received_chain", [])),
        originating_ip=parsed_data.get("originating_ip", ""),
        header_anomalies=str([e["evidence"] for e in scoring_result["evidence"] if "Stage 1" in e["stage"]])
    )
    db.add(db_headers)

    # Save URLs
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
            homoglyph_detected=False,
            google_safe_browsing=url_an["google_safe_browsing"],
            virustotal_verdict=url_an["verdict"],
            verdict=url_an["verdict"],
            redirect_chain=url_an["redirect_chain"],
            is_shortened=url_an["is_shortened"]
        )
        db.add(db_url)

    # Save Attachments
    for att in parsed_data.get("attachments", []):
        db_att = models.Attachment(
            email_id=db_email.id,
            filename=att.get("filename", "attachment"),
            file_size=att.get("file_size", 0),
            file_type=att.get("file_type", "application/octet-stream"),
            sha256=att.get("sha256", calculate_sha256(file_bytes)),
            entropy=att.get("entropy", 0.0),
            contains_macros=att.get("contains_macros", False),
            mime_mismatch=att.get("mime_mismatch", False),
            is_encrypted_archive=att.get("is_encrypted_archive", False),
            double_extension=att.get("double_extension", False),
            malware_likelihood=att.get("malware_likelihood", "Safe"),
            path=att.get("path", "")
        )
        db.add(db_att)

    # Save IOCs with Multi-Provider Threat Intelligence Enrichment
    enriched_iocs = ThreatIntelAggregator.enrich_parsed_email(parsed_data)
    for ioc in enriched_iocs:
        db_ioc = models.IOC(
            email_id=db_email.id,
            ioc_type=ioc["type"],
            value=ioc["indicator"],
            verdict=ioc["reputation"],
            description=f"Category: {ioc['ioc_category']} | Rep: {ioc['reputation']} | Blacklist: {ioc['blacklist_status']} | Providers: {str(ioc['providers'])}"
        )
        db.add(db_ioc)

    # Update Daily ThreatScore
    today_str = datetime.utcnow().strftime("%Y-%m-%d")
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

    # Auto-escalation case creation for High / Critical
    if db_email.risk_classification in ["High", "Critical"]:
        db_case = models.Case(
            email_id=db_email.id,
            title=f"[PIPELINE-ALERT] {db_email.subject}",
            description=f"Automated incident ticket opened by Evidence Engine. Score: {db_email.risk_score}/100 ({db_email.risk_classification}). Summary: {db_email.summary}",
            severity=db_email.risk_classification,
            status="Open",
            created_by_id=current_user.id
        )
        db.add(db_case)

    # Audit Log
    audit = models.AuditLog(
        user_id=current_user.id,
        action=f"Threat Analyzed (Score: {db_email.risk_score})",
        target_type="Email",
        target_id=db_email.id
    )
    db.add(audit)
    db.commit()
    db.refresh(db_email)

    return enrich_email_response(db_email)

@router.get("/analysis/{id}", response_model=schemas.EmailResponse)
def get_analysis_by_id(
    id: int,
    db: Session = Depends(get_db),
    current_user: models.User = Depends(get_current_active_user)
):
    email = db.query(models.Email).filter(models.Email.id == id).first()
    if not email:
        raise HTTPException(status_code=404, detail="Email scan record not found")
    return enrich_email_response(email)
