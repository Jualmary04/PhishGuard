from fastapi import APIRouter, Depends
from sqlalchemy.orm import Session
from sqlalchemy import func
from typing import List, Dict, Any
from datetime import datetime, timedelta
from app.core.database import get_db
from app.models import models
from app.schemas import schemas
from app.routers.auth import get_current_active_user

from app.services.evaluation_suite import EvaluationSuiteService

router = APIRouter(prefix="/dashboard", tags=["dashboard"])

@router.get("/evaluation")
def get_benchmark_evaluation(
    current_user: models.User = Depends(get_current_active_user)
):
    return EvaluationSuiteService.run_benchmark()

@router.get("", response_model=schemas.DashboardResponse)
def get_enterprise_dashboard_metrics(
    db: Session = Depends(get_db),
    current_user: models.User = Depends(get_current_active_user)
):
    # Metrics
    total_emails = db.query(models.Email).count()
    critical = db.query(models.Email).filter(models.Email.risk_classification == "Critical").count()
    high_risk = db.query(models.Email).filter(models.Email.risk_classification == "High").count()
    medium_risk = db.query(models.Email).filter(models.Email.risk_classification == "Medium").count()
    low_risk = db.query(models.Email).filter(models.Email.risk_classification == "Low").count()
    safe = db.query(models.Email).filter(models.Email.risk_classification == "Safe").count()
    
    # Recent cases
    recent_cases = db.query(models.Case).order_by(models.Case.updated_at.desc()).limit(6).all()
    
    # Latest IOC Detections
    latest_iocs = db.query(models.IOC).order_by(models.IOC.created_at.desc()).limit(8).all()
    
    # MITRE ATT&CK Heatmap Coverage
    mitre_counts = {"T1566": 0, "T1566.001": 0, "T1566.002": 0, "T1566.003": 0, "T1204.001": 0, "T1204.002": 0, "T1059": 0}
    emails = db.query(models.Email).all()
    for em in emails:
        if em.mitre_techniques:
            try:
                techs = json.loads(em.mitre_techniques)
                for t in techs:
                    tid = t.get("technique_id")
                    if tid in mitre_counts:
                        mitre_counts[tid] += 1
            except Exception:
                pass
                
    mitre_mapping = [
        {"technique": tid, "name": get_mitre_name(tid), "count": count}
        for tid, count in mitre_counts.items()
    ]
    
    # Threat trends (last 7 days)
    threat_trends = []
    for i in range(6, -1, -1):
        target_date = (datetime.utcnow() - timedelta(days=i)).strftime("%Y-%m-%d")
        score_rec = db.query(models.ThreatScore).filter(models.ThreatScore.date == target_date).first()
        if score_rec:
            threat_trends.append({
                "date": score_rec.date,
                "avg_score": round(score_rec.avg_score, 1),
                "count": score_rec.count
            })
        else:
            threat_trends.append({"date": target_date, "avg_score": 0.0, "count": 0})
            
    # Top Sender Domains
    top_senders_query = db.query(
        models.Email.sender_email, 
        func.count(models.Email.id).label("count")
    ).filter(models.Email.sender_email != "").group_by(models.Email.sender_email).order_by(func.count(models.Email.id).desc()).limit(5).all()
    
    top_senders = [{"domain": s[0].split("@")[-1] if "@" in s[0] else s[0], "count": s[1]} for s in top_senders_query]
    
    # Top Targeted Brands
    brand_counts = {"Microsoft": 0, "Google": 0, "PayPal": 0, "Netflix": 0, "Chase": 0, "Apple": 0, "Amazon": 0}
    for em in emails:
        text = f"{em.subject} {em.body}".lower()
        for brand in brand_counts.keys():
            if brand.lower() in text:
                brand_counts[brand] += 1
                
    top_brands = sorted([{"brand": b, "count": c} for b, c in brand_counts.items() if c > 0], key=lambda x: x["count"], reverse=True)[:5]
    
    # Activity feed
    logs = db.query(models.AuditLog).order_by(models.AuditLog.timestamp.desc()).limit(10).all()
    activity_feed = [
        {
            "id": log.id,
            "user": log.user.full_name or log.user.email if log.user else "System Daemon",
            "action": log.action,
            "target": f"{log.target_type} #{log.target_id}" if log.target_type else "",
            "timestamp": log.timestamp.strftime("%Y-%m-%d %H:%M:%S")
        }
        for log in logs
    ]

    return {
        "metrics": {
            "total_emails": total_emails,
            "critical": critical,
            "high_risk": high_risk,
            "medium_risk": medium_risk,
            "low_risk": low_risk,
            "safe": safe
        },
        "recent_investigations": recent_cases,
        "latest_ioc_detections": latest_iocs,
        "mitre_attack_mapping": mitre_mapping,
        "threat_trends": threat_trends,
        "top_senders": top_senders,
        "top_brands": top_brands,
        "activity_feed": activity_feed
    }

def get_mitre_name(tid: str) -> str:
    mapping = {
        "T1566": "Phishing",
        "T1566.001": "Spearphishing Attachment",
        "T1566.002": "Spearphishing Link",
        "T1566.003": "Spearphishing via Service",
        "T1204.001": "User Execution: Malicious Link",
        "T1204.002": "User Execution: Malicious File",
        "T1059": "Command & Scripting Interpreter"
    }
    return mapping.get(tid, "Unknown Technique")
