import re
from pydantic import BaseModel, EmailStr, Field, field_validator
from typing import List, Optional, Dict, Any
from datetime import datetime

# --- AUTH SCHEMAS ---
class UserBase(BaseModel):
    email: EmailStr
    full_name: Optional[str] = None
    role: Optional[str] = "SOC Analyst"

class UserCreate(UserBase):
    password: str

    @field_validator('password')
    @classmethod
    def validate_strong_password(cls, v: str) -> str:
        if len(v) < 8:
            raise ValueError("Password must be at least 8 characters long.")
        if not re.search(r'[A-Z]', v):
            raise ValueError("Password must contain at least one uppercase letter (A-Z).")
        if not re.search(r'[a-z]', v):
            raise ValueError("Password must contain at least one lowercase letter (a-z).")
        if not re.search(r'[0-9]', v):
            raise ValueError("Password must contain at least one number (0-9).")
        if not re.search(r'[@$!%*?&^#()\-_\=+[\]{}|;:\'",.<>/]', v):
            raise ValueError("Password must contain at least one special character (e.g. !@#$%^&*).")
        return v

class UserLogin(BaseModel):
    email: EmailStr
    password: str

class UserResponse(UserBase):
    id: int
    is_active: bool
    is_verified: bool
    created_at: datetime

    class Config:
        from_attributes = True

class Token(BaseModel):
    access_token: str
    token_type: str
    user: UserResponse

# --- GMAIL SCHEMAS ---
class GmailAccountResponse(BaseModel):
    id: int
    user_id: int
    email_address: str
    display_name: Optional[str] = None
    profile_picture: Optional[str] = None
    google_account_id: Optional[str] = None
    history_id: Optional[str] = None
    is_active: bool
    last_synced_at: Optional[datetime] = None
    auto_label_enabled: bool
    created_at: datetime

    class Config:
        from_attributes = True

class GmailOAuthURLResponse(BaseModel):
    auth_url: str

# --- EVIDENCE SCHEMAS ---
class DetectionEvidenceResponse(BaseModel):
    id: Optional[int] = None
    stage: str
    rule_id: str = Field(alias="rule_code")
    category: str  # "Trust" or "Risk"
    weight: int
    confidence: int = 95
    evidence: str = Field(alias="description")
    reason: Optional[str] = None
    raw_data: Optional[str] = None

    class Config:
        from_attributes = True
        populate_by_name = True

# --- ATTACHMENT SCHEMAS ---
class AttachmentResponse(BaseModel):
    id: int
    filename: str
    file_size: int
    file_type: str
    sha256: str
    entropy: float
    contains_macros: bool
    mime_mismatch: bool
    is_encrypted_archive: bool
    double_extension: bool
    malware_likelihood: str

    class Config:
        from_attributes = True

# --- HEADER SCHEMAS ---
class HeaderResponse(BaseModel):
    id: int
    spf: Optional[str] = None
    dkim: Optional[str] = None
    dmarc: Optional[str] = None
    arc_status: Optional[str] = None
    auth_results: Optional[str] = None
    return_path_mismatch: bool
    received_chain: Optional[str] = None
    originating_ip: Optional[str] = None
    header_anomalies: Optional[str] = None

    class Config:
        from_attributes = True

# --- URL ANALYSIS SCHEMAS ---
class URLAnalysisResponse(BaseModel):
    id: int
    url: str
    domain: Optional[str] = None
    domain_age_days: Optional[int] = None
    is_https: bool
    whois_info: Optional[str] = None
    suspicious_keywords: bool
    typosquatting_detected: bool
    homoglyph_detected: bool
    google_safe_browsing: str
    virustotal_verdict: str
    verdict: str
    redirect_chain: Optional[str] = None
    is_shortened: bool

    class Config:
        from_attributes = True

# --- IOC SCHEMAS ---
class IOCResponse(BaseModel):
    id: int
    ioc_type: str
    value: str
    verdict: str
    description: Optional[str] = None

    class Config:
        from_attributes = True

# --- EMAIL RESPONSE SCHEMA ---
class EmailBase(BaseModel):
    subject: Optional[str] = None
    sender: Optional[str] = None
    sender_email: Optional[str] = None
    reply_to: Optional[str] = None
    return_path: Optional[str] = None
    date: Optional[str] = None
    message_id: Optional[str] = None
    gmail_message_id: Optional[str] = None

class EmailResponse(EmailBase):
    id: int
    body: Optional[str] = None
    body_html: Optional[str] = None
    client: Optional[str] = None
    encoding: Optional[str] = None
    risk_score: int = Field(alias="score")
    risk_classification: str = Field(alias="classification")
    confidence: Any
    correlation_summary: Optional[str] = None
    summary: Optional[str] = None
    reasoning: Optional[str] = None
    recommendations: Optional[str] = None
    mitre_techniques: Optional[str] = None
    created_at: datetime
    
    trust_factors: List[DetectionEvidenceResponse] = []
    risk_factors: List[DetectionEvidenceResponse] = []
    evidence: List[DetectionEvidenceResponse] = []
    attachments: List[AttachmentResponse] = []
    headers: Optional[HeaderResponse] = None
    url_analyses: List[URLAnalysisResponse] = []
    iocs: List[IOCResponse] = []

    class Config:
        from_attributes = True
        populate_by_name = True

# --- CASE SCHEMAS ---
class CaseNoteCreate(BaseModel):
    note_text: str

class CaseNoteResponse(BaseModel):
    id: int
    note_text: str
    created_at: datetime
    author: UserResponse

    class Config:
        from_attributes = True

class CaseCreate(BaseModel):
    email_id: int
    title: str
    description: Optional[str] = None
    severity: str = "Medium"
    assignee_id: Optional[int] = None

class CaseUpdate(BaseModel):
    title: Optional[str] = None
    description: Optional[str] = None
    status: Optional[str] = None
    severity: Optional[str] = None
    assignee_id: Optional[int] = None

class CaseResponse(BaseModel):
    id: int
    email_id: int
    title: str
    description: Optional[str] = None
    status: str
    severity: str
    created_at: datetime
    updated_at: datetime
    email: EmailResponse
    assignee: Optional[UserResponse] = None
    creator: UserResponse
    notes: List[CaseNoteResponse] = []

    class Config:
        from_attributes = True

# --- DASHBOARD SCHEMAS ---
class MetricOverview(BaseModel):
    total_emails: int
    critical: int
    high_risk: int
    medium_risk: int
    low_risk: int
    safe: int

class DashboardResponse(BaseModel):
    metrics: MetricOverview
    recent_investigations: List[CaseResponse]
    latest_ioc_detections: List[IOCResponse]
    mitre_attack_mapping: List[Dict[str, Any]]
    threat_trends: List[Dict[str, Any]]
    top_senders: List[Dict[str, Any]]
    top_brands: List[Dict[str, Any]]
    activity_feed: List[Dict[str, Any]]
