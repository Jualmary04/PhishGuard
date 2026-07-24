from sqlalchemy import Column, Integer, String, Text, Boolean, Float, DateTime, ForeignKey
from sqlalchemy.orm import relationship
from sqlalchemy.sql import func
from app.core.database import Base

class User(Base):
    __tablename__ = "users"

    id = Column(Integer, primary_key=True, index=True)
    email = Column(String, unique=True, index=True, nullable=False)
    hashed_password = Column(String, nullable=False)
    full_name = Column(String, nullable=True)
    role = Column(String, default="SOC Analyst")
    is_active = Column(Boolean, default=True)
    is_verified = Column(Boolean, default=False)
    created_at = Column(DateTime(timezone=True), server_default=func.now())

    gmail_accounts = relationship("GmailAccount", back_populates="user", cascade="all, delete-orphan")
    assigned_cases = relationship("Case", back_populates="assignee", foreign_keys="Case.assignee_id")
    created_cases = relationship("Case", back_populates="creator", foreign_keys="Case.created_by_id")
    notes = relationship("CaseNote", back_populates="author")
    audit_logs = relationship("AuditLog", back_populates="user")

class GmailAccount(Base):
    __tablename__ = "gmail_accounts"

    id = Column(Integer, primary_key=True, index=True)
    user_id = Column(Integer, ForeignKey("users.id"), nullable=False)
    email_address = Column(String, index=True, nullable=False)
    display_name = Column(String, nullable=True)
    profile_picture = Column(String, nullable=True)
    google_account_id = Column(String, nullable=True)
    history_id = Column(String, nullable=True)
    access_token = Column(Text, nullable=True)
    refresh_token = Column(Text, nullable=True)
    token_expires_at = Column(DateTime(timezone=True), nullable=True)
    is_active = Column(Boolean, default=True)
    last_synced_at = Column(DateTime(timezone=True), nullable=True)
    auto_label_enabled = Column(Boolean, default=True)
    created_at = Column(DateTime(timezone=True), server_default=func.now())

    user = relationship("User", back_populates="gmail_accounts")
    emails = relationship("Email", back_populates="gmail_account")

class Email(Base):
    __tablename__ = "emails"

    id = Column(Integer, primary_key=True, index=True)
    gmail_account_id = Column(Integer, ForeignKey("gmail_accounts.id"), nullable=True)
    subject = Column(String, index=True)
    sender = Column(String)
    sender_email = Column(String, index=True)
    reply_to = Column(String)
    return_path = Column(String)
    date = Column(String)
    message_id = Column(String, index=True)
    gmail_message_id = Column(String, index=True, nullable=True)
    body = Column(Text)
    body_html = Column(Text, nullable=True)
    client = Column(String)
    encoding = Column(String)
    
    risk_score = Column(Integer, default=0)
    risk_classification = Column(String, default="Safe")
    confidence = Column(String, default="High")
    correlation_summary = Column(Text, nullable=True)
    summary = Column(Text)
    reasoning = Column(Text)
    recommendations = Column(Text)
    mitre_techniques = Column(Text, nullable=True)
    
    created_at = Column(DateTime(timezone=True), server_default=func.now())

    gmail_account = relationship("GmailAccount", back_populates="emails")
    evidences = relationship("DetectionEvidence", back_populates="email", cascade="all, delete-orphan")
    attachments = relationship("Attachment", back_populates="email", cascade="all, delete-orphan")
    headers = relationship("Header", uselist=False, back_populates="email", cascade="all, delete-orphan")
    url_analyses = relationship("URLAnalysis", back_populates="email", cascade="all, delete-orphan")
    iocs = relationship("IOC", back_populates="email", cascade="all, delete-orphan")
    cases = relationship("Case", back_populates="email", cascade="all, delete-orphan")
    reports = relationship("Report", back_populates="email", cascade="all, delete-orphan")

class DetectionEvidence(Base):
    __tablename__ = "detection_evidences"

    id = Column(Integer, primary_key=True, index=True)
    email_id = Column(Integer, ForeignKey("emails.id"), nullable=False)
    stage = Column(String, nullable=False)
    rule_code = Column(String, nullable=False)
    category = Column(String, default="Risk")  # "Trust" or "Risk"
    weight = Column(Integer, default=0)
    confidence = Column(Integer, default=90)
    description = Column(String, nullable=False)
    reason = Column(Text, nullable=True)
    raw_data = Column(Text, nullable=True)
    created_at = Column(DateTime(timezone=True), server_default=func.now())

    email = relationship("Email", back_populates="evidences")

class Attachment(Base):
    __tablename__ = "attachments"

    id = Column(Integer, primary_key=True, index=True)
    email_id = Column(Integer, ForeignKey("emails.id"), nullable=False)
    filename = Column(String, nullable=False)
    file_size = Column(Integer)
    file_type = Column(String)
    sha256 = Column(String, index=True)
    entropy = Column(Float, default=0.0)
    contains_macros = Column(Boolean, default=False)
    mime_mismatch = Column(Boolean, default=False)
    is_encrypted_archive = Column(Boolean, default=False)
    double_extension = Column(Boolean, default=False)
    malware_likelihood = Column(String)
    path = Column(String)
    created_at = Column(DateTime(timezone=True), server_default=func.now())

    email = relationship("Email", back_populates="attachments")

class Header(Base):
    __tablename__ = "headers"

    id = Column(Integer, primary_key=True, index=True)
    email_id = Column(Integer, ForeignKey("emails.id"), nullable=False)
    spf = Column(String)
    dkim = Column(String)
    dmarc = Column(String)
    arc_status = Column(String, default="None")
    auth_results = Column(Text)
    return_path_mismatch = Column(Boolean, default=False)
    received_chain = Column(Text)
    originating_ip = Column(String)
    header_anomalies = Column(Text)
    created_at = Column(DateTime(timezone=True), server_default=func.now())

    email = relationship("Email", back_populates="headers")

class URLAnalysis(Base):
    __tablename__ = "url_analyses"

    id = Column(Integer, primary_key=True, index=True)
    email_id = Column(Integer, ForeignKey("emails.id"), nullable=False)
    url = Column(Text, nullable=False)
    domain = Column(String, index=True)
    domain_age_days = Column(Integer, nullable=True)
    is_https = Column(Boolean, default=False)
    whois_info = Column(Text)
    suspicious_keywords = Column(Boolean, default=False)
    typosquatting_detected = Column(Boolean, default=False)
    homoglyph_detected = Column(Boolean, default=False)
    google_safe_browsing = Column(String)
    virustotal_verdict = Column(String, default="Safe")
    verdict = Column(String)
    redirect_chain = Column(Text)
    is_shortened = Column(Boolean, default=False)
    created_at = Column(DateTime(timezone=True), server_default=func.now())

    email = relationship("Email", back_populates="url_analyses")

class IOC(Base):
    __tablename__ = "iocs"

    id = Column(Integer, primary_key=True, index=True)
    email_id = Column(Integer, ForeignKey("emails.id"), nullable=False)
    ioc_type = Column(String, nullable=False)
    value = Column(String, nullable=False, index=True)
    verdict = Column(String, default="Unknown")
    description = Column(String)
    created_at = Column(DateTime(timezone=True), server_default=func.now())

    email = relationship("Email", back_populates="iocs")

class Case(Base):
    __tablename__ = "cases"

    id = Column(Integer, primary_key=True, index=True)
    email_id = Column(Integer, ForeignKey("emails.id"), nullable=False)
    title = Column(String, nullable=False)
    description = Column(Text)
    status = Column(String, default="Open")
    severity = Column(String, default="Medium")
    assignee_id = Column(Integer, ForeignKey("users.id"), nullable=True)
    created_by_id = Column(Integer, ForeignKey("users.id"), nullable=False)
    created_at = Column(DateTime(timezone=True), server_default=func.now())
    updated_at = Column(DateTime(timezone=True), server_default=func.now(), onupdate=func.now())

    email = relationship("Email", back_populates="cases")
    assignee = relationship("User", back_populates="assigned_cases", foreign_keys=[assignee_id])
    creator = relationship("User", back_populates="created_cases", foreign_keys=[created_by_id])
    notes = relationship("CaseNote", back_populates="case", cascade="all, delete-orphan")

class CaseNote(Base):
    __tablename__ = "case_notes"

    id = Column(Integer, primary_key=True, index=True)
    case_id = Column(Integer, ForeignKey("cases.id"), nullable=False)
    author_id = Column(Integer, ForeignKey("users.id"), nullable=False)
    note_text = Column(Text, nullable=False)
    created_at = Column(DateTime(timezone=True), server_default=func.now())

    case = relationship("Case", back_populates="notes")
    author = relationship("User", back_populates="notes")

class ThreatIntelCache(Base):
    __tablename__ = "threat_intel_caches"

    id = Column(Integer, primary_key=True, index=True)
    indicator_type = Column(String, nullable=False)
    indicator_value = Column(String, index=True, nullable=False)
    provider = Column(String, nullable=False)
    result_json = Column(Text, nullable=False)
    created_at = Column(DateTime(timezone=True), server_default=func.now())

class Report(Base):
    __tablename__ = "reports"

    id = Column(Integer, primary_key=True, index=True)
    email_id = Column(Integer, ForeignKey("emails.id"), nullable=False)
    title = Column(String, nullable=False)
    content_json = Column(Text)
    format = Column(String, default="JSON")
    created_by = Column(String)
    created_at = Column(DateTime(timezone=True), server_default=func.now())

    email = relationship("Email", back_populates="reports")

class ThreatScore(Base):
    __tablename__ = "threat_scores"

    id = Column(Integer, primary_key=True, index=True)
    date = Column(String, unique=True, index=True)
    avg_score = Column(Float, default=0.0)
    max_score = Column(Integer, default=0)
    count = Column(Integer, default=0)
    created_at = Column(DateTime(timezone=True), server_default=func.now())

class AuditLog(Base):
    __tablename__ = "audit_logs"

    id = Column(Integer, primary_key=True, index=True)
    user_id = Column(Integer, ForeignKey("users.id"), nullable=True)
    action = Column(String, nullable=False)
    target_type = Column(String)
    target_id = Column(Integer)
    ip_address = Column(String)
    timestamp = Column(DateTime(timezone=True), server_default=func.now())

    user = relationship("User", back_populates="audit_logs")
