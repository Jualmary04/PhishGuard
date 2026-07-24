import re
from typing import Dict, Any, List

CREDENTIAL_HARVEST_KEYWORDS = ["password reset", "verify account", "microsoft login", "mfa", "confirm credentials", "sign-in alert", "security suspension", "authenticate account"]
BEC_KEYWORDS = ["wire transfer", "payroll update", "direct deposit", "gift card", "w2 form", "urgent request", "ceo request", "confidential wire"]
INVOICE_KEYWORDS = ["invoice", "overdue payment", "remittance", "purchase order", "billing statement", "bank receipt"]
URGENCY_KEYWORDS = ["urgent", "action required", "immediate", "suspension in 24 hours", "account terminated", "critical alert"]
MFA_BYPASS_KEYWORDS = ["mfa code", "authenticator prompt", "one-time passcode", "2fa verification", "duo push"]
JOB_SCHOLARSHIP_KEYWORDS = ["job offer", "work from home opportunity", "employment offer", "scholarship grant", "financial aid award", "unclaimed funds"]
CALENDAR_MEETING_KEYWORDS = ["meeting invitation scam", "fake calendar invite", "click link to join meeting", "webinar access code"]

class Stage3ContentAnalyzer:
    @staticmethod
    def analyze(parsed_data: Dict[str, Any]) -> List[Dict[str, Any]]:
        evidences = []
        subject = parsed_data.get("subject", "").lower()
        body = parsed_data.get("body", "").lower()
        search_text = f"{subject} {body}"
        
        # 1. Credential Harvesting Check
        if any(kw in search_text for kw in CREDENTIAL_HARVEST_KEYWORDS):
            evidences.append({
                "stage": "Stage 3: Content",
                "rule_code": "CONTENT_CREDENTIAL_HARVESTING",
                "category": "Risk",
                "weight": 35,
                "confidence": 95,
                "description": "Email content contains credential harvesting / login verification prompts",
                "reason": "Prompts recipient to enter sensitive account credentials on external forms",
                "raw_data": "Matches: password reset / credential verification tactics"
            })
            
        # 2. BEC / Executive / Wire Fraud Check
        if any(kw in search_text for kw in BEC_KEYWORDS):
            evidences.append({
                "stage": "Stage 3: Content",
                "rule_code": "CONTENT_BEC_EXECUTIVE_FRAUD",
                "category": "Risk",
                "weight": 25,
                "confidence": 90,
                "description": "Email content exhibits Business Email Compromise (BEC), wire transfer, or payroll fraud intent",
                "reason": "Simulates executive authority to request unauthorized financial transfer",
                "raw_data": "Matches: wire transfer / payroll / gift card request"
            })

        # 3. Invoice & Financial Scams
        if any(kw in search_text for kw in INVOICE_KEYWORDS):
            evidences.append({
                "stage": "Stage 3: Content",
                "rule_code": "CONTENT_INVOICE_FRAUD",
                "category": "Risk",
                "weight": 20,
                "confidence": 85,
                "description": "Email contains financial invoice or payment demand patterns",
                "reason": "Demands payment for unverified purchase order or invoice",
                "raw_data": "Matches: invoice / remittance keywords"
            })

        # 4. MFA Bypass / Authenticator Abuse
        if any(kw in search_text for kw in MFA_BYPASS_KEYWORDS):
            evidences.append({
                "stage": "Stage 3: Content",
                "rule_code": "CONTENT_MFA_BYPASS_SCAM",
                "category": "Risk",
                "weight": 25,
                "confidence": 90,
                "description": "NLP intent analysis detected MFA push fatigue / passcode bypass scam indicators",
                "reason": "Solicits one-time passcode or authenticator push approval",
                "raw_data": "Matches: 2FA / MFA code request"
            })

        # 5. Job Offer / Financial Aid / Scholarship Scam
        if any(kw in search_text for kw in JOB_SCHOLARSHIP_KEYWORDS):
            evidences.append({
                "stage": "Stage 3: Content",
                "rule_code": "CONTENT_JOB_SCHOLARSHIP_SCAM",
                "category": "Risk",
                "weight": 20,
                "confidence": 85,
                "description": "NLP intent analysis detected unsolicited job offer or financial grant scam",
                "reason": "Offers suspicious work-from-home employment or unverified financial aid",
                "raw_data": "Matches: job offer / scholarship grant"
            })

        # 6. Urgency & Fear Social Engineering
        if any(kw in search_text for kw in URGENCY_KEYWORDS):
            evidences.append({
                "stage": "Stage 3: Content",
                "rule_code": "CONTENT_URGENCY_FEAR",
                "category": "Risk",
                "weight": 15,
                "confidence": 85,
                "description": "Social engineering pressure tactics detected (urgency, account suspension fear)",
                "reason": "Uses artificial time pressure to bypass critical user scrutiny",
                "raw_data": "Matches: urgent action required"
            })

        # 7. Invisible Text / Zero-Width Characters / Hidden HTML
        if "font-size:0" in body or "display:none" in body or "\u200b" in body or "\u200c" in body:
            evidences.append({
                "stage": "Stage 3: Content",
                "rule_code": "CONTENT_INVISIBLE_TEXT_OBFUSCATION",
                "category": "Risk",
                "weight": 20,
                "confidence": 90,
                "description": "HTML obfuscation detected (zero-width spaces or hidden CSS text to bypass filters)",
                "reason": "Hides text from secure email gateways while rendering for recipient",
                "raw_data": "Hidden CSS or Unicode zero-width characters mapped"
            })

        # 8. Base64 payload structure check
        if re.search(r'data:text/html;base64,[A-Za-z0-9+/=]{20,}', body):
            evidences.append({
                "stage": "Stage 3: Content",
                "rule_code": "CONTENT_BASE64_PAYLOAD",
                "category": "Risk",
                "weight": 15,
                "confidence": 85,
                "description": "Embedded Base64 encoded payload discovered in email body",
                "reason": "Encodes HTML content to evade gateway keyword inspection",
                "raw_data": "Base64 data URI schema found"
            })

        return evidences
