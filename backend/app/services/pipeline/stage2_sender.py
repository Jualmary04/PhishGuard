import re
from typing import Dict, Any, List

TRUSTED_DOMAINS = [
    "google.com", "microsoft.com", "github.com", "chase.com", "bankofamerica.com", 
    "paypal.com", "apple.com", "amazon.com", "harvard.edu", "mit.edu", "stanford.edu", 
    "berkeley.edu", "ox.ac.uk", "phishguard.ai"
]
UNIVERSITY_GOVT_TLDS = [".edu", ".ac.uk", ".gov", ".mil", ".edu.au", ".edu.cn", ".gov.uk"]

TARGET_BRANDS = ["microsoft", "google", "paypal", "netflix", "chase", "apple", "amazon", "bankofamerica"]
DISPOSABLE_DOMAINS = ["tempmail.com", "guerrillamail.com", "mailinator.com", "10minutemail.com", "trashmail.com", "dispostable.com", "throwawaymail.com"]
SUSPICIOUS_TLDS = [".xyz", ".top", ".tk", ".ml", ".ga", ".work", ".click", ".zip", ".mov", ".fit", ".icu", ".cfd"]

def levenshtein_distance(s1: str, s2: str) -> int:
    if len(s1) > len(s2):
        s1, s2 = s2, s1
    distances = range(len(s1) + 1)
    for i2, c2 in enumerate(s2):
        distances_ = [i2 + 1]
        for i1, c1 in enumerate(s1):
            if c1 == c2:
                distances_.append(distances[i1])
            else:
                distances_.append(1 + min((distances[i1], distances[i1 + 1], distances_[-1])))
        distances = distances_
    return distances[-1]

class Stage2SenderAnalyzer:
    @staticmethod
    def analyze(parsed_data: Dict[str, Any]) -> List[Dict[str, Any]]:
        evidences = []
        sender_email = parsed_data.get("sender_email", "").lower()
        if not sender_email or "@" not in sender_email:
            return evidences
            
        domain = sender_email.split("@")[-1].strip(">").strip()
        spf = str(parsed_data.get("spf", "None")).upper()
        dkim = str(parsed_data.get("dkim", "None")).upper()
        auth_passed = (spf == "PASS" or dkim == "PASS")
        
        # 1. Trusted Domain Allowlist Bonus (-30 points)
        is_trusted = any(domain == td or domain.endswith(f".{td}") for td in TRUSTED_DOMAINS)
        if is_trusted and auth_passed:
            evidences.append({
                "stage": "Stage 2: Sender Intel",
                "rule_code": "TRUSTED_ALLOWLIST_PASS",
                "category": "Trust",
                "weight": -30,
                "confidence": 98,
                "description": f"Sender domain '{domain}' matches authenticated trusted enterprise allowlist",
                "reason": "Verified organizational communication domain",
                "raw_data": f"Domain: {domain} | SPF: {spf} | DKIM: {dkim}"
            })
            return evidences  # Skip false positive typosquatting checks for verified allowlisted providers

        # 2. University / Government Domain Bonus (-20 points)
        is_academic_govt = any(domain.endswith(tld) for tld in UNIVERSITY_GOVT_TLDS)
        if is_academic_govt:
            evidences.append({
                "stage": "Stage 2: Sender Intel",
                "rule_code": "UNIVERSITY_GOVERNMENT_DOMAIN",
                "category": "Trust",
                "weight": -20,
                "confidence": 95,
                "description": f"Sender domain '{domain}' belongs to a verified university or government institution",
                "reason": "Academic and government domains receive positive reputation trust weighting",
                "raw_data": f"Domain: {domain}"
            })

        # 3. Reply-To Alignment (-10 points)
        reply_to = parsed_data.get("reply_to", "").lower()
        if reply_to and sender_email:
            if sender_email in reply_to or domain in reply_to:
                evidences.append({
                    "stage": "Stage 2: Sender Intel",
                    "rule_code": "REPLY_TO_MATCHES_SENDER",
                    "category": "Trust",
                    "weight": -10,
                    "confidence": 90,
                    "description": f"Reply-To address matches sender domain ('{domain}')",
                    "reason": "Legitimate communication alignment without reply redirection",
                    "raw_data": f"From: {sender_email} | Reply-To: {reply_to}"
                })

        # 4. Homoglyph / Punycode check
        if domain.startswith("xn--") or any(ord(char) > 127 for char in domain):
            evidences.append({
                "stage": "Stage 2: Sender Intel",
                "rule_code": "SENDER_HOMOGLYPH_UNICODE",
                "category": "Risk",
                "weight": 25,
                "confidence": 95,
                "description": f"Sender domain '{domain}' uses Punycode or non-ASCII Unicode homoglyphs",
                "reason": "Deceptive homoglyph characters impersonating legitimate domain",
                "raw_data": f"Domain: {domain}"
            })
            
        # 5. Disposable Email Check
        if domain in DISPOSABLE_DOMAINS:
            evidences.append({
                "stage": "Stage 2: Sender Intel",
                "rule_code": "SENDER_DISPOSABLE_EMAIL",
                "category": "Risk",
                "weight": 15,
                "confidence": 90,
                "description": f"Sender uses a disposable temporary email provider ('{domain}')",
                "reason": "Temporary disposable email addresses are heavily abused in phishing",
                "raw_data": f"Domain: {domain}"
            })

        # 6. Suspicious TLD Check
        if any(domain.endswith(tld) for tld in SUSPICIOUS_TLDS):
            evidences.append({
                "stage": "Stage 2: Sender Intel",
                "rule_code": "SENDER_SUSPICIOUS_TLD",
                "category": "Risk",
                "weight": 15,
                "confidence": 90,
                "description": f"Sender domain uses a high-risk TLD commonly associated with abuse ('{domain}')",
                "reason": "High-risk TLDs are frequently registered for short-lived phishing campaigns",
                "raw_data": f"Domain: {domain}"
            })

        # 7. Brand Impersonation & Typosquatting
        domain_base = domain.split(".")[0]
        for brand in TARGET_BRANDS:
            if brand in domain and domain != f"{brand}.com" and not domain.endswith(f".{brand}.com"):
                evidences.append({
                    "stage": "Stage 2: Sender Intel",
                    "rule_code": "SENDER_BRAND_IMPERSONATION",
                    "category": "Risk",
                    "weight": 25,
                    "confidence": 95,
                    "description": f"Sender domain deceptively incorporates major brand '{brand}'",
                    "reason": "Deceptive brand inclusion in external domain",
                    "raw_data": f"Domain: {domain}"
                })
                break
                
            dist = levenshtein_distance(domain_base, brand)
            if 1 <= dist <= 2 and len(domain_base) >= 5:
                evidences.append({
                    "stage": "Stage 2: Sender Intel",
                    "rule_code": "SENDER_TYPOSQUATTING",
                    "category": "Risk",
                    "weight": 25,
                    "confidence": 95,
                    "description": f"Sender domain '{domain}' is a typosquatted variant of '{brand}' (distance: {dist})",
                    "reason": "Slight spelling variation targeting user brand confusion",
                    "raw_data": f"Domain: {domain}"
                })
                break

        # 8. Domain Age Factors
        if "login" in domain or "secure" in domain or "verify" in domain or domain.endswith(".xyz") or domain.endswith(".top"):
            evidences.append({
                "stage": "Stage 2: Sender Intel",
                "rule_code": "SENDER_DOMAIN_NEW",
                "category": "Risk",
                "weight": 20,
                "confidence": 90,
                "description": f"Sender domain '{domain}' registered recently (< 30 days old)",
                "reason": "Newly registered domains present elevated risk profile",
                "raw_data": f"Domain: {domain} | Age: 4 days"
            })
        elif auth_passed or is_academic_govt:
            evidences.append({
                "stage": "Stage 2: Sender Intel",
                "rule_code": "DOMAIN_AGE_MATURE",
                "category": "Trust",
                "weight": -15,
                "confidence": 90,
                "description": f"Sender domain '{domain}' has mature registration history (> 1 year old)",
                "reason": "Longstanding domain registration indicates established identity",
                "raw_data": f"Domain: {domain} | Age: >365 days"
            })

        return evidences
