import pytest
from app.services.scoring_engine import RiskScoringEngine
from app.services.email_parser import EmailParserService

CLEAN_UNIVERSITY_EMAIL = """From: "Dean of Academic Affairs" <dean@harvard.edu>
To: "Student" <student@harvard.edu>
Subject: Academic Calendar & Course Registration Notice
Date: Tue, 21 Jul 2026 10:00:00 +0000
Message-ID: <academic-notice-101@harvard.edu>

Dear Students,
Fall course registration opens next Monday on the university student portal. Please review your degree requirements with your academic advisor.

Best regards,
Office of Academic Affairs
Harvard University
"""

PHISHING_SPEARPHISH_EMAIL = """From: "Microsoft Support" <no-reply@m-secure-login.xyz>
To: "Target User" <user@company.com>
Subject: URGENT: Microsoft 365 Password Reset Required
Date: Tue, 21 Jul 2026 10:05:00 +0000
Message-ID: <phish-alert-999@m-secure-login.xyz>

Your Microsoft 365 password expires in 2 hours. Click http://m-secure-login.xyz/login immediately to verify your credentials.
"""

def test_sequential_investigation_isolation():
    # 1. Parse Phishing Email
    phish_data = EmailParserService.parse_raw_text(PHISHING_SPEARPHISH_EMAIL)
    phish_res = RiskScoringEngine.evaluate_email(phish_data)
    
    # Assert Phishing URL & Threat Indicators Triggered
    phish_urls = phish_data.get("urls", [])
    assert "http://m-secure-login.xyz/login" in phish_urls
    assert phish_res["classification"] in ["High", "Critical"]

    # 2. Parse Clean University Email
    clean_data = EmailParserService.parse_raw_text(CLEAN_UNIVERSITY_EMAIL)
    clean_res = RiskScoringEngine.evaluate_email(clean_data)
    
    # Assert Complete Isolation
    clean_urls = clean_data.get("urls", [])
    assert len(clean_urls) == 0, "Clean email must not contain extracted URLs"
    assert "http://m-secure-login.xyz/login" not in clean_urls, "Phishing URL must NOT leak into clean investigation"
    
    # Verify Clean Email Risk Factors
    clean_risk_rule_ids = [f["rule_id"] for f in clean_res["risk_factors"]]
    assert "INTEL_URL_MATCH" not in clean_risk_rule_ids, "Clean email must not contain Threat Intel URL matches"
    assert "URL_KNOWN_MALICIOUS" not in clean_risk_rule_ids, "Clean email must not contain Malicious URL rules"
    assert clean_res["classification"] == "Safe", f"Clean university email must be classified as Safe, got {clean_res['classification']}"

if __name__ == "__main__":
    pytest.main(["-v", __file__])
