import os
import json
import logging
from typing import Dict, Any, List
from openai import OpenAI
from app.core.config import settings

logger = logging.getLogger("phishguard")

SYSTEM_PROMPT = """You are a senior SOC analyst AI specializing in email threat detection.
For every uploaded email provided (in JSON format containing subject, sender, headers, and body), you must output a JSON response matching this EXACT schema:

{
  "summary": "Brief summary of the email threat",
  "risk_score": 85,
  "classification": "Phishing",
  "confidence": 97,
  "social_engineering": ["urgency", "authority"],
  "malicious_urls": ["http://malicious-site.com"],
  "suspicious_domains": ["malicious-site.com"],
  "header_anomalies": ["SPF Fail"],
  "iocs": ["malicious-site.com", "file_hash"],
  "mitre_attack": ["T1566.001", "T1204"],
  "recommendations": ["Isolate host", "Reset credentials"]
}

Rules:
1. 'classification' must be one of: "Safe", "Low Risk", "Suspicious", "High Risk", "Critical"
2. 'risk_score' must be an integer between 0 and 100.
3. Be objective. Base findings on standard security telemetry."""

class AIEngineService:
    @staticmethod
    def analyze_email(email_data: Dict[str, Any]) -> Dict[str, Any]:
        """Perform AI email analysis. Falls back to simulated engine if API key is absent."""
        
        # Check if API key is available
        if settings.OPENAI_API_KEY:
            try:
                client = OpenAI(api_key=settings.OPENAI_API_KEY)
                
                # Format request data
                prompt_content = {
                    "subject": email_data.get("subject", ""),
                    "sender": email_data.get("sender", ""),
                    "headers": {k: v for k, v in email_data.get("headers", {}).items() if k in ["received", "authentication-results", "received-spf", "return-path"]},
                    "body": email_data.get("body", "")[:4000] # truncate body to fit limits
                }
                
                response = client.chat.completions.create(
                    model="gpt-4o",
                    messages=[
                        {"role": "system", "content": SYSTEM_PROMPT},
                        {"role": "user", "content": json.dumps(prompt_content)}
                    ],
                    response_format={"type": "json_object"},
                    temperature=0.1
                )
                
                result_text = response.choices[0].message.content
                return json.loads(result_text)
            except Exception as e:
                logger.error(f"OpenAI analysis failed: {str(e)}. Falling back to simulation.")
                # Fallback to simulation on API error
                pass
                
        # Simulated AI engine implementation
        return AIEngineService._simulate_analysis(email_data)
        
    @staticmethod
    def _simulate_analysis(email_data: Dict[str, Any]) -> Dict[str, Any]:
        """Simulate a high-fidelity AI phishing analysis using heuristics."""
        subject = email_data.get("subject", "").lower()
        body = email_data.get("body", "").lower()
        sender = email_data.get("sender", "").lower()
        attachments = email_data.get("attachments", [])
        spf = email_data.get("spf", "None").upper()
        dkim = email_data.get("dkim", "None").upper()
        dmarc = email_data.get("dmarc", "None").upper()
        
        score = 15
        classification = "Safe"
        social_engineering = []
        iocs = []
        mitre_attack = []
        header_anomalies = []
        malicious_urls = []
        suspicious_domains = []
        recommendations = ["Monitor logs for recurring communication from sender."]
        
        # Threat keyword detection
        urgent_keywords = ["urgent", "action required", "immediate", "suspension", "expire", "critical", "security alert"]
        financial_keywords = ["invoice", "payment", "wire transfer", "bank", "purchase", "receipt", "transfer", "salary"]
        cred_keywords = ["password reset", "microsoft login", "verify account", "mfa", "login", "sign-in", "credentials"]
        
        # Social engineering detection
        if any(w in subject or w in body for w in urgent_keywords):
            score += 25
            social_engineering.append("Urgency")
            recommendations.append("Warn user about urgent requests.")
            
        if any(w in subject or w in body for w in financial_keywords):
            score += 20
            social_engineering.append("Financial Incentive / Fraud")
            mitre_attack.append("T1566.002") # Spearphishing Link (often invoice)
            
        if any(w in subject or w in body for w in cred_keywords):
            score += 25
            social_engineering.append("Credential Harvesting")
            mitre_attack.append("T1566.002")
            
        # Sender/Domain check
        if "@" in sender:
            sender_domain = sender.split("@")[-1].rstrip(">").strip()
            # Impersonation simulation
            if any(brand in sender_domain and sender_domain not in [f"{brand}.com", f"mail.{brand}.com", f"info.{brand}.com"] for brand in ["microsoft", "google", "paypal", "netflix", "chase"]):
                score += 30
                social_engineering.append("Brand Impersonation")
                suspicious_domains.append(sender_domain)
                iocs.append(sender_domain)
                header_anomalies.append("Typosquatting Sender Domain")
                mitre_attack.append("T1566") # Spearphishing
        
        # Auth Check
        if spf == "FAIL" or dkim == "FAIL" or dmarc == "FAIL":
            score += 25
            header_anomalies.append(f"Email Auth Failure (SPF:{spf}, DKIM:{dkim}, DMARC:{dmarc})")
            mitre_attack.append("T1566")
            
        if email_data.get("return_path_mismatch", False):
            score += 15
            header_anomalies.append("Return-Path and From Address Mismatch")
            
        # URLs Check
        urls = email_data.get("urls", [])
        for url in urls:
            from app.services.url_analyzer import URLAnalyzerService
            url_res = URLAnalyzerService.analyze_url(url)
            if url_res["verdict"] in ["Suspicious", "Malicious"]:
                score += 20
                if url_res["verdict"] == "Malicious":
                    score += 15
                    malicious_urls.append(url)
                    iocs.append(url)
                    iocs.append(url_res["domain"])
                suspicious_domains.append(url_res["domain"])
                
        # Attachments Check
        for att in attachments:
            likelihood = att.get("malware_likelihood", "Low")
            iocs.append(att.get("sha256", ""))
            iocs.append(att.get("filename", ""))
            
            if likelihood == "Critical":
                score += 50
                mitre_attack.append("T1566.001") # Spearphishing Attachment
                mitre_attack.append("T1204.002") # User Execution: Malicious File
                recommendations.append("Isolate recipient device immediately.")
                recommendations.append("Block attachment hash in endpoint security tool.")
            elif likelihood == "High":
                score += 35
                mitre_attack.append("T1566.001")
                recommendations.append("Perform malware analysis on attachment.")
            elif likelihood == "Medium":
                score += 15
                
        # Cap score between 0 and 100
        score = min(max(score, 0), 100)
        
        # Set classification based on score
        if score <= 20:
            classification = "Safe"
        elif score <= 40:
            classification = "Low Risk"
            recommendations.append("Advise user to flag if details change.")
        elif score <= 60:
            classification = "Suspicious"
            recommendations.append("Analyze links in sandbox environment.")
        elif score <= 80:
            classification = "High Risk"
            recommendations.append("Alert SOC team for priority review.")
            recommendations.append("Block sender address on email gateway.")
        else:
            classification = "Critical"
            recommendations.append("Revoke user active sessions.")
            recommendations.append("Run full endpoint sweep on the target user's machine.")
            
        # Dedup lists
        social_engineering = list(set(social_engineering))
        malicious_urls = list(set(malicious_urls))
        suspicious_domains = list(set(suspicious_domains))
        iocs = list(set([i for i in iocs if i]))
        mitre_attack = list(set(mitre_attack))
        recommendations = list(set(recommendations))
        
        # Default summary
        summary = "No threat indicators detected."
        if score > 80:
            summary = f"Critical threat: Probable phishing attack using {', '.join(social_engineering)} to deliver payload or harvest credentials."
        elif score > 60:
            summary = f"High-risk email: Suspicious indicators including {', '.join(social_engineering)} and weak validation headers."
        elif score > 40:
            summary = f"Suspicious email with atypical parameters; manual check advised."
            
        reasoning = f"Analysis computed based on multiple detection indicators. We detected: {', '.join(social_engineering) if social_engineering else 'None'} tactics, {len(attachments)} attachments, {len(urls)} URLs. Authentication statuses: SPF {spf}, DKIM {dkim}, DMARC {dmarc}."

        return {
            "summary": summary,
            "risk_score": score,
            "classification": classification,
            "confidence": 85 if score > 30 else 95,
            "social_engineering": social_engineering,
            "malicious_urls": malicious_urls,
            "suspicious_domains": suspicious_domains,
            "header_anomalies": header_anomalies,
            "iocs": iocs,
            "mitre_attack": mitre_attack,
            "recommendations": recommendations
        }
