import re
import urllib.parse
from typing import Dict, Any, List

SUSPICIOUS_KEYWORDS = ["login", "signin", "verify", "secure", "update", "account", "bank", "paypal", "support", "billing", "invoice", "refund"]
SHORTENERS = ["bit.ly", "tinyurl.com", "t.co", "goo.gl", "ow.ly", "is.gd", "buff.ly", "adf.ly"]
BRAND_TYPOS = {
    "microsoft": ["micros0ft", "microsooft", "mycrosoft", "microsoft-support", "login-microsoft"],
    "google": ["g00gle", "googlee", "googel", "drive-google", "google-security"],
    "paypal": ["paypa1", "paypal-update", "paypal-security", "pay-pal"],
    "netflix": ["netf1ix", "netflix-login", "netflixx"],
    "chase": ["chase-bank", "chase-login", "chasee"],
    "amazon": ["amaz0n", "amazon-security", "amzon"]
}

class URLAnalyzerService:
    @staticmethod
    def analyze_url(url: str) -> Dict[str, Any]:
        parsed = urllib.parse.urlparse(url)
        domain = parsed.netloc.lower()
        if ":" in domain:
            domain = domain.split(":")[0]
            
        is_https = parsed.scheme.lower() == "https"
        
        # Check shortening
        is_shortened = domain in SHORTENERS
        
        # Check keywords
        path_query_lower = (parsed.path + parsed.query).lower()
        suspicious_keywords = any(kw in path_query_lower or kw in domain for kw in SUSPICIOUS_KEYWORDS)
        
        # Typosquatting check
        typosquatting = False
        for brand, typos in BRAND_TYPOS.items():
            if domain in typos:
                typosquatting = True
                break
            # Subdomain or domain contains brand names deceptively
            if brand in domain and domain != f"{brand}.com" and not domain.endswith(f".{brand}.com"):
                typosquatting = True
                break
                
        # Simulated domain age and WHOIS
        domain_age = 45 # Default suspicious age
        whois_info = "Registrar: GoDaddy Online Security LLC\nCreated: 2026-05-15\nExpires: 2027-05-15"
        
        if domain.endswith(".edu") or domain.endswith(".gov") or domain.endswith("microsoft.com") or domain.endswith("google.com") or domain.endswith("amazon.com"):
            domain_age = 4250
            whois_info = f"Registrar: MarkMonitor Inc.\nCreated: 1999-05-15\nExpires: 2030-05-15"
            
        # Determine verdict
        verdict = "Safe"
        google_safe_browsing = "Safe"
        
        if typosquatting or is_shortened and suspicious_keywords:
            verdict = "Malicious"
            google_safe_browsing = "Malicious"
        elif suspicious_keywords or not is_https:
            verdict = "Suspicious"
            google_safe_browsing = "Suspicious"
            
        if "phish" in domain or "malicious" in domain or "attacker" in domain:
            verdict = "Malicious"
            google_safe_browsing = "Malicious"
            domain_age = 2
            
        # Redirect chain simulation
        redirect_chain = [url]
        if is_shortened:
            # Simulate a target redirect
            redirect_chain.append(f"https://suspicious-target-page.xyz/login?session={domain}")
            
        return {
            "url": url,
            "domain": domain,
            "domain_age_days": domain_age,
            "is_https": is_https,
            "whois_info": whois_info,
            "suspicious_keywords": suspicious_keywords,
            "typosquatting_detected": typosquatting,
            "google_safe_browsing": google_safe_browsing,
            "verdict": verdict,
            "redirect_chain": str(redirect_chain),
            "is_shortened": is_shortened
        }
        
    @staticmethod
    def analyze_all_urls(urls: List[str]) -> List[Dict[str, Any]]:
        return [URLAnalyzerService.analyze_url(url) for url in urls]
