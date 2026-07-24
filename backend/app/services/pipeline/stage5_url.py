import urllib.parse
from typing import Dict, Any, List
from app.services.url_analyzer import URLAnalyzerService

class Stage5URLAnalyzer:
    @staticmethod
    def analyze(parsed_data: Dict[str, Any]) -> List[Dict[str, Any]]:
        evidences = []
        urls = parsed_data.get("urls", [])
        
        for url in urls:
            url_res = URLAnalyzerService.analyze_url(url)
            parsed = urllib.parse.urlparse(url)
            netloc = parsed.netloc.lower()
            
            # 1. Known Malicious Verdict
            if url_res.get("verdict") == "Malicious":
                evidences.append({
                    "stage": "Stage 5: URL",
                    "rule_code": "URL_KNOWN_MALICIOUS",
                    "weight": 50,
                    "description": f"Extracted link '{url}' is classified as malicious phishing target",
                    "raw_data": f"URL: {url} | Verdict: Malicious"
                })
            elif url_res.get("verdict") == "Suspicious":
                evidences.append({
                    "stage": "Stage 5: URL",
                    "rule_code": "URL_SUSPICIOUS_TARGET",
                    "weight": 20,
                    "description": f"Extracted link '{url}' exhibits suspicious characteristics",
                    "raw_data": f"URL: {url} | Verdict: Suspicious"
                })
                
            # 2. Shortened URL Detection
            if url_res.get("is_shortened", False):
                evidences.append({
                    "stage": "Stage 5: URL",
                    "rule_code": "URL_SHORTENER_OBFUSCATION",
                    "weight": 15,
                    "description": f"Link '{url}' uses URL shortening service to hide target destination",
                    "raw_data": f"URL: {url}"
                })

            # 3. Typosquatting Target
            if url_res.get("typosquatting_detected", False):
                evidences.append({
                    "stage": "Stage 5: URL",
                    "rule_code": "URL_TYPOSQUATTING_LINK",
                    "weight": 25,
                    "description": f"Link domain '{url_res.get('domain')}' uses typosquatting to impersonate major brands",
                    "raw_data": f"Domain: {url_res.get('domain')}"
                })

            # 4. IP Host Target e.g. http://198.51.100.42/login
            domain_part = netloc.split(":")[0]
            if domain_part.replace(".", "").isdigit():
                evidences.append({
                    "stage": "Stage 5: URL",
                    "rule_code": "URL_IP_HOST_TARGET",
                    "weight": 25,
                    "description": f"Link '{url}' uses direct IP address host instead of registered domain name",
                    "raw_data": f"IP: {domain_part}"
                })

            # 5. Non-Standard Port
            if ":" in netloc and not netloc.endswith(":80") and not netloc.endswith(":443"):
                evidences.append({
                    "stage": "Stage 5: URL",
                    "rule_code": "URL_NON_STANDARD_PORT",
                    "weight": 20,
                    "description": f"Link '{url}' connects via non-standard web port ({netloc.split(':')[-1]})",
                    "raw_data": f"URL: {url}"
                })

            # 6. Missing HTTPS
            if not url_res.get("is_https", True) and url_res.get("suspicious_keywords", False):
                evidences.append({
                    "stage": "Stage 5: URL",
                    "rule_code": "URL_INSECURE_HTTP",
                    "weight": 10,
                    "description": f"Authentication link '{url}' lacks HTTPS encryption",
                    "raw_data": f"URL: {url}"
                })

        return evidences
