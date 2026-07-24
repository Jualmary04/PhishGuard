import re
from typing import Dict, Any, List

class Stage1AuthAnalyzer:
    @staticmethod
    def analyze(parsed_data: Dict[str, Any]) -> List[Dict[str, Any]]:
        evidences = []
        
        spf = str(parsed_data.get("spf", "None")).upper()
        dkim = str(parsed_data.get("dkim", "None")).upper()
        dmarc = str(parsed_data.get("dmarc", "None")).upper()
        
        # 1. SPF Evaluation
        if spf == "PASS":
            evidences.append({
                "stage": "Stage 1: Auth",
                "rule_code": "AUTH_SPF_PASS",
                "category": "Trust",
                "weight": -10,
                "confidence": 95,
                "description": "SPF verification passed successfully",
                "reason": "Sending MTA IP is authorized by domain SPF record",
                "raw_data": f"Received-SPF: {spf}"
            })
        elif spf in ["FAIL", "SOFTFAIL"]:
            evidences.append({
                "stage": "Stage 1: Auth",
                "rule_code": "AUTH_SPF_FAIL",
                "category": "Risk",
                "weight": 10,
                "confidence": 90,
                "description": f"SPF validation failed ({spf})",
                "reason": "Sending IP address is not authorized by domain SPF record",
                "raw_data": f"Received-SPF: {spf}"
            })
        else: # NONE / UNKNOWN - No Penalty Applied!
            evidences.append({
                "stage": "Stage 1: Auth",
                "rule_code": "AUTH_SPF_UNKNOWN",
                "category": "Neutral",
                "weight": 0,
                "confidence": 90,
                "description": "SPF authentication status is missing or unverified",
                "reason": "Manually uploaded specimen cannot verify SPF headers (No Score Applied)",
                "raw_data": f"Received-SPF: {spf}"
            })

        # 2. DKIM Evaluation
        if dkim == "PASS":
            evidences.append({
                "stage": "Stage 1: Auth",
                "rule_code": "AUTH_DKIM_PASS",
                "category": "Trust",
                "weight": -10,
                "confidence": 95,
                "description": "DKIM cryptographic signature verified",
                "reason": "Message body and headers match domain cryptographic signature",
                "raw_data": f"DKIM-Signature: {dkim}"
            })
        elif dkim == "FAIL":
            evidences.append({
                "stage": "Stage 1: Auth",
                "rule_code": "AUTH_DKIM_FAIL",
                "category": "Risk",
                "weight": 10,
                "confidence": 90,
                "description": "DKIM signature check failed",
                "reason": "Cryptographic signature does not match message body",
                "raw_data": f"DKIM-Signature: {dkim}"
            })
        else: # NONE / UNKNOWN - No Penalty Applied!
            evidences.append({
                "stage": "Stage 1: Auth",
                "rule_code": "AUTH_DKIM_UNKNOWN",
                "category": "Neutral",
                "weight": 0,
                "confidence": 90,
                "description": "DKIM signature missing or not verifiable",
                "reason": "Specimen lacks verifiable DKIM signature (No Score Applied)",
                "raw_data": f"DKIM-Signature: {dkim}"
            })

        # 3. DMARC Evaluation
        if dmarc == "PASS":
            evidences.append({
                "stage": "Stage 1: Auth",
                "rule_code": "AUTH_DMARC_PASS",
                "category": "Trust",
                "weight": -10,
                "confidence": 95,
                "description": "DMARC policy alignment verified",
                "reason": "SPF and DKIM domain alignments meet DMARC criteria",
                "raw_data": f"DMARC-Result: {dmarc}"
            })
        elif dmarc == "FAIL":
            evidences.append({
                "stage": "Stage 1: Auth",
                "rule_code": "AUTH_DMARC_FAIL",
                "category": "Risk",
                "weight": 10,
                "confidence": 90,
                "description": "DMARC policy alignment check failed",
                "reason": "Domain alignment failed DMARC policy check",
                "raw_data": f"DMARC-Result: {dmarc}"
            })
        else: # NONE / UNKNOWN - No Penalty Applied!
            evidences.append({
                "stage": "Stage 1: Auth",
                "rule_code": "AUTH_DMARC_UNKNOWN",
                "category": "Neutral",
                "weight": 0,
                "confidence": 90,
                "description": "DMARC policy missing or unverified",
                "reason": "Domain has no published DMARC record (No Score Applied)",
                "raw_data": f"DMARC-Result: {dmarc}"
            })

        # 4. Return-Path Mismatch
        sender_email = parsed_data.get("sender_email", "").lower()
        return_path = parsed_data.get("return_path", "").lower()
        if sender_email and return_path:
            sender_domain = sender_email.split("@")[-1] if "@" in sender_email else ""
            rp_match = re.search(r'[a-zA-Z0-9_.+-]+@([a-zA-Z0-9-]+\.[a-zA-Z0-9-.]+)', return_path)
            rp_domain = rp_match.group(1) if rp_match else ""
            
            if sender_domain and rp_domain and sender_domain != rp_domain:
                evidences.append({
                    "stage": "Stage 1: Auth",
                    "rule_code": "AUTH_RETURN_PATH_MISMATCH",
                    "category": "Risk",
                    "weight": 15,
                    "confidence": 90,
                    "description": f"Envelope Return-Path domain '{rp_domain}' mismatches From domain '{sender_domain}'",
                    "reason": "Return address domain points to external server",
                    "raw_data": f"From: {sender_email} | Return-Path: {return_path}"
                })

        # 5. Reply-To Mismatch
        reply_to = parsed_data.get("reply_to", "").lower()
        if sender_email and reply_to:
            sender_domain = sender_email.split("@")[-1] if "@" in sender_email else ""
            rt_match = re.search(r'[a-zA-Z0-9_.+-]+@([a-zA-Z0-9-]+\.[a-zA-Z0-9-.]+)', reply_to)
            rt_domain = rt_match.group(1) if rt_match else ""
            
            if sender_domain and rt_domain and sender_domain != rt_domain:
                evidences.append({
                    "stage": "Stage 1: Auth",
                    "rule_code": "AUTH_REPLY_TO_MISMATCH",
                    "category": "Risk",
                    "weight": 15,
                    "confidence": 90,
                    "description": f"Reply-To address domain '{rt_domain}' mismatches sender domain '{sender_domain}'",
                    "reason": "Replies are redirected away from the sender domain",
                    "raw_data": f"From: {sender_email} | Reply-To: {reply_to}"
                })

        return evidences
