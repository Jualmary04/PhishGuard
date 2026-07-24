import json
from typing import Dict, Any, List

MITRE_RULE_MAPPINGS = {
    "ATTACH_VBA_MACRO": {
        "technique_id": "T1566.001",
        "technique_name": "Spearphishing Attachment",
        "tactic": "Initial Access",
        "confidence": 95,
        "playbook": "Isolate endpoint, block file hash on EDR, and quarantine payload."
    },
    "ATTACH_EXECUTABLE_LNK_ISO": {
        "technique_id": "T1204.002",
        "technique_name": "User Execution: Malicious File",
        "tactic": "Execution",
        "confidence": 95,
        "playbook": "Perform malware sandbox analysis and check process creation logs."
    },
    "URL_KNOWN_MALICIOUS": {
        "technique_id": "T1566.002",
        "technique_name": "Spearphishing Link",
        "tactic": "Initial Access",
        "confidence": 90,
        "playbook": "Block URL target on web proxy and inspect proxy access logs."
    },
    "CONTENT_CREDENTIAL_HARVESTING": {
        "technique_id": "T1566.002",
        "technique_name": "Spearphishing Link (Credential Harvest)",
        "tactic": "Initial Access",
        "confidence": 85,
        "playbook": "Initiate immediate password reset and revoke active O365/Google tokens."
    },
    "CONTENT_BEC_EXECUTIVE_FRAUD": {
        "technique_id": "T1566.003",
        "technique_name": "Spearphishing via Service (BEC)",
        "tactic": "Initial Access",
        "confidence": 90,
        "playbook": "Alert financial compliance team and verify wire transfer requests verbally."
    },
    "SENDER_TYPOSQUATTING": {
        "technique_id": "T1566",
        "technique_name": "Phishing (Typosquatting)",
        "tactic": "Initial Access",
        "confidence": 85,
        "playbook": "Block sender domain on email gateway and add to DNS sinkhole."
    }
}

class MITREMapperService:
    @staticmethod
    def map_evidence(evidences: List[Dict[str, Any]]) -> str:
        mapped_techniques = []
        seen_ids = set()
        
        for ev in evidences:
            rule_code = ev.get("rule_code")
            if rule_code in MITRE_RULE_MAPPINGS:
                m = MITRE_RULE_MAPPINGS[rule_code]
                if m["technique_id"] not in seen_ids:
                    seen_ids.add(m["technique_id"])
                    mapped_techniques.append({
                        "technique_id": m["technique_id"],
                        "technique_name": m["technique_name"],
                        "tactic": m["tactic"],
                        "confidence": m["confidence"],
                        "evidence": ev.get("description", ""),
                        "playbook": m["playbook"]
                    })
                    
        # Default mapping if threat score is high but no specific rule matched
        if not mapped_techniques and len(evidences) > 0:
            mapped_techniques.append({
                "technique_id": "T1566",
                "technique_name": "Phishing",
                "tactic": "Initial Access",
                "confidence": 75,
                "evidence": "Multiple anomalous indicators detected in email stream.",
                "playbook": "Perform standard threat review on email specimen."
            })
            
        return json.dumps(mapped_techniques)
