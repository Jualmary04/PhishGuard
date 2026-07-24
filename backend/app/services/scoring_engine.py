from typing import Dict, Any, List
from app.services.pipeline.stage1_auth import Stage1AuthAnalyzer
from app.services.pipeline.stage2_sender import Stage2SenderAnalyzer
from app.services.pipeline.stage3_content import Stage3ContentAnalyzer
from app.services.pipeline.stage4_attach import Stage4AttachmentAnalyzer
from app.services.pipeline.stage5_url import Stage5URLAnalyzer
from app.services.pipeline.stage6_intel import Stage6ThreatIntelAnalyzer
from app.services.evidence_engine import EvidenceEngine

class RiskScoringEngine:
    @staticmethod
    def evaluate_email(parsed_data: Dict[str, Any]) -> Dict[str, Any]:
        all_evidences: List[Dict[str, Any]] = []
        
        # Run 6 Detection Pipeline Stages
        all_evidences.extend(Stage1AuthAnalyzer.analyze(parsed_data))
        all_evidences.extend(Stage2SenderAnalyzer.analyze(parsed_data))
        all_evidences.extend(Stage3ContentAnalyzer.analyze(parsed_data))
        all_evidences.extend(Stage4AttachmentAnalyzer.analyze(parsed_data))
        all_evidences.extend(Stage5URLAnalyzer.analyze(parsed_data))
        all_evidences.extend(Stage6ThreatIntelAnalyzer.analyze(parsed_data))
        
        # Run EvidenceEngine (incorporating TrustEngine, ContextualEngine, SelfValidationEngine, CorrelationEngine)
        processed = EvidenceEngine.process(parsed_data, all_evidences)
        
        # Actionable Recommendations
        recommendations = []
        rule_ids = [e["rule_id"] for e in processed["evidence"]]
        
        if "AUTH_SPF_FAIL" in rule_ids or "AUTH_DMARC_FAIL" in rule_ids:
            recommendations.append("Enforce strict DMARC rejection policy on gateway")
        if "SENDER_TYPOSQUATTING" in rule_ids or "SENDER_BRAND_IMPERSONATION" in rule_ids:
            recommendations.append("Block sender domain on email gateway and internal DNS sinkhole")
        if "CONTENT_CREDENTIAL_HARVESTING" in rule_ids:
            recommendations.append("Revoke user active O365/Google sessions and initiate password reset")
        if "ATTACH_VBA_MACRO" in rule_ids or "ATTACH_EXECUTABLE_LNK_ISO" in rule_ids:
            recommendations.append("Isolate recipient endpoint and block attachment hash on EDR")
        if "URL_KNOWN_MALICIOUS" in rule_ids or "INTEL_URL_MATCH" in rule_ids:
            recommendations.append("Block link URL on web proxy and inspect network proxy logs")
            
        if not recommendations:
            if processed["classification"] == "Safe":
                recommendations.append("Verified safe email stream. No immediate mitigation required.")
            else:
                recommendations.append("Alert SOC team for manual specimen review.")

        processed["recommendations"] = list(set(recommendations))
        return processed
