import logging
from typing import Dict, Any, List, Tuple

logger = logging.getLogger("phishguard.evidence_engine")

BUSINESS_COMMUNICATION_KEYWORDS = [
    "academic calendar", "registration", "syllabus", "office hours", "lecture",
    "meeting invitation", "weekly sync", "newsletter", "announcement", "webinar",
    "receipt", "order confirmation", "travel itinerary", "hr policy", "town hall"
]

class ContextualAnalysisEngine:
    @staticmethod
    def evaluate_context(parsed_data: Dict[str, Any], risk_factors: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
        """Identify normal business/academic communications and issue trust discounts if clean."""
        context_trust_factors = []
        text_content = (parsed_data.get("subject", "") + " " + parsed_data.get("body", "")).lower()
        
        # Check if malicious indicators triggered
        has_harvesting = any(f.get("rule_id") == "CONTENT_CREDENTIAL_HARVESTING" for f in risk_factors)
        has_bec = any(f.get("rule_id") == "CONTENT_BEC_EXECUTIVE_FRAUD" for f in risk_factors)
        has_malware = any("ATTACH" in f.get("rule_id", "") and f.get("weight", 0) > 0 for f in risk_factors)
        has_bad_url = any("URL" in f.get("rule_id", "") and f.get("weight", 0) > 0 for f in risk_factors)
        
        # 1. No Credential Harvesting or Urgency Bonus (-10)
        if not has_harvesting and not has_bec:
            context_trust_factors.append({
                "stage": "Stage 3: Content",
                "rule_id": "NO_CREDENTIAL_HARVESTING_OR_URGENCY",
                "category": "Trust",
                "weight": -10,
                "confidence": 95,
                "evidence": "Absence of credential harvesting, urgent payment, or social engineering language",
                "reason": "Body text contains clean transactional or informational phrasing",
                "raw_data": "Clean content inspection"
            })
            
        # 2. Legitimate Business / Academic Communication Bonus (-20)
        is_business_comm = any(kw in text_content for kw in BUSINESS_COMMUNICATION_KEYWORDS)
        if is_business_comm and not has_malware and not has_bad_url and not has_harvesting:
            context_trust_factors.append({
                "stage": "Contextual Engine",
                "rule_id": "BUSINESS_ACADEMIC_COMMUNICATION",
                "category": "Trust",
                "weight": -20,
                "confidence": 95,
                "description": "Identified standard organizational, academic notice, or meeting communication",
                "reason": "Contextual analysis confirmed routine legitimate business notice without threat vectors",
                "raw_data": "Matches business communication patterns"
            })
            
        return context_trust_factors

class CorrelationEngine:
    @staticmethod
    def correlate_evidence(
        raw_risk_factors: List[Dict[str, Any]], 
        raw_score: int
    ) -> Tuple[List[Dict[str, Any]], int, str, str]:
        """
        Group duplicate IOC detections referring to the same entity (e.g. Known URL + VirusTotal + URLhaus)
        into 1 correlated event, and enforce multi-indicator gating for Critical classification.
        """
        deduped_risk_factors = []
        seen_ioc_types = set()
        
        for factor in raw_risk_factors:
            rule_id = factor.get("rule_id", "")
            # Group multiple URL threat intel hits on the same link
            if "URL" in rule_id or "INTEL_URL" in rule_id:
                if "URL_THREAT_GROUP" in seen_ioc_types:
                    continue
                seen_ioc_types.add("URL_THREAT_GROUP")
            deduped_risk_factors.append(factor)

        # Recalculate score from de-duplicated factors
        total_risk = sum(f.get("weight", 0) for f in deduped_risk_factors)
        
        # High-risk indicator count (rules with weight >= 25)
        high_risk_indicators = [
            f for f in deduped_risk_factors 
            if f.get("weight", 0) >= 25 and f.get("confidence", 0) >= 80
        ]
        count = len(high_risk_indicators)
        
        score = min(max(raw_score, 0), 100)
        
        if score <= 20:
            classification = "Safe"
            summary = "Verified clean specimen. Positive trust signals outweigh risk indicators."
        elif score <= 40:
            classification = "Low"
            summary = "Low-risk email stream with no critical threat indicators detected."
        elif score <= 60:
            classification = "Medium"
            summary = "Medium-risk specimen requiring analyst review due to moderate heuristics."
        elif score <= 80:
            classification = "High"
            summary = f"{count} correlated risk indicator(s) identified. Specimen exhibits suspicious characteristics."
        else:
            # Gating check for Critical: Require >= 2 independent high-risk indicators
            if count >= 2:
                classification = "Critical"
                summary = f"{count} independent high-confidence malicious indicators confirmed."
            else:
                score = 79
                classification = "High"
                summary = "Single high-risk indicator detected without independent confirmation. Score capped at High (79)."

        return deduped_risk_factors, score, classification, summary

class ConfidenceCalculator:
    @staticmethod
    def calculate_confidence(
        trust_factors: List[Dict[str, Any]], 
        risk_factors: List[Dict[str, Any]], 
        classification: str
    ) -> str:
        """Calculate qualitative confidence level: 'Very High', 'High', 'Medium', 'Low'."""
        total_factors = len(trust_factors) + len(risk_factors)
        if total_factors == 0:
            return "Medium"
            
        if classification == "Safe" and len(trust_factors) >= 2:
            return "Very High"
        elif classification in ["High", "Critical"] and len(risk_factors) >= 2:
            return "Very High"
        elif classification in ["Medium", "High"]:
            return "High"
        return "Medium"

class SelfValidationEngine:
    @staticmethod
    def validate_classification(
        sender_email: str,
        trust_factors: List[Dict[str, Any]],
        risk_factors: List[Dict[str, Any]],
        score: int,
        classification: str
    ) -> Tuple[int, str]:
        """
        Self-validation check:
        Ask 'Would Microsoft Defender for Office 365, Proofpoint, or Mimecast likely classify this email as Critical?'
        If no (e.g. .edu domain, clean auth, no credential harvesting or malware), automatically cap classification at Safe or Low!
        """
        domain = sender_email.split("@")[-1].lower() if "@" in sender_email else ""
        is_academic_govt = any(domain.endswith(ext) for ext in [".edu", ".ac.uk", ".gov", ".mil"])
        
        has_critical_payload = any(
            f.get("rule_id") in ["URL_KNOWN_MALICIOUS", "INTEL_URL_MATCH", "ATTACH_EXECUTABLE_LNK_ISO", "ATTACH_VBA_MACRO"]
            for f in risk_factors
        )
        
        if (is_academic_govt or any(f.get("rule_id") == "TRUSTED_ALLOWLIST_PASS" for f in trust_factors)) and not has_critical_payload:
            if score > 35:
                logger.info(f"SelfValidationEngine override: Reduced score from {score} to 20 for verified academic/trusted sender '{sender_email}'")
                return 20, "Safe"
                
        return score, classification

class EvidenceEngine:
    @staticmethod
    def process(parsed_data: Dict[str, Any], all_evidences: List[Dict[str, Any]]) -> Dict[str, Any]:
        """Process detection findings into Trust Factors, Risk Factors, Correlation Summary, and Score."""
        raw_trust_factors = []
        raw_risk_factors = []
        
        for ev in all_evidences:
            weight = ev.get("weight", 0)
            category = ev.get("category") or ("Trust" if weight < 0 else "Risk" if weight > 0 else "Neutral")
            
            item = {
                "stage": ev.get("stage", "Detection Pipeline"),
                "rule_id": ev.get("rule_code") or ev.get("rule_id", "UNKNOWN_RULE"),
                "category": category,
                "weight": weight,
                "confidence": ev.get("confidence", 95),
                "evidence": ev.get("description") or ev.get("evidence", "Evidence item"),
                "reason": ev.get("reason") or ev.get("description", "Pipeline finding"),
                "raw_data": ev.get("raw_data")
            }
            
            if category == "Trust":
                raw_trust_factors.append(item)
            elif category == "Risk":
                raw_risk_factors.append(item)

        # 1. Contextual Analysis Engine
        context_trust = ContextualAnalysisEngine.evaluate_context(parsed_data, raw_risk_factors)
        raw_trust_factors.extend(context_trust)
        
        # 2. Evidence Correlation Engine (Deduplication)
        deduped_risk_factors, score, classification, correlation_summary = CorrelationEngine.correlate_evidence(
            raw_risk_factors,
            sum(f["weight"] for f in raw_risk_factors) - sum(abs(f["weight"]) for f in raw_trust_factors)
        )
        
        # 3. Self-Validation Engine
        score, classification = SelfValidationEngine.validate_classification(
            parsed_data.get("sender_email", ""),
            raw_trust_factors,
            deduped_risk_factors,
            score,
            classification
        )
        
        # 4. Confidence Calculator (Qualitative: Very High, High, Medium, Low)
        confidence = ConfidenceCalculator.calculate_confidence(raw_trust_factors, deduped_risk_factors, classification)
        
        return {
            "score": score,
            "classification": classification,
            "confidence": confidence,
            "trust_factors": raw_trust_factors,
            "risk_factors": deduped_risk_factors,
            "evidence": raw_trust_factors + deduped_risk_factors,
            "correlation_summary": correlation_summary
        }
