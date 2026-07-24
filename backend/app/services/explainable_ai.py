import json
import logging
from typing import Dict, Any, List
from openai import OpenAI
from app.core.config import settings

logger = logging.getLogger("phishguard.xai")

XAI_SYSTEM_PROMPT = """You are a Principal Security Architect AI.
You will be provided with structured Trust Factors, Risk Factors, Evidence Correlation, Score (0-100), and Threat Classification.
Explain WHY the email received its score, detailing:
1. Trust Factors
2. Risk Factors
3. Evidence Correlation summary

Do NOT alter the numerical score or classification. Output JSON:
{
  "summary": "Executive summary detailing trust factors and risk factors.",
  "reasoning": "Detailed technical analysis referencing evidence correlation findings."
}"""

class ExplainableAIService:
    @staticmethod
    def generate_explanation(parsed_data: Dict[str, Any], scoring_result: Dict[str, Any]) -> Dict[str, str]:
        trust_factors = scoring_result.get("trust_factors", [])
        risk_factors = scoring_result.get("risk_factors", [])
        correlation_summary = scoring_result.get("correlation_summary", "")
        score = scoring_result.get("score", 0)
        classification = scoring_result.get("classification", "Safe")
        confidence = scoring_result.get("confidence", 95)
        
        trust_desc = [f"{tf['rule_id']} ({tf['weight']})" for tf in trust_factors]
        risk_desc = [f"{rf['rule_id']} (+{rf['weight']})" for rf in risk_factors]

        # Try OpenAI API if key is available
        if settings.OPENAI_API_KEY:
            try:
                client = OpenAI(api_key=settings.OPENAI_API_KEY)
                prompt_payload = {
                    "subject": parsed_data.get("subject", ""),
                    "sender": parsed_data.get("sender", ""),
                    "score": score,
                    "classification": classification,
                    "confidence": confidence,
                    "trust_factors": trust_desc,
                    "risk_factors": risk_desc,
                    "correlation_summary": correlation_summary
                }
                
                response = client.chat.completions.create(
                    model="gpt-4o",
                    messages=[
                        {"role": "system", "content": XAI_SYSTEM_PROMPT},
                        {"role": "user", "content": json.dumps(prompt_payload)}
                    ],
                    response_format={"type": "json_object"},
                    temperature=0.2
                )
                
                res = json.loads(response.choices[0].message.content)
                return {
                    "summary": res.get("summary", ""),
                    "reasoning": res.get("reasoning", "")
                }
            except Exception as e:
                logger.error(f"OpenAI XAI request failed: {str(e)}. Using fallback generator.")

        # Local Fallback XAI Generator
        summary = f"Specimen classified as {classification} (Score: {score}/100, Confidence: {confidence}%). "
        if trust_factors:
            summary += f"Trust Factors: {', '.join([tf['evidence'] for tf in trust_factors[:2]])}. "
        if risk_factors:
            summary += f"Risk Factors: {', '.join([rf['evidence'] for rf in risk_factors[:2]])}. "
            
        reasoning = f"Evidence Correlation: {correlation_summary}. Total Trust Score discount offset by total Risk Score indicators across {len(scoring_result.get('evidence', []))} pipeline rules."
            
        return {
            "summary": summary,
            "reasoning": reasoning
        }
