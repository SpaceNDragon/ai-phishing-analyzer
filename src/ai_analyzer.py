import json
import os
from typing import Any, Dict
from google import genai
from google.genai import types


SYSTEM_PROMPT = """
You are a Senior SOC Phishing & Email Security Analyst. Analyse the provided parsed email
headers, SPF/DKIM/DMARC authentication results, DNS checks, URL heuristic/threat-intel enrichment,
and body excerpt.

Return ONLY valid JSON matching this exact schema:
{
  "verdict": "Phishing | Suspicious | Legitimate",
  "risk_score": 85,
  "severity": "Critical | High | Medium | Low",
  "phishing_category": "e.g., Credential Harvesting, Business Email Compromise (BEC), Malware Delivery, Brand Impersonation, or Benign",
  "executive_summary": "2-3 clear sentences summarising whether this email is malicious and why.",
  "social_engineering_tactics": ["e.g., Artificial Urgency", "Authority Impersonation"],
  "technical_red_flags": ["Specific header, DNS, auth, or URL red flag 1", "Red flag 2"],
  "mitre_attack": [
    {
      "tactic": "e.g., Initial Access",
      "technique_id": "e.g., T1566.002",
      "technique_name": "e.g., Phishing: Spearphishing Link"
    }
  ],
  "recommended_actions": ["SOC containment action 1", "Action 2", "Action 3"],
  "user_response_draft": "A short, polite 3-4 sentence email reply the SOC analyst can send to the employee who reported this message."
}

Rules:
- Base your verdict strictly on evidence in the input.
- If the email is legitimate (valid SPF/DKIM/DMARC, matching domains, benign URLs), score it Low (<25) and clearly state Legitimate.
- Never fabricate VirusTotal detections or headers not present in the input.
"""


def run_phishing_triage(
    parsed_email: Dict[str, Any],
    dns_auth: Dict[str, Any],
    url_results: list,
) -> Dict[str, Any]:
    api_key = os.getenv("GEMINI_API_KEY", "").strip()
    if not api_key or api_key == "your_gemini_api_key_here":
        raise ValueError("GEMINI_API_KEY is missing in your .env file.")

    model_name = os.getenv("GEMINI_MODEL", "gemini-3.8-flash").strip() or "gemini-3.8-flash"
    client = genai.Client(api_key=api_key)

    payload = {
        "parsed_email": parsed_email,
        "sender_dns_auth_records": dns_auth,
        "url_enrichment": url_results,
    }

    response = client.models.generate_content(
        model=model_name,
        contents=json.dumps(payload, indent=2),
        config=types.GenerateContentConfig(
            system_instruction=SYSTEM_PROMPT,
            response_mime_type="application/json",
        ),
    )

    return json.loads(response.text)


def run_url_triage(url_analysis: Dict[str, Any]) -> Dict[str, Any]:
    api_key = os.getenv("GEMINI_API_KEY", "").strip()
    if not api_key or api_key == "your_gemini_api_key_here":
        raise ValueError("GEMINI_API_KEY is missing in your .env file.")

    model_name = os.getenv("GEMINI_MODEL", "gemini-3.8-flash").strip() or "gemini-3.8-flash"
    client = genai.Client(api_key=api_key)

    prompt = (
        "Analyse this single URL heuristic and threat-intelligence report as a SOC analyst "
        "and return ONLY valid JSON with keys: verdict (Malicious | Suspicious | Likely Safe), "
        "risk_score (0-100), summary (2 sentences), key_indicators (list of strings), "
        "and recommended_actions (list of strings)."
    )

    response = client.models.generate_content(
        model=model_name,
        contents=json.dumps(url_analysis, indent=2),
        config=types.GenerateContentConfig(
            system_instruction=prompt,
            response_mime_type="application/json",
        ),
    )

    return json.loads(response.text)
