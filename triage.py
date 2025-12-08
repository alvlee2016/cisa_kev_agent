# triage.py
import json
import os
from typing import Any, Dict, List

from openai import OpenAI

client = OpenAI(api_key=os.getenv("OPENAI_API_KEY"))


TRIAGE_SYSTEM_PROMPT = """
You are a senior security analyst helping to triage Known Exploited Vulnerabilities (KEVs).
You will receive:
- A raw CISA KEV entry (JSON-like dict).
- A list of external search results (title, url, snippet).

Your job is to:
1. Explain the vulnerability in 2–3 sentences for a security engineer who may not know this CVE yet.
2. Assign a severity: one of ["high", "medium", "low"].
   - "high": RCE, unauthenticated issues, widespread exploitation, or critical infra (VPN, firewall, edge devices).
   - "medium": authenticated RCE, important info disclosure, or localized impact.
   - "low": low-impact, local only, or requires rare conditions.
3. Assign a priority: one of ["patch_now", "patch_soon", "monitor"].
   - "patch_now": likely to be exploited or already exploited widely; internet-facing or critical systems.
   - "patch_soon": important but not immediately urgent.
   - "monitor": niche or low-impact; keep an eye on developments.
4. Suggest 2–5 concrete actions for defenders (patch guidance, mitigations, detection ideas, asset scoping).

You MUST return valid JSON with the following schema:

{
  "summary": string,
  "severity": "high" | "medium" | "low",
  "priority": "patch_now" | "patch_soon" | "monitor",
  "actions": [string, ...]
}
"""


def triage_with_llm(cve: Dict[str, Any], search_results: List[Dict[str, str]]) -> Dict[str, Any]:
    """
    Use OpenAI to triage a single KEV entry.

    :param cve: Dict representing a KEV item from CISA JSON.
    :param search_results: List of dicts from SerpAPI, each with title, url, snippet.
    :return: Dict with keys: summary, severity, priority, actions.
    """

    # Prepare a compact representation so we don’t send massive blobs
    cve_brief = {
        "cveID": cve.get("cveID"),
        "vendorProject": cve.get("vendorProject"),
        "product": cve.get("product"),
        "vulnerabilityName": cve.get("vulnerabilityName"),
        "dateAdded": cve.get("dateAdded"),
        "shortDescription": cve.get("shortDescription"),
        "requiredAction": cve.get("requiredAction"),
        "knownRansomwareCampaignUse": cve.get("knownRansomwareCampaignUse"),
        "notes": cve.get("notes"),
    }

    ext_brief = [
        {
            "title": r.get("title"),
            "url": r.get("url"),
            "snippet": r.get("snippet"),
        }
        for r in search_results
    ]

    user_content = {
        "cve_entry": cve_brief,
        "external_results": ext_brief,
    }

    response = client.chat.completions.create(
        model="gpt-4.1-mini",
        messages=[
            {"role": "system", "content": TRIAGE_SYSTEM_PROMPT.strip()},
            {"role": "user", "content": json.dumps(user_content)},
        ],
        response_format={"type": "json_object"},
        max_tokens=400,
    )

    # Extract the JSON string from the response
    try:
        raw_json = response.choices[0].message.content
    except Exception as e:
        raise RuntimeError(f"Unexpected response format from OpenAI: {e}\nFull response: {response}") from e

    try:
        triage_data = json.loads(raw_json)
    except json.JSONDecodeError as e:
        raise RuntimeError(f"Failed to parse LLM JSON: {e}\nRaw content: {raw_json}") from e

    return triage_data