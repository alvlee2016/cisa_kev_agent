from typing import Any, Dict, List


def build_enriched_object(
    cve: Dict[str, Any],
    search_results: List[Dict[str, Any]],
    triage: Dict[str, Any],
) -> Dict[str, Any]:
    """
    Combine:
      - raw CISA KEV entry
      - external search results
      - LLM triage output

    into a single normalized object.
    """

    vendor = cve.get("vendorProject") or cve.get("vendor")
    product = cve.get("product")
    cve_id = cve.get("cveID")

    # A human-friendly title for reports
    if cve.get("vulnerabilityName"):
        title = cve["vulnerabilityName"]
    else:
        pieces = [p for p in [vendor, product, cve_id] if p]
        title = " - ".join(pieces) if pieces else cve_id or "Unknown CVE"

    enriched = {
        # ---- Normalized top-level metadata ----
        "cve_id": cve_id,
        "title": title,
        "vendor": vendor,
        "product": product,
        "date_added": cve.get("dateAdded"),
        "known_ransomware_campaign_use": cve.get("knownRansomwareCampaignUse"),
        "cisa_short_description": cve.get("shortDescription"),
        "cisa_required_action": cve.get("requiredAction"),
        "cisa_notes": cve.get("notes"),

        # ---- Triage fields (promoted for easy use/sorting) ----
        "summary": triage.get("summary"),
        "severity": triage.get("severity"),
        "priority": triage.get("priority"),
        "actions": triage.get("actions", []),

        # ---- Nested raw data, if need everything later ----
        "cisa_raw": cve,  # full original object
        "triage": triage,  # full triage dict
        "context": {
            "references": search_results,  # list[{title, url, snippet}]
        },
    }

    return enriched