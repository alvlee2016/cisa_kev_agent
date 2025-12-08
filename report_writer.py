from typing import Dict, Any, List

def format_enriched_cve(entry: Dict[str, Any], max_actions: int = 3, max_links: int = 3) -> str:
    """
    Take one enriched CVE dict (from build_enriched_object) and return a
    readable multi-line string for humans (console/logging).
    """

    cve_id = entry.get("cve_id", "Unknown CVE")
    title = entry.get("title") or cve_id
    vendor = entry.get("vendor") or "Unknown vendor"
    product = entry.get("product") or "Unknown product"
    date_added = entry.get("date_added") or "Unknown date"
    severity = (entry.get("severity") or "unknown").upper()
    priority = entry.get("priority") or "unknown"

    summary = entry.get("summary") or entry.get("cisa_short_description") or "No summary available."

    actions: List[str] = entry.get("actions") or []
    context = entry.get("context") or {}
    references: List[Dict[str, Any]] = context.get("references") or []

    lines: List[str] = []

    # Header
    lines.append(f"{cve_id} – {title}")
    lines.append("=" * len(lines[-1]))
    lines.append(f"Vendor / Product : {vendor} / {product}")
    lines.append(f"Date added       : {date_added}")
    lines.append(f"Severity         : {severity}")
    lines.append(f"Priority         : {priority}")
    lines.append("")

    # Summary
    lines.append("Summary:")
    lines.append(f"  {summary}")
    lines.append("")

    # Actions (limit to a few)
    if actions:
        lines.append("Top recommended actions:")
        for act in actions[:max_actions]:
            lines.append(f"  - {act}")
        if len(actions) > max_actions:
            lines.append(f"  ... and {len(actions) - max_actions} more actions.")
        lines.append("")
    else:
        lines.append("Top recommended actions:")
        lines.append("  (none provided)")
        lines.append("")

    # References (limit to a few)
    if references:
        lines.append("Key references:")
        for ref in references[:max_links]:
            title = ref.get("title") or ref.get("url") or "Reference"
            url = ref.get("url") or ""
            lines.append(f"  - {title} ({url})")
        if len(references) > max_links:
            lines.append(f"  ... and {len(references) - max_links} more links.")
    else:
        lines.append("Key references:")
        lines.append("  (none)")

    return "\n".join(lines)