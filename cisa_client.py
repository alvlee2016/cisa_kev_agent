import requests

CISA_URL = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"

def fetch_kev():
    resp = requests.get(CISA_URL, timeout=10)
    resp.raise_for_status()
    data = resp.json()
    return data["vulnerabilities"]

from datetime import datetime, timedelta, timezone

def get_recent_kevs(days=3):
    """
    Return the most recent KEVs within the past n days from the CISA feed.
    The feed is already sorted newest → oldest.
    """
    all_kevs = fetch_kev()
    cutoff_date = (datetime.now(timezone.utc) - timedelta(days=days)).date()
    recent = []

    for i, v in enumerate(all_kevs[:10]):  # peek at first 10
        raw_date = v.get("dateAdded")

    for v in all_kevs:
        raw_date = v.get("dateAdded")
        if not raw_date:
            continue

        try:
            # Parse as datetime, then take .date()
            date_added = datetime.fromisoformat(raw_date).date()
        except ValueError:
            continue

        if date_added >= cutoff_date:
            recent.append(v)

    return recent

def get_latest_kevs(n: int = 10):
    """
    Return the top `n` most recent KEVs from the CISA feed.
    The feed is already sorted newest → oldest.
    """
    all_kevs = fetch_kev()
    return all_kevs[:n]
