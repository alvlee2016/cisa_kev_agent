import os
import requests

SERPAPI_URL = "https://serpapi.com/search.json"
SERPAPI_API_KEY = os.getenv("SERPAPI_API_KEY")  # Load from environment variable

def search_cve(cve_id: str, num_results: int = 5):
    """
    Search the web for CVE-related context using SerpAPI.
    Returns a list of dicts: [{title, url, snippet}, ...].
    """

    if SERPAPI_API_KEY is None:
        raise ValueError("SERPAPI_API_KEY not found. Please set it as an environment variable.")

    params = {
        "engine": "google",
        "q": cve_id + " vulnerability exploit analysis",
        "api_key": SERPAPI_API_KEY,
        "num": num_results
    }

    try:
        response = requests.get(SERPAPI_URL, params=params, timeout=10)
        response.raise_for_status()
    except Exception as e:
        print(f"[SerpAPI ERROR] Failed to fetch search results for {cve_id}: {e}")
        return []

    data = response.json()

    # Extract organic results safely
    organic = data.get("organic_results", [])
    results = []

    for item in organic[:num_results]:
        results.append({
            "title": item.get("title"),
            "url": item.get("link"),
            "snippet": item.get("snippet")
        })

    return results


import json

CACHE_PATH = "search_cache.json"

def load_cache():
    if not os.path.exists(CACHE_PATH):
        return {}
    with open(CACHE_PATH, "r") as f:
        return json.load(f)

def save_cache(cache):
    with open(CACHE_PATH, "w") as f:
        json.dump(cache, f, indent=2)

cache = load_cache()

def search_cve_cached(cve_id):
    if cve_id in cache:
        return cache[cve_id]
    results = search_cve(cve_id)
    cache[cve_id] = results
    save_cache(cache)
    return results