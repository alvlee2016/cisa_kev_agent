from cisa_client import get_recent_kevs, get_latest_kevs
from context_fetcher import search_cve_cached
from triage import triage_with_llm
from build_enriched import build_enriched_object
from report_writer import format_enriched_cve
def main():
    # 1. Extract latest n KEVs from the CISA JSON
    kevs = get_latest_kevs(n=2)

    enriched = []
    for kev in kevs:
        cve_id = kev["cveID"]

        # 2. Quick Google search for each cveID to retrieve more context
        results = search_cve_cached(cve_id)

        # 3. Forwards CVE info and details to LLM, LLM returns json with additional fields:
        # summary, severity, priority, actions
        triage = triage_with_llm(kev, results)

        # 4. Combines additional JSON fields returned by the LLM with original JSON object
        enriched.append(build_enriched_object(kev, results, triage))

    for cve in enriched:
        # 5. Prints human-readable formatted summary of each CVE
        print(format_enriched_cve(cve))
        print("\n")


if __name__ == "__main__":
    main()