# cisa_kev_agent
An AI agent that scrapes KEVs from CISA and summarizes or adds context to each of the vulnerabilities

Before running the agent, ensure the OPENAI_API_KEY and SERPAPI_API_KEY environment variables are set. You can do this by running

```
export OPENAI_API_KEY="your_api_key"
export SERPAPI_API_KEY="your_api_key"
```

To run the agent, run the command

```
python3 kev_agent.py
```