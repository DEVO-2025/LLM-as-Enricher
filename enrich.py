# enrich.py
import requests
import json

OLLAMA_URL = "http://localhost:11434/api/generate"
MODEL = "ot-enricher-phi3"


def summarize_episode(log_lines: list[str]) -> dict:
    prompt = (
        "You are a SOC/SIEM log enrichment assistant.\n"
        "Correlate and summarize the following log lines into one incident.\n"
        "Return JSON only.\n\n"
        + "\n".join(log_lines)
    )

    resp = requests.post(
        OLLAMA_URL,
        json={
            "model": MODEL,
            "prompt": prompt,
            "stream": False,
        },
        timeout=120,
    )
    resp.raise_for_status()

    text = resp.json()["response"].strip()
    return json.loads(text)
