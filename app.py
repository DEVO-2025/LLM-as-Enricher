import csv
import json
from datetime import datetime, timedelta
from collections import defaultdict

from enrich import summarize_episode   

# ---------------- CONFIG ----------------

CSV_FILE = "siem_logs.csv"
WINDOW_MINUTES = 10
OUTPUT_FILE = "siem_enriched.jsonl"

# --------------------------------------


def parse_ts(ts: str) -> datetime:
    return datetime.fromisoformat(ts.replace("Z", "+00:00"))


def load_events():
    events = []

    with open(CSV_FILE, newline="", encoding="utf-8") as f:
        reader = csv.DictReader(f)
        for row in reader:
            row["timestamp_dt"] = parse_ts(row["timestamp"])
            events.append(row)

    events.sort(key=lambda x: x["timestamp_dt"])
    return events


def build_episodes(events, window: timedelta):
    episodes = []
    current = []
    last_ip = None
    last_time = None

    for e in events:
        ip = e["src_ip"]
        t = e["timestamp_dt"]

        if not current:
            current = [e]
            last_ip = ip
            last_time = t
            continue

        if ip == last_ip and (t - last_time) <= window:
            current.append(e)
        else:
            episodes.append(current)
            current = [e]
            last_ip = ip

        last_time = t

    if current:
        episodes.append(current)

    return episodes


def classify_episode(ep):
    failed = 0
    scans = 0
    lateral = 0

    for e in ep:
        desc = (e["description"] or "").lower()
        action = (e["action"] or "").lower()

        if "failed" in desc or e["status"] == "failed":
            failed += 1
        if "scan" in desc:
            scans += 1
        if "remote" in desc or "file_transfer" in action:
            lateral += 1

    if failed >= 10:
        return "ATTACK"
    if scans >= 3 or lateral >= 2:
        return "SUSPICIOUS"
    if failed > 0:
        return "BENIGN"
    return "BENIGN"


def episode_to_lines(ep):
    lines = []
    for e in ep:
        lines.append(
            f"{e['timestamp']} src_ip={e['src_ip']} dst_ip={e['dst_ip']} "
            f"user={e['username']} action={e['action']} status={e['status']} "
            f"description={e['description']}"
        )
    return lines


def main():
    events = load_events()
    episodes = build_episodes(events, timedelta(minutes=WINDOW_MINUTES))

    with open(OUTPUT_FILE, "w", encoding="utf-8") as out:
        for ep in episodes:
            log_lines = episode_to_lines(ep)

            llm = summarize_episode(log_lines)
            rule_class = classify_episode(ep)

            result = {
                "summary": llm.get("summary"),
                "assessment_llm": llm.get("assessment"),
                "reason_llm": llm.get("reason"),
                "evidence_llm": llm.get("evidence"),
                "assessment_rule": rule_class,
                "src_ip": ep[0]["src_ip"],
                "start": ep[0]["timestamp"],
                "end": ep[-1]["timestamp"],
                "event_count": len(ep),
            }

            out.write(json.dumps(result) + "\n")

    print(f"Enriched incidents written to {OUTPUT_FILE}")


if __name__ == "__main__":
    main()
