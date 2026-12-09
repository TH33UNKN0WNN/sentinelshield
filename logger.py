import json
from datetime import datetime

def log_event(ip, category, action, payload):
    entry = {
        "time": datetime.now().isoformat(timespec="seconds"),
        "ip": ip,
        "category": category,
        "action": action,
        "payload": payload[:200],
    }
    with open("waf_log.jsonl", "a") as f:
        f.write(json.dumps(entry) + "\n")