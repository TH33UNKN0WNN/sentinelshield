
import json
import html
from collections import Counter


def load_events():
    events = []

    try:
        with open("waf_log.jsonl", "r", encoding="utf-8") as f:
            for line in f:
                if line.strip():
                    try:
                        events.append(json.loads(line))
                    except json.JSONDecodeError:
                        continue

    except FileNotFoundError:
        pass

    return events


def build_dashboard():
    events = load_events()
    total = len(events)

    # Count events by attack category and IP address
    by_category = Counter(e["category"] for e in events)
    by_ip = Counter(e["ip"] for e in events)

    # Display latest 20 events
    rows = "".join(
        f"<tr><td>{html.escape(str(e.get('time', '')))}</td>"
        f"<td>{html.escape(str(e.get('ip', '')))}</td>"
        f"<td>{html.escape(str(e.get('category', '')))}</td>"
        f"<td>{html.escape(str(e.get('action', '')))}</td>"
        f"<td>{html.escape(str(e.get('payload', '')))}</td></tr>"
        for e in events[-20:]
    )

    # Category statistics
    cats = "".join(
        f"<li>{html.escape(str(k))}: {v}</li>"
        for k, v in by_category.items()
    )

    # IP statistics
    ips = "".join(
        f"<li>{html.escape(str(k))}: {v}</li>"
        for k, v in by_ip.items()
    )

    return f"""
    <h1>SentinelShield Dashboard</h1>

    <p>Total blocked events: <b>{total}</b></p>

    <h3>By category</h3>
    <ul>{cats}</ul>

    <h3>By IP</h3>
    <ul>{ips}</ul>

    <h3>Latest events</h3>

    <table border="1" cellpadding="5">
        <tr>
            <th>Time</th>
            <th>IP</th>
            <th>Category</th>
            <th>Action</th>
            <th>Payload</th>
        </tr>
        {rows}
    </table>
    """


if __name__ == "__main__":
    print(build_dashboard())
