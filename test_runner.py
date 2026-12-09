
import csv
import time
import urllib.request
import urllib.error
import urllib.parse

BASE = "http://127.0.0.1:5000"

TESTS = [
    # NORMAL TESTS (12)
    ("home page", "Normal", "/"),
    ("login page", "Normal", "/login"),
    ("simple search", "Normal", "/search?q=" + urllib.parse.quote("hello")),
    ("python tutorial", "Normal", "/search?q=" + urllib.parse.quote("python tutorial")),
    ("word or search", "Normal", "/search?q=" + urllib.parse.quote("books or movies")),
    ("movie selection false positive", "Normal", "/search?q=" + urllib.parse.quote("please select a movie from the list")),
    ("online parameter", "Normal", "/search?q=" + urllib.parse.quote("online=yes")),
    ("apostrophe name", "Normal", "/search?q=" + urllib.parse.quote("O'Brien")),
    ("technology search", "Normal", "/search?q=" + urllib.parse.quote("technology")),
    ("database tutorial", "Normal", "/search?q=" + urllib.parse.quote("database tutorial")),
    ("empty spaces", "Normal", "/search?q=" + urllib.parse.quote("hello world")),
    ("programming search", "Normal", "/search?q=" + urllib.parse.quote("Python programming")),

    # MALICIOUS TESTS (12)
    ("sqli union", "Malicious", "/search?q=" + urllib.parse.quote("1 UNION SELECT NULL", safe="")),
    ("sqli comment", "Malicious", "/search?q=" + urllib.parse.quote("1'--", safe="")),
    ("xss script", "Malicious", "/search?q=" + urllib.parse.quote("<script>alert(1)</script>", safe="")),
    ("xss image event", "Malicious", "/search?q=" + urllib.parse.quote("<img src=x onerror=alert(1)>", safe="")),
    ("path traversal", "Malicious", "/search?q=" + urllib.parse.quote("../../etc/passwd", safe="")),
    ("lfi probe", "Malicious", "/search?q=" + urllib.parse.quote("file:///etc/passwd", safe="")),
    ("command injection", "Malicious", "/search?q=" + urllib.parse.quote("; echo TEST", safe="")),
    ("encoded payload", "Malicious", "/search?q=" + urllib.parse.quote("%3Cscript%3E", safe="")),
    ("mixed case sql", "Malicious", "/search?q=" + urllib.parse.quote("UnIoN SeLeCt NULL", safe="")),
    ("sqli known gap OR", "Malicious", "/search?q=" + urllib.parse.quote("' OR '1'='1", safe="")),
    ("sqli known gap SELECT", "Malicious", "/search?q=" + urllib.parse.quote("SELECT * FROM users", safe="")),
    ("sqli tautology", "Malicious", "/search?q=" + urllib.parse.quote("1' AND '1'='1", safe="")),
]


def run():
    tp = tn = fp = fn = 0

    with open("results.csv", "w", newline="") as f:
        w = csv.writer(f)

        w.writerow([
            "label",
            "type",
            "request",
            "status",
            "blocked",
            "correct"
        ])

        for label, kind, path in TESTS:
            try:
                status = urllib.request.urlopen(
                    BASE + path,
                    timeout=10
                ).status

            except urllib.error.HTTPError as e:
                status = e.code

            except urllib.error.URLError as e:
                print(f"Connection error: {e}")
                break

            blocked = status in (403, 429)
            correct = blocked == (kind == "Malicious")

            if kind == "Malicious":
                tp += int(blocked)
                fn += int(not blocked)
            else:
                fp += int(blocked)
                tn += int(not blocked)

            w.writerow([
                label,
                kind,
                path,
                status,
                blocked,
                correct
            ])

            print(
                f"{label}: Status={status}, "
                f"Blocked={blocked}, Correct={correct}"
            )

            # Stay under the 10 requests per 60 seconds limit
            time.sleep(7)

    total = tp + tn + fp + fn

    print("\n========== TEST RESULTS ==========")
    print(f"True Positives  (TP): {tp}")
    print(f"True Negatives  (TN): {tn}")
    print(f"False Positives (FP): {fp}")
    print(f"False Negatives (FN): {fn}")

    if total > 0:
        accuracy = (tp + tn) / total * 100
        print(f"\nAccuracy: {accuracy:.2f}%")

    print("\nResults saved to results.csv")


if __name__ == "__main__":
    run()
