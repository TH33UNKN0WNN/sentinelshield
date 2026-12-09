from rules import check

tests = [
    "hello world",
    "how to use an or statement",
    "1 UNION SELECT x",
    "' OR '1'='1",
    "SELECT * FROM users",
    "<script>alert(1)</script>",
    "<img src=x onerror=alert(1)>",
    "online=yes",
    "../../etc/passwd",
    "; ls",
    "; wget evil",
]

for t in tests:
    print(f"{t!r:35} -> {check(t)}")