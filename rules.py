
import re

RULES = {
    "SQLi": [
        r"(\bor\b|\band\b)\s+\d+\s*=\s*\d+",
        r"union\s+select",
        r"'\s*(--|#)",
        r"\b(drop|delete)\s+(table|from)\b|\binsert\s+into\b",
    ],

    "XSS": [
        r"<script.*?>",
        r"\bon(error|load|click|mouseover|focus)\s*=",
        r"javascript\s*:",
        r"<iframe\b",
        r"<img\b",
    ],

    "Traversal": [
        r"\.\./",
        r"\.\.\\",
        r"%2e%2e%2f",
        r"%2e%2e%5c",
    ],

    "LFI": [
        r"/etc/passwd",
        r"\bboot\.ini\b",
        r"php://",
        r"php:\\",
    ],

    "CommandInjection": [
        # Detect common shell command separators and substitution syntax
        r"[;&|]{1,2}\s*(?:cat|whoami|id|ls|dir|pwd|wget|curl|rm|ping|nc)\b",
        r"`[^`]+`",
        r"\$\([^)]*\)",
    ],
}


def check(text):
    if not isinstance(text, str):
        return None

    for category, patterns in RULES.items():
        for pattern in patterns:
            if re.search(pattern, text, re.IGNORECASE):
                return category

    return None
