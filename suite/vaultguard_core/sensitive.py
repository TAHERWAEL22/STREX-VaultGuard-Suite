import re

PATTERNS = {
    "Email address": (re.compile(r"[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}"), 1),
    "Credit card number": (re.compile(r"\b(?:\d[ -]?){13,16}\b"), 5),
    "Egyptian national ID": (re.compile(r"\b[23]\d{13}\b"), 5),
    "Phone number": (re.compile(r"(?<!\d)(?:\+20|0)1[0125]\d{8}(?!\d)"), 2),
    "Password / secret keyword": (re.compile(r"(?i)\b(?:password|passwd|pwd|secret|api[_-]?key)\b\s*[:=]"), 4),
}


def luhn_valid(number):
    digits = [int(d) for d in re.sub(r"\D", "", number)]
    if not 13 <= len(digits) <= 16:
        return False
    total = 0
    for i, d in enumerate(reversed(digits)):
        if i % 2 == 1:
            d *= 2
            if d > 9:
                d -= 9
        total += d
    return total % 10 == 0


def scan_text(text):
    findings = {}
    for name, (pattern, weight) in PATTERNS.items():
        matches = [m.group() for m in pattern.finditer(text)]
        if name == "Credit card number":
            matches = [m for m in matches if luhn_valid(m)]
        if matches:
            findings[name] = (len(matches), weight)
    score = sum(min(count, 5) * weight for count, weight in findings.values())
    if score == 0:
        level = "None"
    elif score < 5:
        level = "Low"
    elif score < 15:
        level = "Medium"
    else:
        level = "High"
    return findings, score, level


def scan_file(path, max_bytes=5_000_000):
    with open(path, "rb") as f:
        data = f.read(max_bytes)
    return scan_text(data.decode("utf-8", errors="ignore"))