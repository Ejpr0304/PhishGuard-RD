import re

with open(r"c:\Users\CYBERZEPHYRUS\Downloads\PhishGuard_Project1\PhishGuard_Project1\frontend\script.js", "r", encoding="utf-8") as f:
    lines = f.readlines()

print(f"Total lines: {len(lines)}")
for i, line in enumerate(lines):
    if "history" in line.lower() or "historial" in line.lower() or "limit" in line.lower() or "offset" in line.lower():
        print(f"L{i+1}: {line.strip()}")
        if "history" in line.lower():
            # grab surrounding lines
            pass
