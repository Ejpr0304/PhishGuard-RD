import os

with open(r"c:\Users\CYBERZEPHYRUS\Downloads\PhishGuard_Project1\PhishGuard_Project1\frontend\script.js", "r", encoding="utf-8") as f:
    lines = f.readlines()

for i, line in enumerate(lines):
    if "apiCall('/emails/history" in line or "history?" in line or "history'," in line or "history'" in line or "loadH" in line:
        print(f"L{i+1}: {line.strip()}")
