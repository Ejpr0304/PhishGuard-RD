import re

def test_heuristics():
    score_total = 0.0
    full_text = "Here is a suspicious link http://bad.com and another http://worst.com"
    patron = r"http://[\w.-]+"
    peso = 20.0
    
    # Current logic
    match = re.search(patron, full_text, re.IGNORECASE)
    if match:
        score_total += float(peso)
        print("Current logic added:", peso)
        
    # Suggested logic
    score_total_new = 0.0
    matches = list(re.finditer(patron, full_text, re.IGNORECASE))
    if matches:
        for m in matches:
            score_total_new += float(peso)
        print("New logic added:", score_total_new)

test_heuristics()
