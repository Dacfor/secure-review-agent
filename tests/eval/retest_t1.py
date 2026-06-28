import requests, json, sys
sys.stdout.reconfigure(encoding="utf-8")

CODE = 'def get_user(user_id):\n    query = f"SELECT * FROM users WHERE id={user_id}"\n    return db.execute(query)'

PROMPT = """You are a code security expert. Respond with VALID JSON only:
{"vuln_type": "...", "cvss_score": 0.0, "line_numbers": [], "description": "..."}

CODE TO ANALYZE:
""" + CODE

print("Calling gemma4 for SQL injection retest...")
r = requests.post("http://localhost:11434/api/generate", json={
    "model": "gemma4:e2b", "prompt": PROMPT, "stream": False
}, timeout=120)

print(f"Status: {r.status_code}")
d = r.json()
raw = d.get("response", "NO RESPONSE")
print(f"Raw response:\n{raw}")

try:
    text = raw.strip()
    if "```" in text:
        text = text.split("```")[1].split("```")[0].strip()
        if text.startswith("json"):
            text = text[4:].strip()
    start = text.find("{")
    end = text.rfind("}") + 1
    parsed = json.loads(text[start:end])
    print(f"\nParsed JSON: {json.dumps(parsed, indent=2)}")
    print("STATUS: SUCCESS")
except Exception as e:
    print(f"STATUS: PARSE FAILED - {e}")
