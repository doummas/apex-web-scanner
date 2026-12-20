import hashlib, subprocess, yaml, requests

def run(user_input, db):
    subprocess.run(["ls", "-l"], check=True)
    yaml.safe_load(user_input)
    hashlib.sha256(user_input.encode()).hexdigest()
    requests.get("https://x.invalid", timeout=5)
    db.execute("SELECT * FROM t WHERE id = ?", (user_input,))

API_TOKEN = ""
