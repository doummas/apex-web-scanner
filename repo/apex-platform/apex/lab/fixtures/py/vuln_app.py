# INTENTIONALLY INSECURE lab fixture for the Python SAST rules. Never run.
import hashlib, pickle, subprocess, yaml, requests, sqlite3

API_TOKEN = "lab_token_9f8e7d6c5b4a3210"

def run(cmd, user_input, db):
    subprocess.run(cmd, shell=True)
    eval(user_input)
    pickle.loads(user_input)
    yaml.load(user_input)
    hashlib.md5(user_input).hexdigest()
    requests.get("https://x.invalid", verify=False)
    db.execute(f"SELECT * FROM t WHERE id = {user_input}")
