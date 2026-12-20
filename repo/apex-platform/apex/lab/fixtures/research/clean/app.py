# Clean counterpart of the vulnerable research fixture.
import sqlite3
from flask import Flask, request

app = Flask(__name__)


@app.route("/lookup")
def lookup():
    term = request.args.get("q")
    db = sqlite3.connect("lab.db")
    return db.execute("SELECT * FROM items WHERE name = ?", (term,)).fetchall()


@app.route("/run")
def run_command():
    size = int(request.args.get("size", "10"))
    return str(size)
