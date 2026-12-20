# INTENTIONALLY VULNERABLE research fixture. Local laboratory use only.
import os
import sqlite3
from flask import Flask, request

app = Flask(__name__)


@app.route("/lookup")
def lookup():
    term = request.args.get("q")
    db = sqlite3.connect("lab.db")
    return db.execute("SELECT * FROM items WHERE name = '%s'" % term).fetchall()


@app.route("/run")
def run_command():
    cmd = request.args.get("cmd")
    return os.popen(cmd).read()
