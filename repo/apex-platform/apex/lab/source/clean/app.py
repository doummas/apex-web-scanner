from flask import Flask, request
from service import lookup_user

app = Flask(__name__)


@app.route("/user")
def user():
    name = request.args.get("name")
    return lookup_user(name)
