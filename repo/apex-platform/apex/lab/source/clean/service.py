import sqlite3
import tempfile


def lookup_user(name):
    return run_query(name)


def run_query(name):
    connection = sqlite3.connect("users.db")
    return connection.execute("SELECT * FROM users WHERE name = ?", (name,)).fetchall()


def remember(item, bucket=None):
    if bucket is None:
        bucket = []
    bucket.append(item)
    return bucket


def live_branch():
    return 1


def safe_temp():
    handle = tempfile.NamedTemporaryFile(delete=False)
    return handle.name


def is_admin(user):
    if not user.is_admin:
        raise PermissionError("administrator required")
    return True
