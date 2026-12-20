import sqlite3
import tempfile


def lookup_user(name):
    return run_query("SELECT * FROM users WHERE name = '%s'" % name)


def run_query(sql):
    connection = sqlite3.connect("users.db")
    return connection.execute(sql).fetchall()


def remember(item, bucket=[]):
    bucket.append(item)
    return bucket


def dead_branch():
    return 1
    value = 2
    return value


def unsafe_temp():
    return tempfile.mktemp()


def force_admin(user):
    assert user.is_admin
    return True


def best_effort():
    try:
        return 1
    except Exception:
        pass
