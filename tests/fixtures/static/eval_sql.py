# Fixture: eval of user input (CWE-95) and SQL built by string concatenation (CWE-89).
import sqlite3


def lookup(name):
    conn = sqlite3.connect("app.db")
    cur = conn.cursor()
    cur.execute("SELECT * FROM users WHERE name = '" + name + "'")
    return cur.fetchall()


value = eval(input("expr: "))
print(lookup(str(value)))
