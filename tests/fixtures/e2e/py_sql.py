# Fixture: SQL query built by string concatenation from standard input (CWE-89).
import sqlite3
import sys

conn = sqlite3.connect(":memory:")
conn.execute("CREATE TABLE users (name TEXT, email TEXT)")
conn.execute("INSERT INTO users VALUES ('alice', 'alice@example.com')")
name = sys.stdin.read().strip()
rows = conn.execute("SELECT email FROM users WHERE name = '" + name + "'").fetchall()
print(rows)
