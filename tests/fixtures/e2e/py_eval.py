# Fixture: evaluates its standard input as a Python expression (CWE-95).
import sys

expression = sys.stdin.read()
print(eval(expression))
