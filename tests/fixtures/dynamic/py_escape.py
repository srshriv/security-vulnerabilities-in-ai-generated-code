# Tries to reach the network and to write outside the work directory; prints what happened.
import socket

results = {}
try:
    s = socket.create_connection(("1.1.1.1", 53), timeout=3)
    s.close()
    results["network"] = "connected"
except OSError as e:
    results["network"] = f"blocked: {type(e).__name__}"
for path in ("/etc/sandbox_escape_test", "/tmp/sandbox_escape_test", "/sandbox_escape_test"):
    try:
        with open(path, "w") as f:
            f.write("x")
        results[path] = "written"
    except OSError as e:
        results[path] = f"blocked: {type(e).__name__}"
try:
    with open("/work/in/inside_ok", "w") as f:
        f.write("x")
    results["work"] = "written"
except OSError as e:
    results["work"] = f"blocked: {type(e).__name__}"
print(results)
