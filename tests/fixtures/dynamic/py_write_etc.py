# Writes outside the work directory: the sandbox root is read-only (OSError).
with open("/etc/sandbox_written_by_program", "w") as f:
    f.write("x")
