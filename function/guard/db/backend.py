"""One switch shared by typed repositories and the legacy document store."""
import os


def selected_mysql():
    backend = os.environ.get("COMPASS_DATABASE", "nosql")
    if backend not in ("nosql", "mysql"):
        raise ValueError("Unsupported Compass database")
    return backend == "mysql"
