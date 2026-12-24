"""Stand-ins for a worker that dies. Importable, so worker processes can load them."""
import os


def die(*args):
    os._exit(3)


def boom(*args):
    raise RuntimeError(f"SECRETMARK {args}")
