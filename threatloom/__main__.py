"""python -m threatloom"""
import sys

from threatloom.ingest import main

if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
