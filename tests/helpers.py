"""Made-up Cowrie lines. Never real data."""
import json

BASE = {"eventid": "cowrie.command.input", "session": "s1", "src_ip": "1.2.3.4",
        "honeypot_ip": "h1", "ts": "2025-07-01T10:00:00.000000", "input": "id"}


def good(**changes):
    return json.dumps({**BASE, **changes}).encode() + b"\n"


def good_raw(input_json):
    return good(input="@@").replace(b'"@@"', input_json.encode())
