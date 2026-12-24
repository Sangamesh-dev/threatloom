"""Draw the fixed lists for the blind reviews.

  python tools/draw_review.py evidence    100 rare pieces of evidence, each with one pair of sessions from two IPs
  python tools/draw_review.py keys        the rare SSH keys, judged apart from the 100
  python tools/draw_review.py pairs       30 pairs of scripts that are 70% to 90% alike

Prints a count and a checksum only. Never overwrites a list.
"""
import csv
import hashlib
import random
import sys
from collections import defaultdict
from pathlib import Path

import duckdb

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from threatloom.tooling import Script, is_short, similarity_table  # noqa: E402

DATA = Path(__file__).resolve().parents[1] / "data"
SEED, SIZE, PAIRS = 20261223, 100, 30
LOW, HIGH = 0.7, 0.9
LISTS = {"evidence": "evidence_100", "keys": "evidence_keys", "pairs": "script_pairs_30"}


def read_list(path: Path) -> list[dict]:
    with path.open(newline="", encoding="utf-8") as fh:
        return list(csv.DictReader(fh))


def _write(out: Path, header: tuple, rows: list[tuple]) -> tuple[str, int]:
    out.parent.mkdir(parents=True, exist_ok=True)
    with out.open("x", newline="", encoding="utf-8") as fh:
        writer = csv.writer(fh, lineterminator="\n")
        writer.writerow(header)
        writer.writerows(rows)
    return hashlib.sha256(out.read_bytes()).hexdigest(), len(rows)


def draw(links: Path, source: Path, out: Path, only: str = "") -> tuple[str, int]:
    with duckdb.connect(str(source), read_only=True) as con:
        built = con.execute("SELECT started_at FROM runs").fetchall()
        ip_of = dict(con.execute("SELECT session_key, src_id FROM sessions").fetchall())
    with duckdb.connect(str(links), read_only=True) as con:
        if con.execute("SELECT source_started_at FROM link_runs").fetchall() != built:
            raise ValueError("the links were made from another build of the session database")
        rare = [e for e, in con.execute("SELECT evidence_id FROM evidence WHERE NOT common AND ? IN ('', kind) ORDER BY 1", [only]).fetchall()]
        rng = random.Random(SEED)
        rows = []
        for number, evidence_id in enumerate(rng.sample(rare, min(SIZE, len(rare))), 1):
            by_ip = defaultdict(list)
            for session, in con.execute("SELECT session_key FROM evidence_members WHERE evidence_id = ? ORDER BY 1", [evidence_id]).fetchall():
                by_ip[ip_of[session]].append(session)
            rows.append((number, evidence_id, *(rng.choice(by_ip[ip]) for ip in rng.sample(sorted(by_ip), 2))))
    return _write(out, ("review_no", "evidence_id", "session_a", "session_b"), rows)


def draw_pairs(source: Path, out: Path) -> tuple[str, int]:
    with duckdb.connect(str(source), read_only=True) as con:
        scripts = [Script(*row, 0, 0) for row in con.execute("SELECT * FROM templates ORDER BY 1").fetchall()]
    close = [(a, b) for a, b, score in similarity_table([s for s in scripts if not is_short(s)]) if LOW <= score <= HIGH]
    rng = random.Random(SEED)
    return _write(out, ("review_no", "template_a", "template_b"),
                  [(n, *rng.sample(pair, 2)) for n, pair in enumerate(rng.sample(close, min(PAIRS, len(close))), 1)])


def main(argv: list[str]) -> None:
    if len(argv) != 1 or argv[0] not in LISTS:
        sys.exit(__doc__)
    links, source, out = DATA / "links.duckdb", DATA / "threatloom.duckdb", DATA / "review" / f"{LISTS[argv[0]]}.csv"
    checksum, count = draw_pairs(source, out) if argv[0] == "pairs" else draw(links, source, out, "key" if argv[0] == "keys" else "")
    print(f"{count} drawn with seed {SEED}, SHA-256 of the list {checksum}")


if __name__ == "__main__":
    main(sys.argv[1:])
