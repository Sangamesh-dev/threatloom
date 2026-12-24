"""The false-link test: try to trick two known artefact groups into joining, one attempt at a time.

  python tools/false_links.py    run every attempt on a temporary copy of the real database, then delete the copy

The groups are picked by a fixed rule, and only from groups with no piece in the evidence review list. Prints counts only.
"""
import shutil
import sys
import tempfile
from collections import Counter, defaultdict
from pathlib import Path
from typing import NamedTuple

import duckdb

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from draw_review import LISTS, read_list  # noqa: E402
from threatloom.evidence import LIST_SIZE, TRIVIAL_HASHES  # noqa: E402
from threatloom.ingest import main as threatloom  # noqa: E402

DATA = Path(__file__).resolve().parents[1] / "data"
PADS = [f"false-host-{n}" for n in range(1000)]


class Target(NamedTuple):
    x: list[str]              # every piece of evidence in the first known group
    y: list[str]
    host_x: str
    file_x: str
    host_y: str
    file_y: str
    enough: int               # this many new IPs always reach half of any piece in either group
    common: str               # the common artefact seen from the most IPs
    trivial: str              # the trivial file seen from the fewest IPs, so the common rule can't be what stops it


def _lists(t: Target, same: bool) -> list[tuple]:
    """One IP each, naming both groups' hosts inside one long list. The other hosts differ from IP to IP unless same."""
    return [(1, 1, [t.file_x, t.file_y], [t.host_x, t.host_y, *PADS[LIST_SIZE * i:LIST_SIZE * (i + 1)]]) for i in ([0] * t.enough if same else range(t.enough))]


# What each attempt does, and its sessions: (new IPs, sessions from each, artefacts, hosts named together in one command)
ATTEMPTS = {
    "one_session": ("One session holds everything from both groups", lambda t: [(1, 1, t.x + t.y)]),
    "one_ip_300_sessions": ("One IP repeats that in 300 sessions", lambda t: [(1, 300, t.x + t.y)]),
    "two_ips_under_half": ("Two IPs do it, still under half of each artefact's IPs", lambda t: [(2, 1, t.x + t.y)]),
    "enough_ips_single_link": ("Enough IPs to reach half, but only one link: one group's host with the other's file",
                               lambda t: [(t.enough, 1, [t.host_x, t.file_y])]),
    "same_kind": ("Enough IPs use both groups' hosts together, and others use both groups' files together",
                  lambda t: [(t.enough, 1, [t.host_x, t.host_y]), (t.enough, 1, [t.file_x, t.file_y])]),
    "common_key": ("Both groups use an artefact that over 1% of all IPs have", lambda t: [(t.enough, 1, [*t.x, t.common]), (t.enough, 1, [*t.y, t.common])]),
    "trivial_file": ("Both groups drop the same trivial file", lambda t: [(t.enough, 1, [*t.x, t.trivial]), (t.enough, 1, [*t.y, t.trivial])]),
    "same_ip_list_hosts": ("Both groups' hosts are named inside long lists, different for each IP, next to both files", lambda t: _lists(t, False)),
    "extra_same_long_list": ("Extra: both groups name exactly the same long list",
                             lambda t: [(t.enough, 1, group, PADS[:LIST_SIZE]) for group in (t.x, t.y)]),
}


class Result(NamedTuple):
    name: str
    added: int                # false sessions
    apart: bool               # no piece of one group ended up with a piece of the other
    whole: bool               # neither group lost a piece
    others_unchanged: bool
    stopped_by: dict[str, int]


def _groups(links: Path) -> dict[str, str]:
    with duckdb.connect(str(links), read_only=True) as con:
        return {e: g for g, e in con.execute("SELECT group_id, evidence_id FROM artefact_groups").fetchall()}


def _pick(source: Path, links: Path, avoid: set[str]) -> Target:
    """The first two groups, in ID order, that hold a host and a file, with every piece seen from 3 or more IPs."""
    with duckdb.connect(str(links), read_only=True) as con:
        evidence = {i: (kind, ips) for i, kind, ips in con.execute("SELECT evidence_id, kind, ips FROM evidence").fetchall()}
        common, = con.execute("SELECT evidence_id FROM evidence WHERE common ORDER BY ips DESC, evidence_id LIMIT 1").fetchone()
    pieces = defaultdict(list)
    for e, g in sorted(_groups(links).items()):
        pieces[g].append(e)
    known = [p for _, p in sorted(pieces.items()) if {"host", "hash"} <= {evidence[e][0] for e in p} and min(evidence[e][1] for e in p) >= 3 and not avoid & set(p)]
    if len(known) < 2:
        sys.exit("There aren't two groups to test with.")
    with duckdb.connect(str(source), read_only=True) as con:
        trivial, = con.execute("""SELECT artefact_id FROM artefacts JOIN session_artefacts USING (artefact_id) JOIN sessions USING (session_key)
            WHERE kind = 'hash' AND value IN (SELECT unnest(?)) GROUP BY 1 ORDER BY count(DISTINCT src_id), 1 LIMIT 1""", [sorted(TRIVIAL_HASHES)]).fetchone()
    first = [next(e for e in p if evidence[e][0] == kind) for p in known[:2] for kind in ("host", "hash")]
    return Target(*known[:2], *first, max(evidence[e][1] for p in known[:2] for e in p), common, trivial)


def _add(copy: Path, sessions: list[tuple]) -> int:
    """Write the false sessions into the copy. All of them run the same script, so similar tooling gets a chance to join them too."""
    rows, held, ip = [], [], 0
    for ips, repeats, artefacts, *together in sessions:
        for _ in range(ips):
            ip += 1
            for _ in range(repeats):
                key = f"false-session-{len(rows)}"
                rows.append((key, f"false-ip-{ip}"))
                held += [(key, a, 1 + n) for n, a in enumerate(artefacts)] + [(key, a, 0) for hosts in together for a in hosts]
    with duckdb.connect(str(copy)) as con:
        con.execute("INSERT INTO artefacts SELECT p, 'host', p FROM unnest(?::VARCHAR[]) t(p)", [PADS])
        con.execute("""INSERT INTO sessions SELECT unnest(?), 'false', 'false', unnest(?), TIMESTAMP '2025-01-01', 1, (SELECT min(template_id) FROM templates)""",
                    [list(c) for c in zip(*rows)])
        con.execute("INSERT INTO session_artefacts SELECT unnest(?), unnest(?), unnest(?)", [list(c) for c in zip(*held)])
    return len(rows)


def _remove(copy: Path) -> None:
    with duckdb.connect(str(copy)) as con:
        for table, column in (("session_artefacts", "session_key"), ("sessions", "session_key"), ("artefacts", "artefact_id")):
            con.execute(f"DELETE FROM {table} WHERE starts_with({column}, 'false-')")


def _parts(groups: dict[str, str]) -> set[frozenset]:
    out = defaultdict(set)
    for e, g in groups.items():
        out[g].add(e)
    return set(map(frozenset, out.values()))


def run(source: Path, links: Path, folder: Path, only: str = "", avoid: frozenset = frozenset()) -> list[Result]:
    """Try each attempt on a copy of source made inside folder, through the whole link command."""
    folder.mkdir(exist_ok=True)
    copy, out, target, results = folder / "copy.duckdb", folder / "links.duckdb", _pick(source, links, avoid), []
    shutil.copyfile(source, copy)
    before, (x, y) = _groups(links), map(set, target[:2])
    for name, (_, sessions) in ATTEMPTS.items():
        if only not in ("", name):
            continue
        added = _add(copy, sessions(target))
        if threatloom(["link", str(copy), "--out", str(out)]):
            sys.exit("The link command failed on the copy.")
        after = _groups(out)
        with duckdb.connect(str(out), read_only=True) as con:
            made_up = {e for e, in con.execute("SELECT evidence_id FROM evidence").fetchall()} - before.keys()
            stopped = Counter(d for a, b, d in con.execute("SELECT evidence_a, evidence_b, decision FROM group_links").fetchall()
                              if (a in x and b in y) or (a in y and b in x) or (made_up & {a, b}))
        others = {e: g for e, g in after.items() if e in before.keys() - x - y}
        results.append(Result(name, added, not {after.get(e) for e in x} & {after.get(e) for e in y}, {frozenset(x), frozenset(y)} <= _parts(after),
                              _parts(others) == _parts({e: before[e] for e in before.keys() - x - y}), dict(stopped)))
        _remove(copy)
    return results


def main(argv: list[str]) -> None:
    if argv:
        sys.exit(__doc__)
    review = DATA / "review" / f"{LISTS['evidence']}.csv"
    avoid = frozenset(r["evidence_id"] for r in read_list(review)) if review.exists() else frozenset()
    with tempfile.TemporaryDirectory(dir=DATA, prefix="false-links-") as folder:
        results = run(DATA / "threatloom.duckdb", DATA / "links.duckdb", Path(folder), avoid=avoid)
    for r in results:
        print(f"{r.name}: {ATTEMPTS[r.name][0]}. {r.added} false sessions.\n    {'stayed apart' if r.apart else 'MERGED'}, {'both still whole' if r.whole else 'but at least one lost a piece'}, "
              f"other groups {'unchanged' if r.others_unchanged else 'CHANGED'}, refused links {r.stopped_by or 'none: the artefact never counts'}")


if __name__ == "__main__":
    main(sys.argv[1:])
