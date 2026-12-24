"""Two checks on tooling clusters: counts at other cut-offs, for information only, and whether the order of scripts matters.

  python tools/cluster_checks.py [threatloom.duckdb]

Prints counts only and stores nothing.
"""
import random
import statistics
import sys
from collections import defaultdict
from pathlib import Path

import duckdb

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from threatloom.link import _attach, load_scripts  # noqa: E402
from threatloom.tooling import Script, cluster, is_short, moved  # noqa: E402

DATA = Path(__file__).resolve().parents[1] / "data"


def load(source: Path) -> tuple[list[Script], dict[str, set[str]]]:
    """The scripts, and the source IPs that ran each one."""
    ips = defaultdict(set)
    with duckdb.connect() as con:
        _attach(con, source)
        for template, ip in con.execute("SELECT DISTINCT template_id, src_id FROM src.sessions").fetchall():
            ips[template].add(ip)
        return load_scripts(con), ips


def counts(scripts: list[Script], ips: dict[str, set[str]], cutoff: float) -> tuple[int, int, int]:
    """Clusters, clusters across IPs, and scripts in the largest. Weak ones are left out."""
    found = defaultdict(list)
    for m in cluster(scripts, cutoff=cutoff):
        if not m.weak:
            found[m.cluster_id].append(m.template_id)
    across = sum(len(set().union(*(ips[t] for t in group))) > 1 for group in found.values())
    return len(found), across, max(map(len, found.values()), default=0)


def order_changes(scripts: list[Script], shuffles: int) -> list[int]:
    """Scripts that change cluster with the order reversed, then with each shuffle (seeds 1, 2, 3 and so on)."""
    def clusters(order=None):
        return {m.template_id: m.cluster_id for m in cluster(scripts, order)}

    base, orders = clusters(), [list(reversed([m.template_id for m in cluster(scripts)]))]
    for seed in range(1, shuffles + 1):
        ids = sorted(base)
        random.Random(seed).shuffle(ids)
        orders.append(ids)
    out = []
    for ids in orders:
        rank = {t: n for n, t in enumerate(ids)}
        out.append(moved(base, clusters(lambda s: rank[s.template_id])))
    return out


def main(argv: list[str]) -> None:
    scripts, ips = load(Path(argv[0]) if argv else DATA / "threatloom.duckdb")
    print(f"scripts {len(scripts)}, short and weak {sum(map(is_short, scripts))}")
    for cutoff in (0.7, 0.8, 0.9):
        total, across, largest = counts(scripts, ips, cutoff)
        print(f"at {cutoff:.0%}: {total} clusters, {across} across IPs, {largest} scripts in the largest")
    turned, *shuffled = order_changes(scripts, 20)
    print(f"scripts that change cluster: {turned} with the order reversed, "
          f"{min(shuffled)} lowest, {statistics.median(shuffled):.0f} middle, {max(shuffled)} highest over {len(shuffled)} shuffles")


if __name__ == "__main__":
    main(sys.argv[1:])
