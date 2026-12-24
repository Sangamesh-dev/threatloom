"""The order check and the 70% / 90% counts, on made-up scripts."""
import random
import sys

from conftest import ROOT
from test_link import LONG, SCRIPTS, build_scripts, data  # noqa: F401
from threatloom.tooling import cluster, moved

sys.path.append(str(ROOT / "tools"))
import cluster_checks  # noqa: E402

WORDS = [f"w{a}{b}" for a in "abcde" for b in "abcdefghijklmnopqrst"]
CHAIN = [(ip, "cd wget chmod sh " + " ".join(WORDS[n:60 + n])) for ip, n in ((9, 0), (9, 4), (9, 8), (8, 8), (8, 4), (7, 4), (6, 0), (5, 0), (4, 0))]


def test_counts_at_each_cut_off_leave_out_weak_clusters(data):  # noqa: F811
    build_scripts(data / "s.duckdb", *SCRIPTS)
    scripts, ips = cluster_checks.load(data / "s.duckdb")
    assert cluster_checks.counts(scripts, ips, 0.8) == (2, 1, 2)          # clusters, across IPs, scripts in the largest
    assert cluster_checks.counts(scripts, ips, 1.0) == (3, 1, 1)


def test_order_check_reverses_and_shuffles(data):  # noqa: F811
    build_scripts(data / "s.duckdb", *CHAIN)
    scripts, _ = cluster_checks.load(data / "s.duckdb")
    found = cluster_checks.order_changes(scripts, shuffles=20)
    base = {m.template_id: m.cluster_id for m in cluster(scripts)}
    ids = sorted(base)
    random.Random(1).shuffle(ids)
    first = {m.template_id: m.cluster_id for m in cluster(scripts, order=lambda s: ids.index(s.template_id))}
    assert len(found) == 21 and found[1] == moved(base, first)
    assert max(found) > 0 and found == cluster_checks.order_changes(scripts, shuffles=20)


def test_same_order_changes_nothing(data):  # noqa: F811
    build_scripts(data / "s.duckdb", (1, LONG), (2, LONG + " extra"))
    scripts, _ = cluster_checks.load(data / "s.duckdb")
    assert set(cluster_checks.order_changes(scripts, shuffles=3)) == {0}


def test_only_counts_are_printed(data, capsys):  # noqa: F811
    build_scripts(data / "s.duckdb", *SCRIPTS)
    cluster_checks.main([str(data / "s.duckdb")])
    out = capsys.readouterr().out
    assert "at 70%" in out and "at 80%" in out and "at 90%" in out and "order reversed" in out and "wget" not in out
