"""The database, grouped by the Milestone 1 code, must give the same counts as Milestone 1 reading the logs."""
import gzip
import random
import sys

from conftest import ROOT
from helpers import good
from threatloom import ingest

sys.path.insert(0, str(ROOT / "tools"))
import group_counts  # noqa: E402

PROGRAMS = ["wget", "curl", "tftp", "busybox wget", "nohup curl", "perl", "python"]


def test_database_gives_the_same_counts_as_milestone_1(tmp_path, monkeypatch):
    """12 made-up campaigns: each has its own host or file, some share source IPs or templates."""
    rng, logs = random.Random(3), tmp_path / "in"
    logs.mkdir()
    for day in range(3):
        lines = []
        for s in range(80):
            n = rng.randrange(12)
            who = dict(session=f"d{day}s{s}", src_ip=f"1.2.{n if rng.random() < 0.97 else 0}.{rng.randrange(1, 9)}")
            lines.append(good(**who, input=f"{PROGRAMS[n % 7]} -{'x' * n} http://1.3.3.{n}/a"))
            if rng.random() < 0.5:
                lines.append(good(**who, input=rng.choice(["id", "uname -a", "w; cat /proc/cpuinfo"])))
            if rng.random() < 0.3:
                lines.append(good(**who, eventid="cowrie.session.file_download", shasum=f"{n + 10}" * 32))
        (logs / f"{day}.json.gz").write_bytes(gzip.compress(b"".join(lines)))
    monkeypatch.setattr(ingest, "DATA_DIR", tmp_path)
    monkeypatch.setenv("THREATLOOM_HASH_KEY", "k" * 32)
    assert ingest.main(["ingest", str(logs), "--out", str(tmp_path / "x.duckdb"), "--workers", "1"]) == 0

    old = group_counts.m1.Counter()
    group_counts.m1.cowrie(str(logs), old)
    want, got = old.report(), group_counts.report(str(tmp_path / "x.duckdb"))
    assert want["usable_A"] > want["usable_C"] > 1          # enough variety for a mismatch to show
    for key in ("events", "files", "command_groups", "templates", "groups_with_artefact", "usable_A", "usable_C", "usable_C_skeleton"):
        assert got[key] == want[key], key
