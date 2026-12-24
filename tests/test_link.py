"""The link command, end to end on made-up databases."""
import shutil
from datetime import datetime, timezone

import duckdb
import pytest

from crashes import boom
from threatloom import ingest, link
from threatloom.masking import RULES_VERSION
from threatloom.sessions import Session
from threatloom.store import Store
from threatloom.tooling import cluster

MARK = "SECRETMARK"
NOW = datetime(2025, 7, 1, 10, tzinfo=timezone.utc)
TABLES = ("evidence", "evidence_members", "artefact_groups", "group_links", "tooling_clusters", "cluster_members", "cluster_evidence", "script_families", "cluster_families")


@pytest.fixture
def data(tmp_path, monkeypatch):
    """A temporary data folder, with a quote in its name, holding a session database: 30 sessions, 3 IPs, 1 host."""
    folder = tmp_path / "o'data"
    folder.mkdir()
    monkeypatch.setattr(ingest, "DATA_DIR", folder)
    build(folder / "s.duckdb")
    return folder


def build(path, sessions=30, ips=3):
    store = Store(path, b"k" * 32)
    store.add_file([Session("f", "sensor", f"s{n}", f"1.2.9.{n % ips}", NOW, 1, f"id {MARK}", "id", frozenset({("host", f"{MARK}.example", 0)}))
                    for n in range(sessions)], [])
    store.finish(dict(input_name="in", input_bytes=1, files=1, rules_version=RULES_VERSION, started_at=NOW, lines=1, events=1, other_events=0))


def change(path, sql):
    with duckdb.connect(str(path)) as con:
        con.execute(sql)


def run(data, source="s.duckdb", out="l.duckdb"):
    return ingest.main(["link", str(data / source), "--out", str(data / out)])


def dump(path, *tables):
    with duckdb.connect(str(path), read_only=True) as con:
        return {t: con.execute(f"SELECT * FROM {t}").fetchall() for t in tables or TABLES}


def test_link_stores_evidence_and_members_not_pairs(data, capsys):
    assert run(data) == 0
    got = dump(data / "l.duckdb")
    assert {t: len(rows) for t, rows in got.items() if rows} == {"evidence": 1, "evidence_members": 30, "artefact_groups": 1, "tooling_clusters": 1, "cluster_members": 1}
    (row,), = dump(data / "l.duckdb", "link_runs").values()
    assert row[:4] == ("s.duckdb", RULES_VERSION, NOW.replace(tzinfo=None), link.LINK_RULES) and row[6:] == (3, 0, 0)
    out = capsys.readouterr().out
    assert "source IPs 3" in out and "1 rare" in out and "0 common" in out and "sessions listed as members 30" in out


LONG = "cd wget chmod sh " + " ".join(f"w{a}{b}" for a in "abc" for b in "abcdefghij")
OTHER = LONG.replace(" w", " z")


def build_scripts(path, *sessions):
    """Each session is (source IP number, script)."""
    store = Store(path, b"k" * 32)
    store.add_file([Session("f", "sensor", f"s{n}", f"1.2.9.{ip}", NOW, 1, text, "cd wget chmod sh" if len(text) > 50 else "wget", frozenset())
                    for n, (ip, text) in enumerate(sessions)], [])
    store.finish(dict(input_name="in", input_bytes=1, files=1, rules_version=RULES_VERSION, started_at=NOW, lines=1, events=1, other_events=0))


SCRIPTS = (1, LONG), (1, LONG + " extra"), (2, LONG + " extra"), (3, OTHER), (3, OTHER), (4, "wget <url>"), (5, "wget <url>")


def test_every_template_is_in_exactly_one_cluster(data):
    build_scripts(data / "s.duckdb", *SCRIPTS)
    assert run(data) == 0
    templates = {t[0]: t[1] for t in dump(data / "s.duckdb", "templates")["templates"]}
    got = dump(data / "l.duckdb")
    assert sorted(m[1] for m in got["cluster_members"]) == sorted(templates)
    joined = {frozenset(templates[m[1]] for m in got["cluster_members"] if m[0] == c[0]) for c in got["tooling_clusters"]}
    assert joined == {frozenset({LONG, LONG + " extra"}), frozenset({OTHER}), frozenset({"wget <url>"})}
    assert all(m[2] >= 0.8 for m in got["cluster_members"])
    explained = {e[1] for e in got["cluster_evidence"]}
    assert explained == {t for t, text in templates.items() if text != "wget <url>"}


def test_cluster_counts_ips_once(data):
    build_scripts(data / "s.duckdb", *SCRIPTS)
    assert run(data) == 0
    counts = sorted(c[1:] for c in dump(data / "l.duckdb", "tooling_clusters")["tooling_clusters"])
    assert counts == [(1, 1, 2, False), (1, 2, 2, True), (2, 2, 3, False)]       # templates, IPs, sessions, weak


def test_headline_leaves_out_weak_and_single_ip_clusters(data, capsys):
    build_scripts(data / "s.duckdb", *SCRIPTS)
    assert run(data) == 0
    out = capsys.readouterr().out
    assert "tooling clusters across IPs 1" in out and "from one IP 1" in out and "weak, short scripts 1 (1 across IPs)" in out


def test_artefacts_never_change_the_clusters(data):
    build_scripts(data / "s.duckdb", *SCRIPTS)
    assert run(data) == 0
    before = dump(data / "l.duckdb", "tooling_clusters", "cluster_members", "cluster_evidence")
    change(data / "s.duckdb", "INSERT INTO artefacts VALUES ('a', 'host', 'h.example'); INSERT INTO session_artefacts SELECT session_key, 'a', 0 FROM sessions")
    assert run(data) == 0
    assert dump(data / "l.duckdb", *before) == before and dump(data / "l.duckdb")["evidence"]


def test_two_runs_give_identical_tables(data):
    assert run(data) == run(data, out="l2.duckdb") == 0
    assert dump(data / "l.duckdb") == dump(data / "l2.duckdb")


@pytest.mark.parametrize("source", ["unfinished", "old_rules", "not_a_database", "missing"])
def test_unfinished_or_old_source_is_refused(data, capsys, source):
    assert run(data) == 0
    before, bad = (data / "l.duckdb").read_bytes(), data / "bad.duckdb"
    if source == "not_a_database":
        bad.write_text(MARK * 1000)
    elif source != "missing":
        shutil.copy(data / "s.duckdb", bad)
        change(bad, "DELETE FROM runs" if source == "unfinished" else "UPDATE runs SET rules_version = 'm1'")
    capsys.readouterr()
    assert run(data, "bad.duckdb") == 1
    seen = capsys.readouterr()
    assert "error: bad.duckdb" in seen.err and MARK not in seen.out + seen.err
    assert (data / "l.duckdb").read_bytes() == before
    assert sorted(p.name for p in data.iterdir()) == ["bad.duckdb"] * (source != "missing") + ["l.duckdb", "s.duckdb"]


def test_output_cannot_replace_the_source(data):
    before = (data / "s.duckdb").read_bytes()
    assert run(data, out="s.duckdb") == 1
    assert (data / "s.duckdb").read_bytes() == before


def test_output_outside_data_is_refused(data):
    assert run(data, out="../l.duckdb") == 1
    assert not (data.parent / "l.duckdb").exists()


def test_crash_keeps_the_old_file_and_prints_nothing_raw(data, capsys, monkeypatch):
    assert run(data) == 0
    before = (data / "l.duckdb").read_bytes()
    monkeypatch.setattr(link, "find_evidence", boom)
    assert run(data) == 1
    seen = capsys.readouterr()
    assert "RuntimeError" in seen.err and MARK not in seen.out + seen.err
    assert (data / "l.duckdb").read_bytes() == before and not list(data.glob("*.tmp*"))


def test_damaged_table_prints_nothing_raw(data, capsys):
    change(data / "s.duckdb", "DROP TABLE artefacts")
    assert run(data) == 1
    seen = capsys.readouterr()
    assert seen.err.startswith("error:") and MARK not in seen.out + seen.err and not (data / "l.duckdb").exists()


def shifted(start):
    """60 numbered words. The further apart two starts are, the less alike the scripts."""
    return "cd wget chmod sh " + " ".join(f"n{chr(97 + n // 26)}{chr(97 + n % 26)}" for n in range(start, start + 60))


# Starts 0, 8 and 16: each step is about 72% alike, so three clusters, but the ends are under 60% alike.
FAMILY = (1, shifted(0)), (1, shifted(0)), (1, shifted(3)), (2, shifted(8)), (3, shifted(16)), (3, shifted(16)), (4, OTHER), (5, "wget <url>"), (6, "wget <url>")


def test_clusters_are_grouped_into_families(data, capsys):
    build_scripts(data / "s.duckdb", *FAMILY)
    assert run(data) == 0
    got = dump(data / "l.duckdb")
    clusters = {c[0]: c for c in got["tooling_clusters"]}
    strong = {c for c, row in clusters.items() if not row[4]}
    assert sorted(c for _, c in got["cluster_families"]) == sorted(strong)                           # each once, and no weak ones
    assert sorted(row[1:] for row in got["script_families"]) == [(1, 1, 1, 1), (3, 4, 3, 6)]         # clusters, templates, IPs, sessions
    assert {f for f, _ in got["cluster_families"]} == {row[0] for row in got["script_families"]}


def test_families_do_not_change_a_cluster(data):
    build_scripts(data / "s.duckdb", *FAMILY)
    assert run(data) == 0
    with duckdb.connect() as con:
        link._attach(con, data / "s.duckdb")
        want = sorted((m.cluster_id, m.template_id, m.similarity) for m in cluster(link.load_scripts(con)))
    assert sorted(dump(data / "l.duckdb")["cluster_members"]) == want


def test_headline_counts_only_families_and_clusters_across_ips(data, capsys):
    build_scripts(data / "s.duckdb", *FAMILY, (7, shifted(0)))                                       # now one of the three clusters has two IPs
    capsys.readouterr()
    assert run(data) == 0
    out = capsys.readouterr().out
    assert "1 script families seen from two or more IPs, holding 1 tooling clusters" in out
    assert "toolset" not in out


def test_similar_tooling_never_merges_artefact_groups(data):
    seen = [(n, "wget a", [("host", "a.example", 0), ("hash", "a" * 64, None)]) for n in range(3)] + [
            (5 + n, "curl b", [("host", "b.example", 0), ("hash", "b" * 64, None)]) for n in range(3)]
    store = Store(data / "s.duckdb", b"k" * 32)
    store.add_file([Session("f", "sensor", f"s{n}", f"1.2.9.{ip}", NOW, 1, text, text, frozenset(arts)) for n, (ip, text, arts) in enumerate(seen)], [])
    store.finish(dict(input_name="in", input_bytes=1, files=1, rules_version=RULES_VERSION, started_at=NOW, lines=1, events=1, other_events=0))
    assert run(data) == 0
    before = dump(data / "l.duckdb", "artefact_groups", "group_links")
    assert len(before["artefact_groups"]) == 4 and len({g for g, _ in before["artefact_groups"]}) == 2
    change(data / "s.duckdb", "UPDATE sessions SET template_id = (SELECT min(template_id) FROM templates)")
    assert run(data) == 0
    assert dump(data / "l.duckdb", *before) == before


def test_artefact_groups_are_counted_by_pieces_of_evidence(data, capsys):
    build(data / "s.duckdb")
    assert run(data) == 0
    assert "artefact groups 1: 1 with one piece of evidence, 0 with two or more, largest 1 pieces" in capsys.readouterr().out
