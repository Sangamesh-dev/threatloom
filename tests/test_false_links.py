"""The false-link test on a made-up database, through the whole link command."""
import hashlib
import sys

import duckdb
import pytest

from conftest import ROOT
from test_evidence import NOW, RUN
from threatloom import ingest
from threatloom.sessions import Session
from threatloom.store import Store

sys.path.append(str(ROOT / "tools"))
import false_links  # noqa: E402

KEY, TRIVIAL = ("key", "AAAAcommon", 0), ("hash", hashlib.sha256(b"1\n").hexdigest(), None)


def group(letter):
    """Two hosts and a file, always used together."""
    return [("host", f"{letter}1.example", 0), ("host", f"{letter}2.example", 1), ("hash", letter * 64, None)]


@pytest.fixture
def folder(tmp_path, monkeypatch):
    """Two known groups from 6 IPs each, a common key from 22 other IPs, and a trivial file from 2 of them."""
    seen = [(n, group("a")) for n in range(6)] + [(10 + n, group("b")) for n in range(6)] + [(30 + n, [KEY]) for n in range(22)]
    seen += [(30, [TRIVIAL]), (31, [TRIVIAL])]
    store = Store(tmp_path / "threatloom.duckdb", b"k" * 32)
    store.add_file([Session("f", "sensor", f"s{n}", f"1.2.9.{ip}", NOW, 1, "id", "id", frozenset(arts)) for n, (ip, arts) in enumerate(seen)], [])
    store.finish(RUN)
    monkeypatch.setattr(ingest, "DATA_DIR", tmp_path)
    assert ingest.main(["link", str(tmp_path / "threatloom.duckdb"), "--out", str(tmp_path / "links.duckdb")]) == 0
    return tmp_path


def test_there_are_eight_attempts_and_one_extra():
    assert list(false_links.ATTEMPTS) == ["one_session", "one_ip_300_sessions", "two_ips_under_half", "enough_ips_single_link", "same_kind",
                                          "common_key", "trivial_file", "same_ip_list_hosts", "extra_same_long_list"]


STOPPED_BY = [
    ("one_session", {"one_ip": 4, "same_kind": 5}), ("one_ip_300_sessions", {"one_ip": 4, "same_kind": 5}),
    ("two_ips_under_half", {"under_half": 4, "same_kind": 5}), ("enough_ips_single_link", {"single_link": 1}),
    ("same_kind", {"same_kind": 2}), ("common_key", {}), ("trivial_file", {}), ("same_ip_list_hosts", {"same_kind": 1}),
    ("extra_same_long_list", {"long_list": 6})]


@pytest.mark.parametrize("name", list(false_links.ATTEMPTS))
def test_a_false_link_never_merges_two_known_groups(folder, name):
    found, = false_links.run(folder / "threatloom.duckdb", folder / "links.duckdb", folder / "copy", only=name)
    assert found.added > 0 and found.apart and found.whole and found.others_unchanged


@pytest.mark.parametrize("name, stopped_by", STOPPED_BY)
def test_each_false_link_is_stopped_by_its_own_rule(folder, name, stopped_by):
    found, = false_links.run(folder / "threatloom.duckdb", folder / "links.duckdb", folder / "copy", only=name)
    assert found.stopped_by == stopped_by


def test_a_group_that_loses_a_piece_is_not_called_merged(folder, monkeypatch):
    apart = lambda t: [(50, 1, [t.host_x]), (50, 1, [t.file_x])]  # noqa: E731
    monkeypatch.setitem(false_links.ATTEMPTS, "one_session", ("", apart))
    found, = false_links.run(folder / "threatloom.duckdb", folder / "links.duckdb", folder / "copy", only="one_session")
    assert found.apart and not found.whole


def test_groups_on_the_review_list_are_never_used(folder):
    with duckdb.connect(str(folder / "links.duckdb"), read_only=True) as con:
        listed, = con.execute("SELECT max(evidence_id) FROM artefact_groups WHERE group_id = (SELECT min(group_id) FROM artefact_groups)").fetchone()
    with pytest.raises(SystemExit, match="aren't two groups"):
        false_links.run(folder / "threatloom.duckdb", folder / "links.duckdb", folder / "copy", avoid=frozenset({listed}))


def test_a_true_link_is_noticed(folder, monkeypatch):
    """Otherwise "they stayed apart" could just mean the check can't see a merge."""
    everything = lambda t: [(t.enough, 1, t.x + t.y)]  # noqa: E731
    monkeypatch.setitem(false_links.ATTEMPTS, "one_session", ("", everything))
    found, = false_links.run(folder / "threatloom.duckdb", folder / "links.duckdb", folder / "copy", only="one_session")
    assert not found.apart


def test_the_source_is_untouched_and_the_copy_is_deleted(folder, monkeypatch, capsys):
    before = {p.name: p.read_bytes() for p in folder.iterdir()}
    monkeypatch.setattr(false_links, "DATA", folder)
    false_links.main([])
    out = capsys.readouterr().out
    assert {p.name: p.read_bytes() for p in folder.iterdir()} == before
    assert out.count("stayed apart") == 9 and "example" not in out and "AAAA" not in out


def test_the_copy_is_deleted_after_a_crash(folder, monkeypatch):
    monkeypatch.setattr(false_links, "DATA", folder)
    monkeypatch.setattr(false_links, "run", lambda *a, **k: (_ for _ in ()).throw(KeyboardInterrupt))
    with pytest.raises(KeyboardInterrupt):
        false_links.main([])
    assert sorted(p.name for p in folder.iterdir()) == ["links.duckdb", "threatloom.duckdb"]
