"""The blind review draw, on made-up databases."""
import csv
import hashlib
import sys

import pytest

from conftest import ROOT
from test_link import NOW, build, change, data, dump  # noqa: F401
from threatloom import link
from threatloom.masking import RULES_VERSION
from threatloom.sessions import Session
from threatloom.store import Store
from threatloom.tooling import similarity

sys.path.append(str(ROOT / "tools"))
import draw_review  # noqa: E402


@pytest.fixture
def dbs(data):  # noqa: F811
    """130 rare artefacts, each from 3 of 60 IPs, and one common one from every IP."""
    store = Store(data / "s.duckdb", b"k" * 32)
    store.add_file([Session("f", "sensor", f"s{n}", f"1.2.9.{n % 60}", NOW, 1, "id", "id",
                            frozenset({("host", f"h{n % 130}.example", 0), ("key", "everyone", 0)})) for n in range(390)], [])
    store.finish(dict(input_name="in", input_bytes=1, files=1, rules_version=RULES_VERSION, started_at=NOW, lines=1, events=1, other_events=0))
    link.link(data / "s.duckdb", data / "l.duckdb")
    return data / "l.duckdb", data / "s.duckdb", data / "review" / "list.csv"


def read(path):
    with path.open(newline="") as fh:
        return list(csv.DictReader(fh))


def test_draw_is_fixed_by_the_seed(dbs):
    links, source, out = dbs
    first, count = draw_review.draw(links, source, out)
    again, _ = draw_review.draw(links, source, out.with_name("again.csv"))
    assert first == again == hashlib.sha256(out.read_bytes()).hexdigest() and count == 100
    assert draw_review.SEED == 20261223


def test_each_piece_is_rare_and_drawn_once_with_two_different_ips(dbs):
    links, source, out = dbs
    draw_review.draw(links, source, out)
    rows, stored = read(out), dump(links, "evidence", "evidence_members")
    rare = {e[0] for e in stored["evidence"] if not e[6]}
    ip = {s[0]: s[3] for s in dump(source, "sessions")["sessions"]}
    drawn = [r["evidence_id"] for r in rows]
    assert len(rare) == 130 and len(set(drawn)) == 100 and set(drawn) <= rare
    for r in rows:
        pair = r["session_a"], r["session_b"]
        assert {(r["evidence_id"], s) for s in pair} <= set(stored["evidence_members"]) and ip[pair[0]] != ip[pair[1]]
    assert list(rows[0]) == ["review_no", "evidence_id", "session_a", "session_b"]      # nothing that hints at the score


def test_an_existing_list_is_never_overwritten(dbs):
    links, source, out = dbs
    out.parent.mkdir()
    out.write_text("judged")
    with pytest.raises(FileExistsError):
        draw_review.draw(links, source, out)
    assert out.read_text() == "judged"


def test_small_data_draws_everything(dbs):
    links, source, out = dbs
    build(source)
    link.link(source, links)
    assert draw_review.draw(links, source, out)[1] == 1


def test_links_from_another_build_are_refused(dbs):
    links, source, out = dbs
    change(source, "UPDATE runs SET started_at = started_at + INTERVAL 1 DAY")
    with pytest.raises(ValueError):
        draw_review.draw(links, source, out)
    assert not out.exists()


def test_keys_are_drawn_apart_from_the_main_list(dbs):
    links, source, out = dbs
    change(links, "UPDATE evidence SET common = false WHERE kind = 'key'")
    assert draw_review.draw(links, source, out, only="key")[1] == 1


def words(*numbers):
    return "cd wget chmod sh " + " ".join(f"w{n}" for n in numbers)


def test_script_pairs_score_70_to_90_and_are_not_short(tmp_path):
    texts = [words(*range(60 + n)) for n in range(0, 40, 3)] + ["wget a b", "wget a b c"]
    skeletons = ["cd wget chmod sh"] * 14 + ["wget"] * 2
    store = Store(tmp_path / "s.duckdb", b"k" * 32)
    store.add_file([Session("f", "sensor", f"s{n}", "1.2.9.1", NOW, 1, t, k, frozenset()) for n, (t, k) in enumerate(zip(texts, skeletons))], [])
    store.finish(dict(input_name="in", input_bytes=1, files=1, rules_version=RULES_VERSION, started_at=NOW, lines=1, events=1, other_events=0))
    checksum, count = draw_review.draw_pairs(tmp_path / "s.duckdb", tmp_path / "p.csv")
    text = {t[0]: t[1] for t in dump(tmp_path / "s.duckdb", "templates")["templates"]}
    pairs = [(r["template_a"], r["template_b"]) for r in read(tmp_path / "p.csv")]
    assert count == len(pairs) == 30 == len({frozenset(p) for p in pairs})
    assert all(0.7 <= similarity(text[a], text[b]) <= 0.9 for a, b in pairs)
    assert list(read(tmp_path / "p.csv")[0]) == ["review_no", "template_a", "template_b"]           # no score
    assert draw_review.draw_pairs(tmp_path / "s.duckdb", tmp_path / "again.csv")[0] == checksum


def test_only_a_count_and_checksum_are_printed(dbs, capsys, monkeypatch):
    links, source, out = dbs
    monkeypatch.setattr(draw_review, "DATA", source.parent)
    links.rename(source.parent / "links.duckdb")
    source.rename(source.parent / "threatloom.duckdb")
    out = source.parent / "review" / "evidence_100.csv"
    capsys.readouterr()
    draw_review.main(["evidence"])
    text = capsys.readouterr().out
    assert "100" in text and hashlib.sha256(out.read_bytes()).hexdigest() in text
    assert not any(value in text for r in read(out) for value in (r["evidence_id"], r["session_a"], r["session_b"]))
