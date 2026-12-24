import traceback
from datetime import datetime, timezone

import duckdb
import pytest

from threatloom.events import Reject
from threatloom.sessions import Session
from threatloom.store import Database, Store, StoreError, pseudonym

KEY = b"k" * 32
MARK = "SECRETMARK"
NOW = datetime(2025, 7, 1, 10, tzinfo=timezone.utc)
RUN = dict(input_name="in.zip", input_bytes=9, files=1, rules_version="m1", started_at=NOW, lines=5, events=4, other_events=1)
TABLES = ("runs", "templates", "sessions", "artefacts", "session_artefacts", "rejects")


def session(sid, text="id", arts=(), ip="1.2.3.4", started=NOW, file="f.json"):
    return Session(file, "sensor-raw", sid, ip, started, 1, text, text.split()[0], frozenset(arts))


def rows(path, table, columns="*"):
    with duckdb.connect(str(path), read_only=True) as con:
        return con.execute(f"SELECT {columns} FROM {table}").fetchall()


def save(path, *files, rejects=(), key=KEY):
    store = Store(path, key)
    for sessions in files:
        store.add_file(sessions, list(rejects))
    store.finish(RUN)
    return path


def test_identical_templates_are_stored_once(tmp_path):
    db = save(tmp_path / "a.duckdb", [session("1"), session("2")], [session("3", file="g.json"), session("4", "w", file="g.json")])
    assert sorted(rows(db, "templates", "masked_text, skeleton")) == [("id", "id"), ("w", "w")]
    assert rows(db, "sessions JOIN templates USING (template_id)", "count(*)") == [(4,)]


def test_artefacts_are_stored_once_and_linked(tmp_path):
    a, b = ("host", "1.2.3.9", 0), ("hash", "a" * 64, None)
    db = save(tmp_path / "a.duckdb", [session("1", arts=[a, b]), session("2", arts=[("host", "1.2.3.9", 3)])])
    assert sorted(rows(db, "artefacts", "kind, value")) == [("hash", "a" * 64), ("host", "1.2.3.9")]
    got = rows(db, "session_artefacts JOIN artefacts USING (artefact_id)", "kind, command_index")
    assert sorted(got, key=str) == [("hash", None), ("host", 0), ("host", 3)]


def test_run_and_rejects_are_recorded(tmp_path):
    db = save(tmp_path / "a.duckdb", [session("1")], rejects=[Reject("f.json", 7, "bad_json")])
    assert rows(db, "rejects") == [("f.json", 7, "bad_json")]
    assert rows(db, "runs", "input_name, files, rules_version, lines, events, other_events, rejected") == [("in.zip", 1, "m1", 5, 4, 1, 1)]
    assert rows(db, "runs", "finished_at >= started_at") == [(True,)]


def test_sql_in_a_command_is_stored_as_text(tmp_path):
    evil = "'; DROP TABLE sessions; --"
    db = save(tmp_path / "a.duckdb", [session("1", evil, [("host", evil, 0)])])
    assert rows(db, "templates", "masked_text") == [(evil,)] and rows(db, "artefacts", "value") == [(evil,)]
    assert rows(db, "sessions", "count(*)") == [(1,)]


def test_odd_text_survives(tmp_path):
    odd = "id \0 \u202e \U0001f600 \ufffd"
    assert rows(save(tmp_path / "a.duckdb", [session("1", odd)]), "templates", "masked_text") == [(odd,)]


def test_source_ip_and_sensor_never_appear_in_any_table(tmp_path):
    db = save(tmp_path / "a.duckdb", [session("sid-raw")], rejects=[Reject("f.json", 1, "bad_json")])
    everything = repr([rows(db, t) for t in TABLES])
    assert not any(raw in everything for raw in ("1.2.3.4", "sensor-raw", "sid-raw"))


def test_pseudonym_changes_with_the_key():
    assert pseudonym("1.2.3.4", KEY) == pseudonym("1.2.3.4", KEY) != pseudonym("1.2.3.4", b"x" * 32)


def test_unfinished_store_leaves_old_database_untouched(tmp_path):
    db = save(tmp_path / "a.duckdb", [session("1")])
    before = db.read_bytes()
    store = Store(db, KEY)
    store.add_file([session("2"), session("3")], [])
    assert db.read_bytes() == before
    store.abort()
    assert db.read_bytes() == before and [f.name for f in tmp_path.iterdir()] == ["a.duckdb"]


def test_unfinished_store_leaves_nothing_under_the_real_name(tmp_path):
    store = Store(tmp_path / "a.duckdb", KEY)
    store.add_file([session("1")], [])
    assert not (tmp_path / "a.duckdb").exists()
    store.con.close()                                   # what a killed run leaves behind
    assert rows(tmp_path / "a.duckdb.tmp", "runs", "count(*)") == [(0,)]
    db = save(tmp_path / "a.duckdb", [session("2")])     # the next run clears it
    assert rows(db, "sessions", "count(*)") == [(1,)] and not (tmp_path / "a.duckdb.tmp").exists()


def test_the_same_session_twice_is_refused(tmp_path):
    with pytest.raises(StoreError, match="sessions"):
        save(tmp_path / "a.duckdb", [session("1")], [session("1")])
    assert not (tmp_path / "a.duckdb").exists()


def test_database_error_does_not_quote_the_row(tmp_path):
    store = Store(tmp_path / "a.duckdb", KEY)
    bad = session("1", started=NOW)
    bad.command_count = MARK
    with pytest.raises(StoreError) as err:
        store.add_file([bad], [])
    assert MARK not in "".join(traceback.format_exception(err.value))
    store.abort()


def test_database_only_appears_when_published(tmp_path):
    db = Database(tmp_path / "x.duckdb", "CREATE TABLE t (a INTEGER)")
    db.insert("t", [(1,), (2,)])
    assert not (tmp_path / "x.duckdb").exists()
    db.publish()
    assert rows(tmp_path / "x.duckdb", "t") == [(1,), (2,)]
