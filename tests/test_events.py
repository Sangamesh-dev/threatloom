import gzip
import io
import random
import traceback
import zipfile
from collections import Counter
from datetime import datetime, timezone

import pytest
from hypothesis import given, strategies as st

from helpers import good, good_raw
from threatloom import events
from threatloom.events import Event, InputError, Reject, open_sources, read_events

MARK = "SECRETMARK"


class BytesPath(io.BytesIO):
    """A zip held in memory, usable where open_sources expects a path."""
    name = "a.zip"
    is_dir = is_file = lambda self: False


def read(blob, counts=None):
    return list(read_events("f.json", io.BytesIO(blob), Counter() if counts is None else counts))


@pytest.mark.parametrize("line, reason", [
    (b"{broken\n", "bad_json"),
    (b"\n", "bad_json"),
    (b"[]\n", "not_an_object"),
    (b'{"eventid":"cowrie.command.input"}\n', "bad_field"),
    (good(session=123), "bad_field"),
    (good(session=""), "bad_field"),
    (good(session="x" * 65), "bad_field"),
    (good(ts="yesterday"), "bad_field"),
    (good(ts=5), "bad_field"),
    (good(input=["id"]), "bad_field"),
    (good(input="x" * 65_537), "bad_field"),
    (good_raw(input_json=r'"\ud800"'), "bad_unicode"),
    (b"[" * 200_000 + b"\n", "bad_json"),
    (b'{"a":' + b"9" * 5_000 + b"}\n", "bad_json"),
    (b"x" * 1_048_577 + b"\n", "line_too_long"),
    (b"x" * 3_000_000 + b"\n", "line_too_long"),
], ids=lambda v: v if isinstance(v, str) else "line")
def test_bad_line_is_rejected_and_next_line_still_read(line, reason):
    counts = Counter()
    out = read(line + good(), counts)
    assert out[0] == Reject("f.json", 1, reason)
    assert isinstance(out[1], Event) and len(out) == 2
    assert counts == {"lines": 2, "events": 1, "rejected": 1}


def test_invalid_utf8_bytes_are_replaced_not_fatal():
    e = read(good(input="@@").replace(b"@@", b"id \xff\xfe\xc3"))[0]
    assert e.input == "id \ufffd\ufffd\ufffd"


def test_line_at_the_limit_is_read():
    pad = 1_048_576 - len(good(extra="")) + 1
    line = good(extra="x" * pad)
    assert len(line) == 1_048_577 and isinstance(read(line)[0], Event)


def test_fields_are_normalised():
    e = read(good(input=None, shasum="A" * 64))[0]
    assert (e.input, e.shasum, e.sensor) == ("", "a" * 64, "h1")
    assert e.ts == datetime(2025, 7, 1, 10, tzinfo=timezone.utc)
    assert read(good(shasum="nonsense"))[0].shasum is None


def test_standard_cowrie_field_names_work():
    e = read(good(honeypot_ip=None, sensor="s9", ts=None, timestamp="2025-07-01T10:00:00.5Z"))[0]
    assert e.sensor == "s9" and e.ts.microsecond == 500_000


def test_other_events_are_counted_without_pydantic(monkeypatch):
    def boom(*a, **k):
        raise AssertionError("pydantic was used")
    monkeypatch.setattr(events, "Event", boom)
    counts = Counter()
    assert read(good(eventid="cowrie.client.kex"), counts) == []
    assert counts == {"lines": 1, "events": 1, "other_events": 1}


@pytest.mark.parametrize("change", [{"session": None}, {"session": ""}, {"src_ip": 7}, {"eventid": None}])
def test_other_event_without_a_required_field_is_rejected(change):
    assert read(good(**{"eventid": "cowrie.client.kex", **change})) == [Reject("f.json", 1, "bad_field")]


def test_event_repr_and_validation_error_hide_values():
    e = read(good(input=MARK, session=MARK, src_ip=MARK))[0]
    assert e.input == MARK
    assert MARK not in repr(e) + str(e) + f"{e}" + repr([e])
    with pytest.raises(ValueError) as err:
        Event(eventid=MARK, session=[MARK], src_ip=MARK, sensor=MARK, ts=MARK, input=MARK, shasum=None)
    assert MARK not in str(err.value)


def test_input_error_and_rejects_never_contain_line_text(tmp_path):
    blob = good(input=MARK) * 50 + f"{{{MARK}\n".encode() + good(session=[MARK])
    rejects = [x for x in read(blob) if isinstance(x, Reject)]
    assert len(rejects) == 2 and MARK not in repr(rejects)
    f = tmp_path / "a.json.gz"
    f.write_bytes(gzip.compress(blob)[:-20])
    with pytest.raises(InputError) as err:
        for name, fh in open_sources(f):
            list(read_events(name, fh, Counter()))
    assert MARK not in "".join(traceback.format_exception(err.value))


@pytest.mark.parametrize("damage", [lambda b: b[:len(b) // 2], lambda b: b"not gzip", lambda b: b[:40] + b"\xff" * 40 + b[80:]])
def test_damaged_gzip_raises_input_error(tmp_path, damage):
    f = tmp_path / "a.json.gz"
    f.write_bytes(damage(gzip.compress(b"".join(good(session=f"s{i}") for i in range(500)))))
    with pytest.raises(InputError, match="a.json.gz"):
        for name, fh in open_sources(f):
            list(read_events(name, fh, Counter()))


def test_zip_entry_with_parent_path_is_read_not_extracted(tmp_path):
    folder = tmp_path / "in"
    folder.mkdir()
    with zipfile.ZipFile(folder / "d.zip", "w") as z:
        z.writestr("../logs/b.json.gz", gzip.compress(good(session="b")))
        z.writestr("../logs/a.json.gz", gzip.compress(good(session="a")))
        z.writestr("../logs/readme.txt", "ignored")
    before = sorted(tmp_path.rglob("*"))
    got = [(name, [e.session for e in read_events(name, fh, Counter())]) for name, fh in open_sources(folder / "d.zip")]
    assert got == [("a.json.gz", ["a"]), ("b.json.gz", ["b"])]
    assert sorted(tmp_path.rglob("*")) == before


def test_folder_and_plain_file_are_read_in_name_order(tmp_path):
    (tmp_path / "2.jsonl").write_bytes(good())
    (tmp_path / "1.json").write_bytes(good())
    (tmp_path / "notes.md").write_text("ignored")
    assert [n for n, _ in open_sources(tmp_path)] == ["1.json", "2.jsonl"]
    assert [n for n, _ in open_sources(tmp_path / "1.json")] == ["1.json"]


def test_unusable_inputs_raise_input_error(tmp_path):
    (tmp_path / "x.zip").write_bytes(b"PK not a zip")
    (tmp_path / "x.txt").write_bytes(good())
    (tmp_path / "a").mkdir(); (tmp_path / "b").mkdir()
    (tmp_path / "a" / "1.json").write_bytes(good()); (tmp_path / "b" / "1.json").write_bytes(good())
    for bad in ("x.zip", "x.txt", "missing.json", ""):      # "" = two files with one name
        with pytest.raises(InputError):
            list(open_sources(tmp_path / bad))


@given(st.binary(max_size=2_000))
def test_random_bytes_never_crash_the_reader(blob):
    assert all(isinstance(x, (Event, Reject)) for x in read(blob))


@given(st.recursive(st.none() | st.booleans() | st.integers() | st.floats() | st.text(max_size=20),
                    lambda c: st.lists(c, max_size=3), max_leaves=5),
       st.sampled_from(["eventid", "session", "src_ip", "honeypot_ip", "ts", "input", "shasum"]))
def test_any_json_value_in_any_field_never_crashes(value, field):
    assert all(isinstance(x, (Event, Reject)) for x in read(good(**{field: value})))


def read_all(path):
    return [x for name, fh in open_sources(path) for x in read_events(name, fh, Counter())]


def test_flood_of_bad_lines_stops_the_run(tmp_path):
    f = tmp_path / "a.json.gz"
    f.write_bytes(gzip.compress(b"\n" * (events.MAX_REJECTS + 1)))
    with pytest.raises(InputError, match="too many bad lines"):
        read_all(f)


def test_zero_byte_gzip_is_an_error_but_an_empty_log_is_not(tmp_path):
    (tmp_path / "a.json.gz").write_bytes(b"")
    with pytest.raises(InputError):
        read_all(tmp_path)
    (tmp_path / "a.json.gz").write_bytes(gzip.compress(b""))
    assert read_all(tmp_path) == []


@pytest.mark.parametrize("method", [zipfile.ZIP_DEFLATED, zipfile.ZIP_LZMA, zipfile.ZIP_BZIP2])
def test_damaged_zip_only_ever_raises_input_error(method):
    blob = io.BytesIO()
    with zipfile.ZipFile(blob, "w", method) as z:
        z.writestr("\u00e9.json", b"".join(good(session=f"s{i}") for i in range(30)))
    whole, rng, failed = blob.getvalue(), random.Random(7), 0
    for _ in range(1_500):
        broken = bytearray(whole)
        for _ in range(2):
            broken[rng.randrange(len(broken))] = rng.randrange(256)
        try:
            read_all(BytesPath(bytes(broken)))
        except InputError:
            failed += 1
    assert failed > 500


def test_unreadable_file_is_an_input_error(tmp_path, monkeypatch):
    (tmp_path / "a.json").write_bytes(good())
    def locked(*a, **k):
        raise PermissionError(13, "locked", "C:/private/path")
    monkeypatch.setattr(events.Path, "open", locked)
    with pytest.raises(InputError, match="a.json") as err:
        read_all(tmp_path)
    assert "private" not in str(err.value)
