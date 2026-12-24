import io
import subprocess
import sys
from collections import Counter
from datetime import datetime, timezone

from hypothesis import given, settings, strategies as st

import profile_dataset as old
from conftest import ROOT
from helpers import good
from test_masking import PIECES
from threatloom.events import Reject, read_events
from threatloom.sessions import Joiner, Session, build_sessions

FILE_EVENT = "cowrie.session.file_download"
EMPTY_FILE = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"


def build(*lines):
    return build_sessions("f.json", read_events("f.json", io.BytesIO(b"".join(lines)), Counter()))[:2]


def test_commands_of_one_session_become_one_template():
    (s, _), _ = build(good(input="id"), good(session="s2", input="w"), good(input="wget http://1.2.3.4/a"))
    assert (s.source_file, s.sensor, s.session, s.src_ip, s.command_count) == ("f.json", "h1", "s1", "1.2.3.4", 2)
    assert s.masked_text == "id wget <url>"
    assert s.skeleton == "id wget"
    assert s.started_at == datetime(2025, 7, 1, 10, tzinfo=timezone.utc)
    assert s.artefacts == {("host", "1.2.3.4", 1)}


def test_same_session_id_on_two_sensors_stays_separate():
    sessions, _ = build(good(honeypot_ip="h1"), good(honeypot_ip="h2"))
    assert [s.sensor for s in sessions] == ["h1", "h2"]


def test_long_ip_list_keeps_one_command_index():
    hosts = [f"1.2.3.{n}" for n in range(1, 21)]
    (s,), _ = build(good(input="id"), good(input="./run " + " ".join(hosts)))
    assert s.artefacts == {("host", h, 1) for h in hosts}


def test_file_event_before_first_command_is_kept():
    (s,), _ = build(good(eventid=FILE_EVENT, input=None, shasum="a" * 64), good())
    assert s.artefacts == {("hash", "a" * 64, None)} and s.command_count == 1


def test_empty_file_hash_is_ignored():
    (s,), _ = build(good(), good(eventid=FILE_EVENT, shasum=EMPTY_FILE))
    assert s.artefacts == frozenset()


def test_session_without_commands_is_left_out():
    assert build(good(input=" \n"), good(session="s2", eventid=FILE_EVENT, shasum="a" * 64)) == ([], [])


def test_session_over_262144_characters_is_rejected():
    big = "x" * 65_536
    sessions, rejects = build(*[good(input=big)] * 5, good(session="s2"))
    assert [s.session for s in sessions] == ["s2"]
    assert rejects == [Reject("f.json", 0, "session_too_large")]


CONNECT, CLOSED = good(eventid="cowrie.session.connect"), good(eventid="cowrie.session.closed")


def join(*files):
    """Sessions from several daily files, joined across midnight. One list of lines per file."""
    joiner, sessions, rejects = Joiner(), [], []
    for n, lines in enumerate(files):
        ends = {}
        s, r, parts = build_sessions(f"{n}.json", read_events(f"{n}.json", io.BytesIO(b"".join(lines)), Counter(), ends), ends)
        for got in ((s, r), joiner.add(parts)):
            sessions += got[0]
            rejects += got[1]
    s, r = joiner.finish()
    return sessions + s, rejects + r, joiner.joined


def test_session_across_two_files_becomes_one():
    (s,), rejects, joined = join([CONNECT, good(input="id")], [good(input="w"), good(input="uname -a"), CLOSED])
    assert (s.masked_text, s.command_count, s.source_file, joined, rejects) == ("id w uname -a", 3, "0.json", 1, [])
    assert s.started_at == datetime(2025, 7, 1, 10, tzinfo=timezone.utc)


def test_session_across_three_files_becomes_one():
    (s,), _, joined = join([CONNECT, good(input="id")], [good(input="w")], [good(input="ls"), CLOSED])
    assert (s.masked_text, joined) == ("id w ls", 2)


def test_artefact_and_command_in_different_files_are_joined():
    (s,), _, _ = join([CONNECT, good(input="id")], [good(eventid=FILE_EVENT, shasum="a" * 64), good(input="ping 1.2.3.9"), CLOSED])
    assert s.artefacts == {("hash", "a" * 64, None), ("host", "1.2.3.9", 1)}
    (s,), _, _ = join([CONNECT, good(eventid=FILE_EVENT, shasum="a" * 64)], [good(input="id"), CLOSED])
    assert s.artefacts == {("hash", "a" * 64, None)}


def test_same_id_in_non_neighbouring_files_is_not_joined():
    assert len(join([CONNECT, good()], [good(session="s2")], [good(), CLOSED])[0]) == 3


def test_same_id_with_different_source_ip_is_not_joined():
    assert len(join([CONNECT, good()], [good(src_ip="1.2.3.5"), CLOSED])[0]) == 2


def test_same_id_on_another_sensor_is_not_joined():
    assert len(join([CONNECT, good()], [good(honeypot_ip="h2")])[0]) == 2


def test_a_finished_session_is_never_joined():
    assert len(join([CONNECT, good(), CLOSED], [good()])[0]) == 2
    assert len(join([good()], [CONNECT, good()])[0]) == 2


def test_unclosed_session_with_no_second_part_is_kept():
    (s,), _, joined = join([CONNECT, good(input="id")], [])
    assert (s.masked_text, joined) == ("id", 0)


def test_joined_session_over_the_size_limit_is_rejected():
    big = [good(input="x" * 65_536)] * 3
    assert join([CONNECT, *big], [*big, CLOSED])[:2] == ([], [Reject("0.json", 0, "session_too_large")])


def test_odd_sensor_in_a_connect_event_is_harmless():
    odd = good(eventid="cowrie.session.connect", honeypot_ip=[["x"]])
    assert len(join([odd, CONNECT, good()], [good(), CLOSED])[0]) == 1


def test_commands_are_ordered_by_time():
    late, early = "2025-07-01T10:02:00.000000", "2025-07-01T10:01:00.000000"
    (s,), _ = build(good(input="w 1.2.3.9", ts=late), good(input="id", ts=early))
    assert s.masked_text == "id w <ip>" and s.artefacts == {("host", "1.2.3.9", 1)}
    assert s.started_at == datetime(2025, 7, 1, 10, 1, tzinfo=timezone.utc)


def test_commands_at_the_same_time_keep_their_order():
    (s,), _ = build(good(input="w"), good(input="id"), good(input="ls"))
    assert s.masked_text == "w id ls"


def test_joined_parts_are_ordered_by_time():
    late, early = "2025-07-02T00:00:02.000000", "2025-07-01T23:59:59.000000"
    (s,), _, _ = join([CONNECT, good(input="w", ts=late)], [good(input="id", ts=early), CLOSED])
    assert s.masked_text == "id w"


def test_line_rejects_are_passed_on():
    assert build(b"{broken\n", good())[1] == [Reject("f.json", 1, "bad_json")]


@settings(max_examples=500, deadline=None)
@given(st.lists(st.lists(st.sampled_from(PIECES), max_size=8).map("".join), min_size=1, max_size=5))
def test_per_command_artefacts_equal_joined_text_artefacts(commands):
    text = "\n".join(commands)
    sessions, _ = build(*[good(input=c) for c in commands])
    if text.strip():
        assert {(kind, value) for kind, value, _ in sessions[0].artefacts} == old.artefacts(text)
        assert sessions[0].masked_text == old.template(text)


def test_a_failing_test_does_not_print_raw_values(tmp_path):
    # Covers Event and Session. pytest always prints plain strings, so tests must never load real data.
    (tmp_path / "test_fails.py").write_text(f'''
import sys
sys.path[:0] = [{str(ROOT)!r}, {str(ROOT / "tests")!r}]
from datetime import datetime
from threatloom.events import Event
from threatloom.sessions import OpenPart, Session

A, B = "SECRET" + "MARKA", "SECRET" + "MARKB"
def event(m): return Event(eventid=m, session=m, src_ip=m, sensor=m, ts=datetime.now(), input=m)
def session(m): return Session(m, m, m, m, datetime.now(), 1, m, m, frozenset({{("host", m, 0)}}))
E1, E2, S1, S2 = event(A), event(B), session(A), session(B)
P1, P2 = OpenPart(A, E1), OpenPart(B, E2)
def test_events(): assert E1 == E2
def test_sessions(): assert S1 == S2
def test_event_lists(): assert [E1] == [E2]
def test_session_lists(): assert [S1] == [S2]
def test_parts(): assert P1 == P2
def test_crash(): S1.nothing
''')
    run = subprocess.run([sys.executable, "-m", "pytest", "-vv", "-p", "no:cacheprovider", str(tmp_path)],
                         capture_output=True, text=True, cwd=tmp_path)
    assert run.returncode == 1 and "6 failed" in run.stdout
    assert "SECRETMARK" not in run.stdout + run.stderr
